# Check that the required tools are installed (default: curl, used to
# download remote sources). Feed generation also needs jq and friends.
check_dependencies() {
    local tool
    [ $# -gt 0 ] || set -- curl
    for tool in "$@"; do
        if ! command -v "$tool" &> /dev/null; then
            echo "❌ Error: '$tool' must be installed to run this command"
            exit "$EXIT_ERROR"
        fi
    done
}

# One line of a curl config file: a quoted value.
curl_config_line() {
    local value="$2"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\n'/}"
    printf '%s = "%s"\n' "$1" "${value//$'\r'/}"
}

# curl, with a request header (the GitHub token) and a URL (a source's may
# hold a key) read from a file descriptor: every user of the machine can read
# the arguments of a process. Either may be empty.
# Usage: curl_private HEADER URL [curl arguments...]
curl_private() {
    local header="$1" url="$2"
    shift 2
    if [ -z "$header$url" ]; then
        curl "$@"
        return
    fi
    curl "$@" -K <(
        [ -z "$header" ] || curl_config_line header "$header"
        [ -z "$url" ] || curl_config_line url "$url"
    )
}

# A URL as printed and written in the reports: its login, the value of its
# query parameters and its fragment can be credentials. Sets REDACTED_URL
# (the argument itself when it is not a URL).
redact_url() {
    local url="$1" scheme rest query="" out=""
    REDACTED_URL="$url"
    [[ "$url" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]] || return 0
    scheme="${BASH_REMATCH[0]}"
    rest="${url#"$scheme"}"
    [[ "$rest" != *'#'* ]] || { out='#***'; rest="${rest%%#*}"; }
    if [[ "$rest" == *'?'* ]]; then
        local -a params
        local param
        IFS='&' read -r -d '' -a params <<< "${rest#*\?}" || true
        for param in "${params[@]}"; do
            case "$param" in
                *=*) query+="${query:+&}${param%%=*}=***" ;;
                *) query+="${query:+&}***" ;;
            esac
        done
        out="?$query$out"
        rest="${rest%%\?*}"
    fi
    [[ "${rest%%/*}" != *@* ]] || rest="***@${rest#*@}"
    REDACTED_URL="$scheme$rest$out"
}

# Caches of the two resolvers below: values inherited from the environment
# must never stand in for them (they decide where the built-in feeds come from).
unset SCRIPT_HOME BREW_PREFIX

# Directory of the real script file, symlinks resolved (Homebrew and the
# Docker images run it through /usr/local/bin/package-checker). Empty when the
# script is piped (curl ... | bash). Sets SCRIPT_HOME once.
resolve_script_home() {
    [ -z "${SCRIPT_HOME+x}" ] || return 0
    SCRIPT_HOME=""
    local path="${BASH_SOURCE[0]:-}" link hops=0
    [ -n "$path" ] && [ -f "$path" ] || return 0
    while [ -L "$path" ] && [ "$hops" -lt 32 ]; do
        link=$(readlink "$path") || break
        case "$link" in
            /*) path="$link" ;;
            *) path="$(dirname "$path")/$link" ;;
        esac
        hops=$((hops + 1))
    done
    SCRIPT_HOME=$(cd "$(dirname "$path")" 2>/dev/null && pwd) || SCRIPT_HOME=""
}

# Homebrew prefix, computed once (brew --prefix takes ~0.1 s). Sets
# BREW_PREFIX ("" without Homebrew).
resolve_brew_prefix() {
    [ -z "${BREW_PREFIX+x}" ] || return 0
    BREW_PREFIX=""
    if command -v brew &> /dev/null; then
        BREW_PREFIX=$(brew --prefix 2>/dev/null) || BREW_PREFIX=""
    fi
}

# Temporary files removed when the script exits, whatever the exit path.
PC_TEMP_FILES=()
PC_TEMP_DIRS=()
PC_CLEANUP_TRAP=false
pc_cleanup_temp_files() {
    [ ${#PC_TEMP_FILES[@]} -eq 0 ] || rm -f -- "${PC_TEMP_FILES[@]}"
    [ ${#PC_TEMP_DIRS[@]} -eq 0 ] || rm -rf -- "${PC_TEMP_DIRS[@]}"
}
# Register a temporary directory (feed generation: clones, zips) for removal
# when the script exits, including on Ctrl-C or a CI timeout.
register_temp_dir() {
    [ -n "$1" ] && [ -d "$1" ] || return 1
    PC_TEMP_DIRS+=("$1")
    register_temp_file "$1/.package-checker-tmp"
    trap 'exit 130' INT
    trap 'exit 143' TERM
}
# Register a temp file for cleanup. The EXIT trap is installed once and keeps
# any EXIT trap already set (it runs after the cleanup).
register_temp_file() {
    PC_TEMP_FILES+=("$1")
    [ "$PC_CLEANUP_TRAP" = true ] && return 0
    PC_CLEANUP_TRAP=true
    local previous
    previous=$(trap -p EXIT)
    if [ -n "$previous" ]; then
        eval "set -- $previous"   # trap -- 'command' EXIT
        # shellcheck disable=SC2064 # the previous trap is expanded now, on purpose
        trap "pc_cleanup_temp_files; $3" EXIT
    else
        trap pc_cleanup_temp_files EXIT
    fi
}

