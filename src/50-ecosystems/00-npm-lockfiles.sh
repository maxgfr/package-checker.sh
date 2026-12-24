# ============================================================================
# npm-family lockfiles. Each <format>_packages function prints the packages of
# a file as "name|version" lines, or "name|" for an entry whose version is
# missing; it fails when the file cannot be parsed. read_npm_lock keeps the
# result: discovery asks whether a lockfile covers the package.json beside it,
# then the analysis checks the same list.
# ============================================================================
declare -A NPM_LOCK_PACKAGES=()   # file -> "name|version" lines
declare -A NPM_LOCK_FAILED=()     # file -> 1 when it could not be parsed

# Read FILE once with the function of its format. The text of a bun.lockb is in
# another file (see prepare_bun_lockbs).
read_npm_lock() {
    local file="$1" text="$1" extract packages=""
    [ -z "${NPM_LOCK_PACKAGES[$file]+x}" ] || return 0
    case "${file##*/}" in
        package-lock.json|npm-shrinkwrap.json) extract=package_lock_packages ;;
        pnpm-lock.yaml) extract=pnpm_lock_packages ;;
        bun.lock) extract=bun_lock_packages ;;
        deno.lock) extract=deno_lock_packages ;;
        bun.lockb) extract=yarn_lock_packages text="${BUN_LOCKB_TEXT[$file]:-/dev/null}" ;;
        *) extract=yarn_lock_packages ;;
    esac
    packages=$("$extract" "$text") || NPM_LOCK_FAILED["$file"]=1
    NPM_LOCK_PACKAGES["$file"]="$packages"
}

# True when entries of FILE lack the version they should have: the packages
# they stand for are unknown. Yarn always writes one, and so does npm but for
# the git and local packages package_lock_packages leaves out. The other formats
# may leave it out of an odd entry (a git dependency whose package.json has
# none), so there only a file without a single version is damaged.
npm_lock_damaged() {
    local packages="${NPM_LOCK_PACKAGES[$1]:-}"$'\n'
    [[ "$packages" == *"|"$'\n'* ]] || return 1
    case "${1##*/}" in yarn.lock|package-lock.json|npm-shrinkwrap.json) return 0 ;; esac
    ! [[ "$packages" =~ \|[^$'\n'] ]]
}

# True when FILE pins the packages of the package.json beside it. A lockfile
# that is blank, not a lockfile, unreadable or damaged covers nothing, and
# neither does one that names no package (its header alone): the manifest then
# says whether the project has dependencies.
npm_lock_covers() {
    [ "${1##*/}" != bun.lockb ] || [ -n "${BUN_LOCKB_TEXT[$1]+x}" ] || return 1
    [ "${1##*/}" = bun.lockb ] || { lockfile_recognized "$1" && grep -q '[^[:space:]]' "$1"; } || return 1
    read_npm_lock "$1"
    [ -z "${NPM_LOCK_FAILED[$1]+x}" ] && [ -n "${NPM_LOCK_PACKAGES[$1]}" ] && ! npm_lock_damaged "$1"
}

# Check every package of an npm-family lockfile.
analyze_npm_lock() {
    local lockfile="$1" eco="${2:-npm}" pkg_name version
    local vuln_count_before=${#VULNERABLE_PACKAGES[@]}
    read_npm_lock "$lockfile"
    if [ -n "${NPM_LOCK_FAILED[$lockfile]+x}" ]; then
        report_parser_failure "$lockfile"
        return 0
    fi

    while IFS='|' read -r pkg_name version; do
        [ -z "$pkg_name" ] || [ -z "$version" ] && continue
        check_vulnerability "$eco" "$pkg_name" "$version" "$lockfile" || true
    done <<< "${NPM_LOCK_PACKAGES[$lockfile]}"

    if npm_lock_damaged "$lockfile"; then
        report_damaged_lockfile "$lockfile"
    elif [ "${#VULNERABLE_PACKAGES[@]}" -eq "$vuln_count_before" ]; then
        report_no_finding "$lockfile"
    fi
}

analyze_package_lock() { analyze_npm_lock "$@"; }
analyze_yarn_lock() { analyze_npm_lock "$@"; }
analyze_pnpm_lock() { analyze_npm_lock "$@"; }
analyze_bun_lock() { analyze_npm_lock "$@"; }
analyze_deno_lock() { analyze_npm_lock "$@"; }

# package-lock.json and npm-shrinkwrap.json: the packages map (v2/v3) or the
# recursive dependencies tree (v1). Structural records keep JSON whitespace and
# property order irrelevant.
package_lock_packages() {
    set -o pipefail
    json_structural_lines "$1" | awk '
    function key(line) {
        sub(/^[[:space:]]*"/, "", line)
        sub(/"[[:space:]]*:.*/, "", line)
        gsub(/\\\//, "/", line)
        return line
    }
    function value(line) {
        sub(/^[[:space:]]*"[^"]*"[[:space:]]*:[[:space:]]*"/, "", line)
        sub(/"[[:space:]]*$/, "", line)
        gsub(/\\\//, "/", line)
        return line
    }
    {
        line = $0
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        if (line ~ /[\{\[]$/) {
            field = key(line)
            parent = kind[depth]
            depth++
            kind[depth] = "other"
            names[depth] = versions[depth] = origins[depth] = ""
            linked[depth] = 0
            if (depth == 2 && field == "packages") {
                kind[depth] = "packages"
                have_packages = 1
            } else if (field == "dependencies" && (depth == 2 || parent == "legacy")) {
                kind[depth] = "dependencies"
            } else if (parent == "packages" && field ~ /(^|\/)node_modules\//) {
                kind[depth] = "modern"
                sub(/^.*node_modules\//, "", field)
                names[depth] = field
            } else if (parent == "dependencies") {
                kind[depth] = "legacy"
                names[depth] = field
            }
            next
        }
        if (line == "}" || line == "]") {
            # A git or local package whose package.json has no version is no
            # release to check.
            if (versions[depth] == "" && origins[depth] ~ /^(git|github|file):|^git\+/) names[depth] = ""
            if (names[depth] != "" && !linked[depth]) {
                name = names[depth]; ver = versions[depth]
                if (ver ~ /^npm:/) {
                    sub(/^npm:/, "", ver)
                    if (match(ver, /@[^@]+$/)) {
                        name = substr(ver, 1, RSTART - 1)
                        ver = substr(ver, RSTART + 1)
                    }
                }
                if (kind[depth] == "modern") modern[name "|" ver] = 1
                else if (kind[depth] == "legacy") legacy[name "|" ver] = 1
            }
            depth--
            next
        }
        if (kind[depth] == "modern" || kind[depth] == "legacy") {
            if (line ~ /^"version"[[:space:]]*:[[:space:]]*"/) versions[depth] = value(line)
            else if (line ~ /^"name"[[:space:]]*:[[:space:]]*"/) names[depth] = value(line)
            else if (line ~ /^"resolved"[[:space:]]*:[[:space:]]*"/) origins[depth] = value(line)
            else if (line ~ /^"link"[[:space:]]*:[[:space:]]*true/) linked[depth] = 1
        }
    }
    END {
        if (have_packages) { for (entry in modern) print entry }
        else { for (entry in legacy) print entry }
    }' | sort -u
}

# "name|version" lines of a Yarn 6 lockfile: entries.<descriptors>.resolution
# holds the installed package, "real@npm:1.2.3" for an alias of real, and its
# version. Workspace members and links are local code, not releases.
yarn_json_packages() {
    set -o pipefail
    json_structural_lines "$1" 2>/dev/null | awk '
    function field(rec) {
        sub(/^[^:]*:[[:space:]]*"/, "", rec)
        sub(/"$/, "", rec)
        return rec
    }
    {
        rec = $0
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", rec)
        last = substr(rec, length(rec))
        if (rec == "}" || rec == "]") {
            if (depth == 4 && installed) {
                at = index(substr(resolution, 2), "@")
                if (at > 0 && substr(resolution, at + 2) !~ /^(workspace|link|portal|file|exec):/)
                    print substr(resolution, 1, at) "|" version
                installed = 0
            }
            depth--
        } else if (last == "{" || last == "[") {
            depth++
            if (depth == 2) entries = (rec ~ /^"entries"[[:space:]]*:/)
            if (depth == 4 && entries && rec ~ /^"resolution"[[:space:]]*:/) {
                installed = 1
                resolution = version = ""
            }
        } else if (depth == 4 && installed) {
            if (rec ~ /^"resolution"[[:space:]]*:[[:space:]]*"/) resolution = field(rec)
            else if (rec ~ /^"version"[[:space:]]*:[[:space:]]*"/) version = field(rec)
        }
    }' | sort -u
}

# True when a yarn.lock is written in JSON (Yarn 6), byte order mark or not.
yarn_lock_is_json() {
    sed $'1s/^\357\273\277//' "$1" 2>/dev/null | grep -m 1 '[^[:space:]]' | grep -q '^[[:space:]]*{'
}

# yarn.lock: Yarn Classic (v1), Yarn Berry (v2 to v4) and the JSON lockfile of
# Yarn 6.
yarn_lock_packages() {
    if yarn_lock_is_json "$1"; then
        yarn_json_packages "$1"
        return
    fi
    set -o pipefail
    awk '
    # Package name of one yarn descriptor ("name@range", "@scope/name@range").
    # An npm alias "alias@npm:real@^1" installs "real", so return that.
    function spec_name(spec,   at, name, rest) {
        at = index(substr(spec, 2), "@")
        if (at == 0) return ""
        name = substr(spec, 1, at)
        rest = substr(spec, at + 2)
        if (rest ~ /^npm:/) {
            rest = substr(rest, 5)
            at = index(substr(rest, 2), "@")
            if (at > 0) name = substr(rest, 1, at)
        }
        return name
    }
    function flush() {
        if (pkg != "" && ver !~ /^(workspace|file|link|npm|portal|patch|exec):/ && ver != "0.0.0-use.local")
            print pkg "|" ver
        pkg = ver = indent = ""
    }
    { sub(/\r$/, "") }
    # A UTF-8 byte order mark is an encoding marker, not lockfile text.
    NR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
    # Block header: one or more comma-separated descriptors ending in ":". Berry
    # writes one longer than 1024 characters as an explicit key: ? "a@1, a@2",
    # with the ":" alone on the next line.
    /^[^[:space:]#].*:$/ || /^\? / {
        flush()
        line = $0
        sub(/^\? /, "", line)
        sub(/:$/, "", line)
        gsub(/"/, "", line)
        sub(/,.*/, "", line)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        if (line != "__metadata") pkg = spec_name(line)
        next
    }
    # The first property line sets the indentation of the entry fields: a
    # dependency named "version" sits deeper, under dependencies:.
    pkg != "" && indent == "" && match($0, /^[[:space:]]+[^[:space:]]/) { indent = substr($0, 1, RLENGTH - 1) }
    # Classic: version "x.y.z"   Berry: version: x.y.z
    /^[[:space:]]+version[[:space:]:]/ && pkg != "" && ver == "" && substr($0, 1, length(indent) + 1) == indent "v" {
        line = $0
        sub(/^[[:space:]]+version[[:space:]:]+/, "", line)
        gsub(/"/, "", line)
        gsub(/[[:space:]].*/, "", line)
        ver = line
        next
    }
    # Berry records the installed package itself: resolution: "real@npm:1.2.3"
    /^[[:space:]]+resolution:[[:space:]]/ && pkg != "" {
        line = $0
        sub(/^[[:space:]]+resolution:[[:space:]]+/, "", line)
        gsub(/"/, "", line)
        at = index(substr(line, 2), "@")
        if (at > 0 && substr(line, at + 2) ~ /^npm:/) pkg = substr(line, 1, at)
        next
    }
    END { flush() }
    ' "$1" 2>/dev/null | sort -u
}

# pnpm-lock.yaml, every lockfile version.
pnpm_lock_packages() {
    set -o pipefail
    awk '
    # An entry that ends without a version. Directories and links have none.
    function missing() {
        if (want_fields && entry !~ /(^|@)(file|link):/) print entry "|"
        want_fields = 0
    }
    BEGIN { in_packages=0 }
    # A UTF-8 byte order mark is an encoding marker, not lockfile text.
    NR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
    /^packages:/ { in_packages=1; next }
    /^[a-zA-Z]/ && !/^[[:space:]]/ && in_packages { missing(); in_packages=0 }
    in_packages {
        line = $0
        # A package installed from a tarball URL or git names no version in
        # its key ("xlsx@https://...", or before pnpm 9 a host path such as
        # "github.com/owner/repo/<sha>" without even the name): pnpm records
        # them in the name: and version: fields of the block.
        if (want_fields && line ~ /^    (name|version):[[:space:]]*[^[:space:]]/) {
            value = line
            sub(/^    [a-z]+:[[:space:]]*/, "", value)
            gsub(/[\047"[:space:]]/, "", value)
            if (line ~ /^    name:/) field_name = value
            else field_version = value
            if (field_name != "" && field_version != "") {
                print field_name "|" field_version
                want_fields = 0
            }
            next
        }
        # Only package-map keys, never nested dependency metadata. A key longer
        # than 1024 characters (pnpm 6 to 8 list the peers in it) is written as
        # an explicit one, "? key", with its fields after ":" on the next line.
        if (line !~ /^  [^[:space:]].*:[[:space:]]*$/ && line !~ /^  \? /) next
        missing(); field_name = ""; field_version = ""
        # Remove leading whitespace
        sub(/^  \? /, "", line)
        gsub(/^[[:space:]]+/, "", line)
        # Remove trailing colon
        gsub(/:[[:space:]]*$/, "", line)
        # Remove surrounding quotes (single or double)
        gsub(/^[\047"]/, "", line)
        gsub(/[\047"]$/, "", line)
        # Remove leading slash (old format)
        gsub(/^\//, "", line)

        entry = line

        # Peer suffixes identify resolutions of this same installed version.
        sub(/\(.*/, "", line)
        # pnpm <=7 uses /name/version, with optional _peer context. The
        # trailing segment must be a version: "@scope/3d-lib@1.0.0" is the
        # modern format with a name that merely starts with a digit.
        if (match(line, /\/[0-9][^\/]*$/)) {
            seg = substr(line, RSTART + 1)
            # "demo@https://host/1.2.3.tgz" ends with a file name.
            if (seg ~ /^[0-9]+\.[0-9]+[^@]*(_|$)/ && seg !~ /\.(tgz|tar\.gz)$/ && line !~ /@[a-z+]+:/) {
                pkg_name = substr(line, 1, RSTART - 1)
                version = seg
                sub(/_.*/, "", version)
                print pkg_name "|" version
                next
            }
        }

        # Remote tarball or git source: the version follows in the block.
        at = index(substr(line, 2), "@")
        if (at > 0 && substr(line, at + 2) ~ /^(https?:|git\+|git:|github:)/) {
            want_fields = 1
            field_name = substr(line, 1, at)
            next
        }

        # name@version, split at the first "@" after a leading scope marker.
        if (at > 0 && substr(line, at + 2) ~ /^[0-9]/) {
            print substr(line, 1, at) "|" substr(line, at + 2)
            next
        }

        # The key names no version: read the name: and version: fields.
        want_fields = 1
    }
    END { missing() }
    ' "$1" 2>/dev/null | sort -u
}

# True when a bun.lock that can be read sits beside a bun.lockb.
bun_lock_beside() {
    local text_lock="${1%/*}/bun.lock"
    [ -f "$text_lock" ] && lockfile_recognized "$text_lock" && grep -q '[^[:space:]]' "$text_lock"
}

# bun.lockb is binary: `bun <file>` prints it as a yarn v1 lockfile (bun
# 1.1 to 1.4 at least). Convert every discovered bun.lockb once, before the
# feeds are pre-filtered on the project's names, into BUN_LOCKB_TEXT. bun runs
# from an empty directory so no project bunfig.toml applies. A bun.lockb that
# cannot be converted is reported as not scanned and makes the scan
# incomplete; one beside a bun.lock is skipped (bun uses bun.lock).
prepare_bun_lockbs() {
    case "$LOCKFILES" in *bun.lockb*) ;; *) return 0 ;; esac
    local lf abs text neutral="" reason
    while IFS= read -r lf; do
        [ "${lf##*/}" = bun.lockb ] && [ -r "$lf" ] || continue
        ! bun_lock_beside "$lf" || continue
        reason=""
        if ! command -v bun >/dev/null 2>&1; then
            reason="bun.lockb is binary and bun is not installed to read it"
        else
            case "$lf" in /*) abs="$lf" ;; *) abs="$PWD/$lf" ;; esac
            if [ -z "$neutral" ]; then
                neutral=$(mktemp -d) && register_temp_dir "$neutral" || neutral="/"
            fi
            if text=$(mktemp); then
                register_temp_file "$text"
                if (cd "$neutral" && bun "$abs") > "$text" 2>/dev/null && grep -q '^# yarn lockfile v1' "$text"; then
                    BUN_LOCKB_TEXT["$lf"]="$text"
                else
                    reason="bun could not print it as a yarn lockfile"
                fi
            else
                reason="no temporary file for its text form"
            fi
        fi
        if [ -n "$reason" ]; then
            UNSUPPORTED_FILES+=("$lf")
            INCOMPLETE_REASONS+=("$lf was not scanned: $reason")
        fi
    done <<< "$LOCKFILES"
}

# Function to analyze a bun.lockb file through its text form (see
# prepare_bun_lockbs).
analyze_bun_lockb() {
    local lockfile="$1" eco="${2:-npm}"
    if [ -n "${BUN_LOCKB_TEXT[$lockfile]+x}" ]; then
        analyze_npm_lock "$lockfile" "$eco"
        return 0
    fi
    # Reported here: no "no package could be read" warning on top.
    LOCKFILE_SKIPPED=1
    if bun_lock_beside "$lockfile"; then
        echo "   ⏩ [$lockfile] Skipped: bun uses the bun.lock beside it"
    elif ! command -v bun >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  [$lockfile] Not scanned: bun.lockb is binary; install bun (https://bun.sh) to read it, or run bun install --save-text-lockfile to write bun.lock${NC}"
    else
        echo -e "${YELLOW}⚠️  [$lockfile] Not scanned: bun could not print it as a yarn lockfile${NC}"
    fi
}

# bun.lock, JSON with trailing commas: one that does not end with the closing
# brace was cut, and the packages after the cut are unknown.
bun_lock_packages() {
    set -o pipefail
    awk '
    { sub(/\r$/, "") }
    /[^[:space:]]/ { last_line = $0 }
    END { if (last_line !~ /\}[[:space:]]*$/) exit 1 }
    # Top-level keys sit at a two-space indent; only "packages" holds
    # resolved versions ("workspaces" lists the requested specs, e.g. "2").
    /^  "[^"]+"[[:space:]]*:/ {
        section = $0
        sub(/^  "/, "", section)
        sub(/".*/, "", section)
    }
    section != "packages" { next }
    # Remote tarball: ["pkg@https://.../<base>-<version>.tgz", ...]. bun
    # records no version, so read it from the file name; skip it otherwise.
    match($0, /\["[^"]+@https?:[^"]*"/) {
        temp = substr($0, RSTART + 2, RLENGTH - 3)
        idx = index(substr(temp, 2), "@")
        pkg_name = substr(temp, 1, idx)
        file = substr(temp, idx + 2)
        sub(/[?#].*/, "", file)
        sub(/.*\//, "", file)
        sub(/\.(tgz|tar\.gz)$/, "", file)
        base = pkg_name
        sub(/.*\//, "", base)
        if (substr(file, 1, length(base) + 1) == base "-") {
            version = substr(file, length(base) + 2)
            if (version ~ /^[0-9]/) print pkg_name "|" version
        }
        next
    }
    # Package entries: "key": ["pkg@version", ...]. Only the first element of
    # an entry names the installed version: the dependencies and
    # peerDependencies objects that follow it list requested specs
    # ("minimist": "0.0.8" under mkdirp), never installed versions.
    match($0, /^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*\["[^"]+@[0-9][^"]*"/) {
        temp = substr($0, RSTART, RLENGTH)
        sub(/^.*\["/, "", temp)
        sub(/"$/, "", temp)
        # Split at last @
        idx = 0
        for (i=length(temp); i>0; i--) {
            if (substr(temp, i, 1) == "@") { idx = i; break }
        }
        if (idx > 1) print substr(temp, 1, idx-1) "|" substr(temp, idx+1)
        next
    }
    # An entry that names nothing after the package: its version is missing.
    match($0, /^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*\["@?[^"@]+@?"/) {
        temp = substr($0, RSTART, RLENGTH - 1)
        sub(/^.*\["/, "", temp)
        sub(/@$/, "", temp)
        print temp "|"
    }
    ' "$1" 2>/dev/null | sort -u
}

# deno.lock. Only the keys of the npm package map name installed npm packages:
# "npm" (lockfile v4/v5), "packages"."npm" (v3) and "npm"."packages" (v2).
# jsr packages, specifiers and remote URLs sit in sibling sections and are not
# npm packages. json_structural_lines makes the layout (pretty or compact)
# irrelevant: an object opens at the end of its record.
deno_lock_packages() {
    set -o pipefail
    json_structural_lines "$1" 2>/dev/null | awk '
    {
        rec = $0
        sub(/[[:space:]]+$/, "", rec)
        if (rec == "}" || rec == "]") { if (depth > 0) depth--; next }
        last = substr(rec, length(rec))
        if (last != "{" && last != "[") next
        key = ""
        if (match(rec, /^[[:space:]]*"[^"]*"[[:space:]]*:/)) {
            key = substr(rec, RSTART, RLENGTH)
            sub(/^[[:space:]]*"/, "", key)
            sub(/"[[:space:]]*:$/, "", key)
        }
        in_npm = (depth == 2 && stack[2] == "npm") ||
            (depth == 3 && stack[2] == "packages" && stack[3] == "npm") ||
            (depth == 3 && stack[2] == "npm" && stack[3] == "packages")
        # Name/version split at the first "@" after the scope marker.
        # Package names may contain "_" (string_decoder): only the
        # version carries the "_peer@x" suffix, so strip it there.
        at_idx = index(substr(key, 2), "@")
        if (in_npm && last == "{" && at_idx > 0) {
            pkg_name = substr(key, 1, at_idx)
            version = substr(key, at_idx + 2)
            sub(/_.*/, "", version)
            if (version ~ /^[0-9]/) print pkg_name "|" version
        } else if (in_npm && last == "{" && key != "" && key != "specifiers" && key != "packages") {
            print key "|"
        }
        stack[++depth] = key
    }
    ' | sort -u
}

# Export vulnerabilities to JSON format
# Output includes package name, version, severity, GHSA, CVE, and source
