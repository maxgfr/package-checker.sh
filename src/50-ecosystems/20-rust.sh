# Shared TOML "[[package]]" lockfile parser.
#
# Handles Cargo.lock (v3/v4) today; the same block shape (name = "..." /
# version = "..." pairs inside [[package]] tables, keys in any order, plus
# arbitrary other keys like source/checksum/dependencies to ignore) is reused
# by poetry.lock, uv.lock and pdm.lock (registered by the Python task).
#
# HARDENING (subtable gap): name/version are only captured while INSIDE a
# top-level [[package]] table — i.e. between a `[[package]]` header and the NEXT
# `[`-prefixed header of ANY kind. Entering a subtable such as
# [package.dependencies] / [package.extras] / [package.source] (or [metadata],
# etc.) closes the capture window, so a dependency literally keyed `name` or
# `version` inside a subtable can never leak a bogus pair.
#
# LOCAL PROJECTS: uv.lock lists the project being locked as a [[package]] with
# source = { editable = "." } or { virtual = "." }; such entries are skipped.
#
# NORMALIZATION: when eco = pypi, package names are PEP 503-normalized
# (lowercase; runs of - _ . collapsed to a single -) so they line up with the
# normalized feed names. cargo names are left untouched.
analyze_toml_pkg_lock() {
    local lockfile="$1"
    local eco="${2:-cargo}"

    # Track vulnerabilities found in this file
    local vuln_count_before=${#VULNERABLE_PACKAGES[@]}

    # Use awk to extract all packages in one pass (POSIX-compatible)
    local packages
    packages=$(set -o pipefail; awk '
    # The value of a "key = value" line: a basic ("x") or literal string.
    function toml_string(line,   quote, end) {
        sub(/^[^=]*=[[:space:]]*/, "", line)
        quote = substr(line, 1, 1)
        if (quote != "\"" && quote != "\047") return ""
        line = substr(line, 2)
        end = index(line, quote)
        return end ? substr(line, 1, end - 1) : ""
    }
    function emit_pkg() {
        if (pkg_name != "" && pkg_version != "" && !local_pkg) {
            print pkg_name "|" pkg_version
        }
        pkg_name = ""
        pkg_version = ""
        local_pkg = 0
    }
    NR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
    # Start of a new [[package]] block: flush, then open the capture window.
    /^[[:space:]]*\[\[packages?\]\][[:space:]]*(#.*)?$/ {
        emit_pkg()
        in_pkg = 1
        next
    }
    # ANY other bracketed header (single-bracket subtable like
    # [package.dependencies], [metadata], or a different [[...]] array) flushes
    # and CLOSES the capture window until the next [[package]].
    /^[[:space:]]*\[/ {
        emit_pkg()
        in_pkg = 0
        next
    }
    in_pkg && /^[[:space:]]*name[[:space:]]*=/ {
        pkg_name = toml_string($0)
        next
    }
    # uv.lock records the project itself (and workspace members) with an
    # editable or virtual source: local code, not a published release.
    in_pkg && /^[[:space:]]*source[[:space:]]*=[[:space:]]*\{.*(editable|virtual)[[:space:]]*=/ {
        local_pkg = 1
        next
    }
    in_pkg && /^[[:space:]]*version[[:space:]]*=/ {
        pkg_version = toml_string($0)
        next
    }
    END { emit_pkg() }
    ' "$lockfile" 2>/dev/null | sort -u) || { report_parser_failure "$lockfile"; return 0; }

    # Process extracted packages
    while IFS='|' read -r pkg_name version; do
        [ -z "$pkg_name" ] || [ -z "$version" ] && continue
        # PEP 503 name normalization for pypi locks (cargo names untouched).
        if [ "$eco" = "pypi" ]; then
            _pypi_normalize_name "$pkg_name"
            pkg_name="$PEP503_NAME"
        fi
        check_vulnerability "$eco" "$pkg_name" "$version" "$lockfile" || true
    done <<< "$packages"

    # Check if vulnerabilities were found in this file
    local vuln_count_after=${#VULNERABLE_PACKAGES[@]}
    if [ "$vuln_count_after" -eq "$vuln_count_before" ]; then
        report_no_finding "$lockfile"
    fi
}
