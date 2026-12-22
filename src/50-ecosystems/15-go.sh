# Go module dependency parsers.
#
# Two registry rows feed these:
#   go.sum -> analyze_go_sum   (authoritative: the full transitive build list)
#   go.mod -> analyze_go_mod   (fallback ONLY when no go.sum beside it lists a module)
#
# Canonical package identity is the full, case-sensitive module path (matching
# the golang feed emission, e.g. pkg:golang/golang.org/x/text@...). Versions are
# normalized to bare semver (leading `v` stripped) so exact-version and range
# matching line up with the feeds.

# Parse a go.sum file. Each module contributes up to two lines:
#   <module> <version> h1:<hash>
#   <module> <version>/go.mod h1:<hash>
# The `/go.mod` lines duplicate the module@version pair, so they are skipped.
# go.sum also !-escapes uppercase letters in module paths
# (github.com/!burnt!sushi/toml == github.com/BurntSushi/toml); those are decoded
# back before matching.
analyze_go_sum() {
    local lockfile="$1"
    local eco="${2:-golang}"

    local vuln_count_before=${#VULNERABLE_PACKAGES[@]}

    local packages
    packages=$(go_sum_packages "$lockfile") || { report_parser_failure "$lockfile"; return 0; }

    while IFS='|' read -r pkg_name version; do
        [ -z "$pkg_name" ] || [ -z "$version" ] && continue
        check_vulnerability "$eco" "$pkg_name" "$version" "$lockfile" || true
    done <<< "$packages"

    local vuln_count_after=${#VULNERABLE_PACKAGES[@]}
    if [ "$vuln_count_after" -eq "$vuln_count_before" ]; then
        echo -e "${GREEN}✓ [$lockfile] No vulnerabilities found${NC}"
    fi
}

# "module|version" lines of a go.sum.
go_sum_packages() {
    set -o pipefail
    awk '
    # Decode go.sum !-escaping: "!x" -> uppercase X (module paths only).
    function decode_bang(s,   out, i, c, n) {
        out = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "!" && i < n) {
                i++
                out = out toupper(substr(s, i, 1))
            } else {
                out = out c
            }
        }
        return out
    }
    NR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
    {
        if ($0 ~ /^[[:space:]]*$/) next     # blank lines
        mod = $1
        ver = $2
        if (ver !~ /^v[0-9]/ || $3 !~ /^h1:/) next   # not a go.sum entry
        if (ver ~ /\/go\.mod$/) next        # skip duplicate /go.mod entries
        sub(/^v/, "", ver)                  # normalize to bare semver
        mod = decode_bang(mod)
        print mod "|" ver
    }
    ' "$1" 2>/dev/null | sort -u
}

# True when the go.sum of DIR is scanned and lists modules: it then covers the
# go.mod beside it. An empty, unreadable or skipped one covers nothing.
go_sum_covers() {
    local sum="$1/go.sum"
    case $'\n'"$LOCKFILES"$'\n' in *$'\n'"$sum"$'\n'*) ;; *) return 1 ;; esac
    [ -r "$sum" ] && lockfile_recognized "$sum" && [ -n "$(go_sum_packages "$sum")" ]
}

# Parse a go.mod file. FALLBACK ONLY: when the go.sum next to this go.mod lists
# modules (see go_sum_covers), analyze_go_sum already covers the (larger,
# transitive) build list, so bail out silently to avoid double reporting.
#
# Handles both require forms:
#   require mod vX.Y.Z
#   require (
#       mod vX.Y.Z
#       mod vX.Y.Z // indirect
#   )
# `// ...` comments are stripped; module/go/toolchain/replace/exclude directives
# are ignored. go.mod module paths are NOT !-escaped (unlike go.sum).
analyze_go_mod() {
    local lockfile="$1"
    local eco="${2:-golang}"

    # If a go.sum with modules sits beside this go.mod, it is authoritative.
    local godir="${lockfile%/*}"
    [ "$godir" = "$lockfile" ] && godir="."
    if go_sum_covers "$godir"; then
        LOCKFILE_SKIPPED=1
        return 0
    fi

    local vuln_count_before=${#VULNERABLE_PACKAGES[@]}

    local packages
    packages=$(set -o pipefail; awk '
    # Requirements are collected first: a replace directive anywhere in the
    # file decides which module version is actually built.
    function add_require(line,   a, n) {
        n = split(line, a, " ")
        if (n >= 2) required[a[1]] = a[2]
    }
    # "old [version] => new [version]". A replacement without a version is a
    # local directory: what it holds is unknown, as in go.sum (no entry).
    function add_replace(line,   pos, a, b, na, nb, key) {
        pos = index(line, "=>")
        if (!pos) return
        na = split(substr(line, 1, pos - 1), a, " ")
        nb = split(substr(line, pos + 2), b, " ")
        if (na < 1 || nb < 1) return
        key = a[1] (na >= 2 ? "@" a[2] : "")
        new_path[key] = b[1]
        new_version[key] = (nb >= 2 ? b[2] : "")
    }
    NR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
    {
        line = $0
        sub(/\/\/.*$/, "", line)            # strip trailing // comment
        gsub(/^[[:space:]]+/, "", line)
        gsub(/[[:space:]]+$/, "", line)
        if (line == "") next

        if (block != "") {
            if (line ~ /^\)/) { block = ""; next }
            if (block == "require") add_require(line)
            else if (block == "replace") add_replace(line)
            next
        }

        if (line ~ /^(require|replace|exclude|retract)[[:space:]]*\(/) {
            block = line
            sub(/[[:space:]]*\(.*$/, "", block)
            next
        }
        if (line ~ /^require[[:space:]]+/) {
            sub(/^require[[:space:]]+/, "", line)
            add_require(line)
        } else if (line ~ /^replace[[:space:]]+/) {
            sub(/^replace[[:space:]]+/, "", line)
            add_replace(line)
        }
        # module / go / toolchain / exclude / retract directives: ignored
    }
    END {
        for (path in required) {
            version = required[path]
            key = path "@" version
            if (!(key in new_path)) key = path
            name = path
            if (key in new_path) {
                if (new_version[key] == "") continue
                name = new_path[key]
                version = new_version[key]
            }
            sub(/^v/, "", version)
            print name "|" version
        }
    }
    ' "$lockfile" 2>/dev/null | sort -u) || { report_parser_failure "$lockfile"; return 0; }

    while IFS='|' read -r pkg_name version; do
        [ -z "$pkg_name" ] || [ -z "$version" ] && continue
        check_vulnerability "$eco" "$pkg_name" "$version" "$lockfile" || true
    done <<< "$packages"

    local vuln_count_after=${#VULNERABLE_PACKAGES[@]}
    if [ "$vuln_count_after" -eq "$vuln_count_before" ]; then
        echo -e "${GREEN}✓ [$lockfile] No vulnerabilities found${NC}"
    fi
}

# Annotate the Go findings with govulncheck's call analysis (--go-reachability):
# VULN_REACHABILITY["dir|golang:module@version"] is "called" when one of the
# module's findings reaches a vulnerable function from the code of the Go
# module in dir, else "not called". govulncheck runs once per go.mod directory whose go.sum or
# go.mod has a finding; a module it says nothing about stays unannotated. In its JSON stream, the first frame
# of a finding's trace is the vulnerable module, and names a function only when
# the code calls it. A missing govulncheck or a failed run only warns: the
# scan result never depends on it.
go_reachability() {
    local vuln file eco dir dirs=""
    for vuln in "${VULNERABLE_PACKAGES[@]}"; do
        IFS='|' read -r file eco _ <<< "$vuln"
        [ "$eco" = golang ] || continue
        finding_dir "$file"
        dir="$FINDING_DIR"
        [ -f "$dir/go.mod" ] || continue
        case $'\n'"$dirs"$'\n' in *$'\n'"$dir"$'\n'*) ;; *) dirs+="${dirs:+$'\n'}$dir" ;; esac
    done
    [ -n "$dirs" ] || return 0
    if ! command -v govulncheck > /dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  --go-reachability: govulncheck not found (go install golang.org/x/vuln/cmd/govulncheck@latest); Go findings are not annotated${NC}"
        return 0
    fi

    local out err rc annotations module state
    while IFS= read -r dir; do
        out=$(mktemp) || return 0
        register_temp_file "$out"
        err=$(mktemp) || return 0
        register_temp_file "$err"
        echo "🔎 Checking Go reachability with govulncheck in $dir..."
        rc=0
        govulncheck -C "$dir" -format json ./... > "$out" 2> "$err" || rc=$?
        # 3 means "vulnerabilities found" in text mode; JSON mode exits 0.
        if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
            echo -e "${YELLOW}⚠️  govulncheck failed in $dir (exit $rc): $(head -n 1 "$err"); its Go findings are not annotated${NC}"
            continue
        fi
        annotations=$(json_structural_lines "$out" | awk "$AWK_FEED_LIB$AWK_JSON_PATH"'
        {
            jp_step($0)
            if (JP_EVENT == "open" && JP_PATH == "/#/finding/trace") frame = 0
            else if (JP_EVENT == "open" && JP_PATH == "/#/finding/trace/#") frame++
            else if (JP_EVENT == "scalar" && JP_PATH == "/#/finding/trace/#" && frame == 1) {
                if (JP_KEY == "module") module = JP_VAL
                else if (JP_KEY == "version") version = JP_VAL
                else if (JP_KEY == "function" && JP_VAL != "") called = 1
            } else if (JP_EVENT == "close" && JP_PATH == "/#/finding") {
                if (module != "" && version != "") {
                    sub(/^v/, "", version)
                    key = module "@" version
                    if (called) state[key] = "called"
                    else if (!(key in state)) state[key] = "not called"
                }
                module = version = ""
                called = 0
            }
        }
        END { for (key in state) print key "|" state[key] }
        ')
        while IFS='|' read -r module state; do
            [ -n "$module" ] || continue
            VULN_REACHABILITY["$dir|golang:$module"]="$state"
        done <<< "$annotations"
    done <<< "$dirs"
}

# Directory of a finding's file, in FINDING_DIR.
finding_dir() {
    FINDING_DIR="${1%/*}"
    [ "$FINDING_DIR" != "$1" ] || FINDING_DIR="."
}

# Reachability of one occurrence (file, eco:name@version) in REACHABILITY,
# empty when govulncheck said nothing about it.
reachability_of() {
    finding_dir "$1"
    REACHABILITY="${VULN_REACHABILITY[$FINDING_DIR|$2]:-}"
}
