# ============================================================================
# Ecosystem registry — single source of truth for lockfile discovery/dispatch.
#
# Each entry: "basename|purl-type|parser-function|type-alias"
#   basename        exact lockfile filename matched with `find -name`
#   purl-type       ecosystem namespace passed to check_vulnerability and used
#                   to resolve per-ecosystem default feeds (ghsa-<eco>.purl)
#   parser-function analyzer invoked as: <fn> <lockfile> <purl-type>
#   type-alias      user-facing name for --lockfile-types / --ecosystems
#
# Support for a new ecosystem is added by APPENDING one line here (plus the
# matching parser file). Keep the npm rows first so the derived find-pattern
# order stays byte-identical to the legacy hardcoded list.
#
# GitHub Actions is discovered by PATH (.github/workflows/*.yml|*.yaml), not by
# a fixed lockfile basename, so it is declared in the parallel
# PATH_ECOSYSTEM_REGISTRY below — NOT as a row in this table, whose derivations
# all assume a fixed filename (find `-name`, basename dispatch, and the GitHub
# code-search filename list). This file is the ONE place both registries live;
# discover_project_files and the main() dispatch loop special-case path entries
# via path_ecosystem_match (parser: src/50-ecosystems/60-actions.sh).
# ============================================================================
ECOSYSTEM_REGISTRY=(
    "package-lock.json|npm|analyze_package_lock|npm"
    "npm-shrinkwrap.json|npm|analyze_package_lock|npm"
    "yarn.lock|npm|analyze_yarn_lock|yarn"
    "pnpm-lock.yaml|npm|analyze_pnpm_lock|pnpm"
    "bun.lock|npm|analyze_bun_lock|bun"
    "bun.lockb|npm|analyze_bun_lockb|bun"
    "deno.lock|npm|analyze_deno_lock|deno"
    "Cargo.lock|cargo|analyze_toml_pkg_lock|rust"
    "go.sum|golang|analyze_go_sum|go"
    "go.mod|golang|analyze_go_mod|go"
    "requirements.txt|pypi|analyze_requirements_txt|python"
    "poetry.lock|pypi|analyze_toml_pkg_lock|python"
    "uv.lock|pypi|analyze_toml_pkg_lock|python"
    "pdm.lock|pypi|analyze_toml_pkg_lock|python"
    "pylock.toml|pypi|analyze_toml_pkg_lock|python"
    "Pipfile.lock|pypi|analyze_pipfile_lock|python"
    "Gemfile.lock|gem|analyze_gemfile_lock|ruby"
    "gems.locked|gem|analyze_gemfile_lock|ruby"
    "composer.lock|composer|analyze_composer_lock|php"
    "gradle.lockfile|maven|analyze_gradle_lockfile|maven"
    "pom.xml|maven|analyze_pom_xml|maven"
    "packages.lock.json|nuget|analyze_nuget_lock|nuget"
    "packages.config|nuget|analyze_nuget_packages_config|nuget"
    "pubspec.lock|pub|analyze_pubspec_lock|dart"
    "mix.lock|hex|analyze_mix_lock|hex"
    "Package.resolved|swift|analyze_package_resolved|swift"
)

# ============================================================================
# Path-discovered ecosystems — the parallel to ECOSYSTEM_REGISTRY for
# ecosystems selected by a directory PATH pattern or a filename glob instead of
# a fixed lockfile basename. GitHub Actions workflow YAML lives at a well-known
# path (.github/workflows/*.yml|*.yaml) under ARBITRARY filenames, and pip
# projects split pins into requirements-*.txt or requirements/*.txt, so `find
# -name <basename>` cannot select them and `basename` cannot dispatch them. Both the find-args
# builder and the dispatcher special-case these entries (see discover_project_files
# and the analysis loop in src/90-main.sh); path_ecosystem_match() below is the
# single resolver they share.
#
# Each entry: "path-glob|name-globs|purl-type|parser-function|type-alias"
#   path-glob        find -path pattern selecting the containing directory
#   name-globs       comma-separated -name patterns (OR-ed) for the filename
#   purl-type        ecosystem namespace (as in ECOSYSTEM_REGISTRY)
#   parser-function  analyzer invoked as: <fn> <file> <purl-type>
#   type-alias       user-facing --lockfile-types / --ecosystems name
#
# NOTE: path ecosystems are deliberately absent from ecosystem_scan_filenames()
# (the GitHub org-scan search) — matching arbitrary-named workflow YAML across a
# whole repo tree via the code-search API is too noisy — so GitHub org scanning
# does not fetch workflow files. This is a documented limitation.
PATH_ECOSYSTEM_REGISTRY=(
    "*/.github/workflows/*|*.yml,*.yaml|githubactions|analyze_github_workflow|actions"
    "*|requirements-*.txt,requirements_*.txt,*-requirements.txt,*_requirements.txt,constraints.txt,constraints-*.txt|pypi|analyze_requirements_txt|python"
    "*|*-gradle.lockfile|maven|analyze_gradle_lockfile|maven"
    "*|pylock.*.toml|pypi|analyze_toml_pkg_lock|python"
    "*|*.deps.json|nuget|analyze_nuget_deps_json|nuget"
    "*/requirements/*|*.txt|pypi|analyze_requirements_txt|python"
)

# Resolve a discovered file to its path-ecosystem. Echoes "parser|eco|alias"
# for the FIRST PATH_ECOSYSTEM_REGISTRY entry whose path-glob matches $1 and one
# of whose name-globs matches its basename; returns non-zero with no output when
# nothing matches. Shared by the detection loop and the dispatcher so a workflow
# file routes to its analyzer without a basename key. `case` patterns are used
# (not filesystem globbing): the name-globs are read via IFS to avoid pathname
# expansion, and `$glob`/`$path_glob` act as pattern metacharacters in `case`.
path_ecosystem_match() {
    # NB: separate declarations — `local file=.. base=${file##*/}` would expand
    # base against file's OUTER value (bash evaluates all `local` args before
    # assigning), yielding an empty basename.
    local file="$1"
    local base="${file##*/}"
    local entry path_glob name_globs eco parser alias glob
    local -a globs
    for entry in "${PATH_ECOSYSTEM_REGISTRY[@]}"; do
        IFS='|' read -r path_glob name_globs eco parser alias <<< "$entry"
        # SC2254: $path_glob is INTENTIONALLY unquoted so it acts as a glob
        # pattern (e.g. */.github/workflows/*), not a literal string.
        # shellcheck disable=SC2254
        case "$file" in
            # The scanned directory may be the first component of the path.
            $path_glob|${path_glob#\*/}) ;;
            *) continue ;;
        esac
        IFS=',' read -ra globs <<< "$name_globs"
        for glob in "${globs[@]}"; do
            # SC2254: $glob is INTENTIONALLY unquoted so *.yml / *.yaml match as
            # patterns rather than literal filenames.
            # shellcheck disable=SC2254
            case "$base" in
                $glob) printf '%s|%s|%s\n' "$parser" "$eco" "$alias"; return 0 ;;
            esac
        done
    done
    return 1
}

# True when FILE looks like the lockfile its name announces: a saved error
# page, a git-lfs pointer or a layout of a later version is not, and reading no
# package from one must never pass for a clean project. Only the shape is
# checked (a header or an entry), never the whole grammar, and a blank file is
# accepted (`touch yarn.lock` is how a Yarn project is started).
lockfile_recognized() {
    local file="$1" pattern
    case "${file##*/}" in
        package-lock.json|npm-shrinkwrap.json)
            pattern='"(packages|dependencies)"[[:space:]]*:|"lockfileVersion"[[:space:]]*:[[:space:]]*[1-3][^0-9]' ;;
        # Yarn Classic, Yarn 2 to 4 (YAML), Yarn 6 (JSON)
        yarn.lock) pattern='^# yarn lockfile|^__metadata:|^[[:space:]]+version:?[[:space:]]|"entries"[[:space:]]*:' ;;
        pnpm-lock.yaml) pattern="^packages:|^(lockfileVersion|shrinkwrapVersion):[[:space:]]*['\"]?[1-9]([^0-9]|\$)" ;;
        bun.lock) pattern='"(packages|workspaces|lockfileVersion)"[[:space:]]*:' ;;
        deno.lock) pattern='"version"[[:space:]]*:' ;;
        Cargo.lock|poetry.lock|uv.lock|pdm.lock|pylock.toml|pylock.*.toml)
            pattern='^[[:space:]]*\[\[?(packages?|root|metadata)[].]|^(version|lock-version|package)[[:space:]]*=' ;;
        go.sum) pattern='[[:space:]]h1:' ;;
        go.mod) pattern='^(module|require)[[:space:]]' ;;
        Pipfile.lock) pattern='"(_meta|default|develop)"[[:space:]]*:' ;;
        Gemfile.lock|gems.locked) pattern='^(GEM|GIT|PATH|PLUGIN SOURCE|PLATFORMS|DEPENDENCIES)[[:space:]]*$' ;;
        composer.lock) pattern='"packages(-dev)?"[[:space:]]*:' ;;
        gradle.lockfile|*-gradle.lockfile) pattern='^#|^[^<=[:space:]]+=' ;;
        pom.xml) pattern='<([A-Za-z0-9_.-]+:)?project([[:space:]>]|$)' ;;
        packages.config) pattern='<packages([[:space:]/>]|$)' ;;
        packages.lock.json) pattern='"dependencies"[[:space:]]*:' ;;
        pubspec.lock) pattern='^(packages|sdks):' ;;
        mix.lock) pattern='%\{' ;;
        Package.resolved) pattern='"(pins|object)"[[:space:]]*:' ;;
        *.deps.json) pattern='"(libraries|targets|runtimeTarget)"[[:space:]]*:' ;;
        # Free-form text (requirements, workflows) has no header to look for.
        # Refuse what is certainly something else: a JSON or HTML answer saved
        # in its place, a git-lfs pointer, UTF-16 text.
        *)
            awk '
            NR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
            NR == 1 && (substr($0, 1, 2) == "\377\376" || substr($0, 1, 2) == "\376\377") { bad = 1; exit }
            /[^[:space:]]/ {
                bad = ($0 ~ /^[[:space:]]*[{<]/ || $0 ~ /^version https:\/\/git-lfs/ || $0 ~ /^[0-9][0-9][0-9]: /)
                exit
            }
            END { exit bad }' "$file" 2>/dev/null
            return ;;
    esac
    # A UTF-8 byte order mark may precede the first header.
    sed $'1s/^\357\273\277//' "$file" 2>/dev/null | grep -Eq -- "$pattern" && return 0
    ! grep -q '[^[:space:]]' "$file" 2>/dev/null
}

# True when FILE, from which no package could be read, does list packages that
# are published somewhere: their versions are missing or written in a way the
# parser does not know. Local projects and git checkouts have no version to
# check, and a file without dependencies is complete.
lockfile_lists_packages() {
    local file="$1" pattern
    case "${file##*/}" in
        Cargo.lock) pattern='^[[:space:]]*(source|checksum)[[:space:]]*=' ;;
        poetry.lock|uv.lock|pdm.lock|pylock.toml|pylock.*.toml)
            pattern='(registry|index)[[:space:]]*=|(hash|sha256)' ;;
        Pipfile.lock) pattern='"(hashes|index)"[[:space:]]*:' ;;
        Gemfile.lock|gems.locked)
            awk '/^[A-Za-z]/ { gem = /^GEM/ } gem && /^    [^ ]/ { found = 1 } END { exit !found }' "$file"
            return ;;
        composer.lock) pattern='"dist"[[:space:]]*:' ;;
        gradle.lockfile|*-gradle.lockfile) pattern='^[[:space:]]*[^#=[:space:]]+:[^=]*=' ;;
        packages.config) pattern='<package[[:space:]]' ;;
        packages.lock.json) pattern='"type"[[:space:]]*:[[:space:]]*"(Direct|Transitive|CentralTransitive)"' ;;
        *.deps.json) pattern='"type"[[:space:]]*:[[:space:]]*"package"' ;;
        pubspec.lock) pattern='source:[[:space:]]*"?hosted' ;;
        mix.lock) pattern='\{:hex,' ;;
        go.sum) awk 'NF && $2 !~ /\/go\.mod$/ { found = 1 } END { exit !found }' "$file"; return ;;
        *) return 1 ;;
    esac
    grep -Eq -- "$pattern" "$file"
}

# Derive the per-basename lookup tables from ECOSYSTEM_REGISTRY. Called once
# near the top of main(). Fills LOCKFILE_PARSER / LOCKFILE_ECO
# (keyed by basename) and KNOWN_LOCKFILE_ALIASES (space-separated unique list).
build_ecosystem_tables() {
    LOCKFILE_PARSER=()
    LOCKFILE_ECO=()
    KNOWN_LOCKFILE_ALIASES=""

    local entry basename eco parser alias
    for entry in "${ECOSYSTEM_REGISTRY[@]}"; do
        IFS='|' read -r basename eco parser alias <<< "$entry"
        LOCKFILE_PARSER["$basename"]="$parser"
        LOCKFILE_ECO["$basename"]="$eco"

        # Append alias to KNOWN_LOCKFILE_ALIASES only if not already present
        case " $KNOWN_LOCKFILE_ALIASES " in
            *" $alias "*) ;;
            *) KNOWN_LOCKFILE_ALIASES="${KNOWN_LOCKFILE_ALIASES:+$KNOWN_LOCKFILE_ALIASES }$alias" ;;
        esac
    done

    # Path-discovered ecosystems contribute their type-alias to the known list
    # too (so --lockfile-types actions and --ecosystems actions validate), but
    # NO basename rows in the LOCKFILE_* maps — they dispatch by path via
    # path_ecosystem_match(), not by a basename lookup.
    local pglob nglobs
    for entry in "${PATH_ECOSYSTEM_REGISTRY[@]}"; do
        IFS='|' read -r pglob nglobs eco parser alias <<< "$entry"
        case " $KNOWN_LOCKFILE_ALIASES " in
            *" $alias "*) ;;
            *) KNOWN_LOCKFILE_ALIASES="${KNOWN_LOCKFILE_ALIASES:+$KNOWN_LOCKFILE_ALIASES }$alias" ;;
        esac
    done
}

# Filenames GitHub discovery should fetch: package.json (scanned but NOT a
# registry row) followed by every registry basename, in registry order.
# Space-separated (filenames contain no spaces).
ecosystem_scan_filenames() {
    local names="package.json" entry
    for entry in "${ECOSYSTEM_REGISTRY[@]}"; do
        names="$names ${entry%%|*}"
    done
    printf '%s' "$names"
}

# Map a --ecosystems / --lockfile-types token to a purl type. Registry aliases
# resolve to their purl-type; anything else passes through unchanged (callers
# validate the result separately).
ecosystem_alias_to_purl() {
    local token="$1" entry basename eco parser alias pglob nglobs
    for entry in "${ECOSYSTEM_REGISTRY[@]}"; do
        IFS='|' read -r basename eco parser alias <<< "$entry"
        if [ "$token" = "$alias" ]; then
            printf '%s\n' "$eco"
            return 0
        fi
    done
    # Path-discovered ecosystems (e.g. actions -> githubactions).
    for entry in "${PATH_ECOSYSTEM_REGISTRY[@]}"; do
        IFS='|' read -r pglob nglobs eco parser alias <<< "$entry"
        if [ "$token" = "$alias" ]; then
            printf '%s\n' "$eco"
            return 0
        fi
    done
    printf '%s\n' "$token"
}

# Default feed filename for a (feed, eco) pair.
#   npm  -> ghsa.purl / osv.purl        (legacy names, unchanged)
#   else -> ghsa-<eco>.purl / osv-<eco>.purl
default_feed_filename() {
    local feed="$1" eco="$2"
    if [ "$eco" = "npm" ]; then
        printf '%s.purl\n' "$feed"
    else
        printf '%s-%s.purl\n' "$feed" "$eco"
    fi
}
