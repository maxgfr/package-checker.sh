# Severity rank used to compare and count advisories (sets SEV_RANK).
# GHSA spells medium "moderate".
severity_rank() {
    case "${1,,}" in
        critical) SEV_RANK=4 ;;
        high) SEV_RANK=3 ;;
        medium|moderate) SEV_RANK=2 ;;
        low) SEV_RANK=1 ;;
        *) SEV_RANK=0 ;;
    esac
}

# Collect the advisories attached to a matched version/range into the
# caller's adv_list (records "severity;ghsa;cve;source;fix;id") and adv_ids
# (identity -> index). GHSA and OSV describe the same advisory in two records:
# records sharing a GHSA id, a CVE or an OSV id merge into one entry whose
# sources accumulate ("ghsa, osv") and whose missing fields are filled in.
# Two different GHSA ids never merge.
record_matching_advisories() {
    local lookup_key="$1"
    local records="${VULN_RECORDS[$lookup_key]:-}"
    local record severity ghsa cve source fix id idx key
    local s0 g0 c0 src0 f0 i0
    [ -n "$records" ] || records=";;;;;"
    while IFS= read -r record; do
        [ -n "$record" ] || continue
        IFS=';' read -r severity ghsa cve source fix id <<< "$record"
        idx=""
        if [ -n "$ghsa$cve$id" ]; then
            for key in ${ghsa:+"ghsa:$ghsa"} ${cve:+"cve:$cve"} ${id:+"id:$id"}; do
                [ -n "${adv_ids[$key]+x}" ] || continue
                idx="${adv_ids[$key]}"
                IFS=';' read -r s0 g0 c0 src0 f0 i0 <<< "${adv_list[$idx]}"
                if [ -n "$ghsa" ] && [ -n "$g0" ] && [ "$ghsa" != "$g0" ]; then
                    idx=""
                    continue
                fi
                break
            done
        elif [ -n "${adv_ids[record:$record]+x}" ]; then
            continue
        fi
        if [ -z "$idx" ]; then
            idx=${#adv_list[@]}
            adv_list+=("$record")
            [ -n "$ghsa$cve$id" ] || adv_ids["record:$record"]="$idx"
        else
            IFS=';' read -r s0 g0 c0 src0 f0 i0 <<< "${adv_list[$idx]}"
            severity_rank "$s0"; local rank0=$SEV_RANK
            severity_rank "$severity"
            [ "$SEV_RANK" -gt "$rank0" ] || severity="$s0"
            case ", $src0, " in
                *", $source, "*) source="$src0" ;;
                *) source="${src0:+$src0${source:+, }}$source" ;;
            esac
            # Both ranges hold the version: only the higher bound leaves both.
            if [ -n "$f0" ] && [ -n "$fix" ]; then
                compare_versions_eco "$CHECK_ECO" "$fix" "$f0"
                [ "$COMPARE_RESULT" != 1 ] || f0="$fix"
            fi
            adv_list[$idx]="$severity;${g0:-$ghsa};${c0:-$cve};$source;${f0:-$fix};${i0:-$id}"
            IFS=';' read -r severity ghsa cve source fix id <<< "${adv_list[$idx]}"
        fi
        for key in ${ghsa:+"ghsa:$ghsa"} ${cve:+"cve:$cve"} ${id:+"id:$id"}; do
            adv_ids["$key"]="$idx"
        done
    done <<< "$records"
}

# Store the merged advisories of one finding. VULN_ADVISORIES keeps them all
# ("rec||rec"); the VULN_METADATA_* summary uses the most severe advisory and
# VULN_METADATA_FIX the highest fixed version (the one that fixes them all),
# empty when an advisory has no known fix.
finalize_advisories() {
    local result_key="$1" rec joined="" best="" best_rank=-1 fixed="" unfixed=false
    local severity ghsa cve source fix id
    for rec in "${adv_list[@]}"; do
        joined+="${joined:+||}$rec"
        IFS=';' read -r severity ghsa cve source fix id <<< "$rec"
        severity_rank "$severity"
        if [ "$SEV_RANK" -gt "$best_rank" ]; then best_rank=$SEV_RANK; best="$rec"; fi
        if [ -n "$fix" ]; then
            if [ -z "$fixed" ]; then
                fixed="$fix"
            else
                compare_versions_eco "$CHECK_ECO" "$fix" "$fixed"
                [ "$COMPARE_RESULT" != 1 ] || fixed="$fix"
            fi
        else
            unfixed=true
        fi
    done
    [ "$unfixed" = false ] || fixed=""
    VULN_ADVISORIES["$result_key"]="$joined"
    IFS=';' read -r severity ghsa cve source fix id <<< "$best"
    VULN_METADATA_SEVERITY["$result_key"]="$severity"
    VULN_METADATA_GHSA["$result_key"]="$ghsa"
    VULN_METADATA_CVE["$result_key"]="$cve"
    VULN_METADATA_SOURCE["$result_key"]="$source"
    VULN_METADATA_FIX["$result_key"]="$fixed"
}

# Canonical form of a user-supplied package name for an ecosystem (the form
# the lockfile parsers and feeds use). Sets CANON_NAME.
canonical_package_name() {
    case "$1" in
        pypi) _pypi_normalize_name "$2"; CANON_NAME="$PEP503_NAME" ;;
        nuget|composer|githubactions) CANON_NAME="${2,,}" ;;
        # groupId/artifactId (purl form) -> groupId:artifactId (lockfile form)
        maven) CANON_NAME="${2//\//:}" ;;
        swift)
            local n="${2,,}"
            n="${n#*://}"; n="${n%/}"; n="${n%.git}"
            CANON_NAME="$n" ;;
        *) CANON_NAME="$2" ;;
    esac
}

# With --package-name: the last file that holds the package, and its versions.
LOOKUP_FILE="" LOOKUP_VERSIONS=""
# The version or range of --package-version, "*" without one, and the last file
# that holds a matching version no advisory affects.
LOOKUP_WANTED="" LOOKUP_MATCH_FILE=""

# Say that FILE holds a version the lookup asked for. Being searched for makes
# no version vulnerable: this is not a finding. Args: name version file.
report_lookup_match() {
    local name="$1" version="$2" file="$3" wanted="any version"
    [ -n "$LOOKUP_WANTED" ] && [ "$file" != "--package-name" ] || return 0
    if [ "$LOOKUP_WANTED" != "*" ]; then
        if is_version_range "$LOOKUP_WANTED"; then
            version_in_range "$version" "$LOOKUP_WANTED" || return 0
        else
            version_matches_vulnerable "$version" "$LOOKUP_WANTED" || return 0
        fi
        wanted="matches $LOOKUP_WANTED"
    fi
    LOOKUP_MATCH_FILE="$file"
    echo -e "${BLUE}ℹ️  [$file] $name@$version found ($wanted): no loaded advisory affects it${NC}"
}

# True when FILE names the looked-up package as a whole word (in any case, with
# - _ . alike): a manifest can list it without a version to check.
lookup_name_in_file() {
    local needle="${PACKAGE_FILTER#*:}"
    # A pom.xml names the group and the artifact apart.
    [ "${PACKAGE_FILTER%%:*}" != maven ] || needle="${needle##*:}"
    LOOKUP_NEEDLE="$needle" LC_ALL=C awk '
    BEGIN {
        needle = tolower(ENVIRON["LOOKUP_NEEDLE"]); gsub(/[_.]/, "-", needle)
        size = length(needle); path = index(needle, "/") > 0
        if (!size) exit
    }
    {
        line = tolower($0); gsub(/[.]git/, "", line); gsub(/[_.]/, "-", line)
        while ((at = index(line, needle)) > 0) {
            before = at > 1 ? substr(line, at - 1, 1) : ""
            after = substr(line, at + size, 1)
            if (before !~ /[a-z0-9@-]/ && (path || before != "/") && after !~ /[a-z0-9\/-]/) { found = 1; exit }
            line = substr(line, at + size)
        }
    }
    END { exit !found }' "$1" 2>/dev/null
}

# Say that a file has no finding. A --package-name lookup checked one package
# only: name it, or say that the file does not hold it.
report_no_finding() {
    local file="$1" name="${PACKAGE_FILTER:-}"
    if [ -z "$name" ]; then
        echo -e "${GREEN}✓ [$file] No vulnerabilities found${NC}"
        return 0
    fi
    name="${name#*:}"
    if [ "$LOOKUP_MATCH_FILE" = "$file" ]; then
        return 0 # said by report_lookup_match
    elif [ "$LOOKUP_FILE" = "$file" ]; then
        echo -e "${GREEN}✓ [$file] $name@$LOOKUP_VERSIONS: no known vulnerability (only $name was checked)${NC}"
    elif lookup_name_in_file "$file"; then
        echo -e "${YELLOW}⚠️  [$file] $name is named in this file, but no ${PACKAGE_FILTER%%:*} version of it could be checked${NC}"
    else
        echo -e "${BLUE}ℹ️  [$file] $name not found in this file${NC}"
    fi
}

# Go module paths of the loaded advisories, by lowercase form: the purl
# specification lowercases them, so an SBOM or a Trivy report names
# github.com/burntsushi/toml what advisories and go.sum call
# github.com/BurntSushi/toml. Rebuilt when a source was loaded since.
declare -A GO_ADVISORY_PATHS=()
GO_ADVISORY_TABLES=""
index_go_advisory_paths() {
    local tables="${#VULN_EXACT_LOOKUP[@]}:${#VULN_RANGE_LOOKUP[@]}" key path
    [ "$tables" != "$GO_ADVISORY_TABLES" ] || return 0
    GO_ADVISORY_TABLES="$tables"
    GO_ADVISORY_PATHS=()
    for key in "${!VULN_EXACT_LOOKUP[@]}" "${!VULN_RANGE_LOOKUP[@]}"; do
        [[ "$key" == golang:* ]] || continue
        path="${key#golang:}"
        case " ${GO_ADVISORY_PATHS[${path,,}]:-} " in
            *" $path "*) ;;
            *) GO_ADVISORY_PATHS["${path,,}"]+=" $path" ;;
        esac
    done
}

# Note a range of a source that did not match a package found in the project.
# When a part of it cannot be read, "no match" says nothing about the package:
# the scan is incomplete. Read once per ecosystem and range. A value with a
# slash is a branch name that OSV lists among versions ("archive/1.0.x").
declare -A NOTED_RANGES=()
note_unmatched_range() {
    local name="$1" range="$2" key="${CHECK_ECO:-npm}|$2"
    [ -z "${NOTED_RANGES[$key]+x}" ] || return 0
    NOTED_RANGES["$key"]=1
    [[ "$range" != */* ]] || return 0
    range_bounds "$range" || INCOMPLETE_REASONS+=("the range '$range' of a source cannot be read: $name was not checked against it")
}

# Probe ecosystem-specific and wildcard feeds without cross-ecosystem leakage.
# Args: ecosystem package version source-file. With --package-name, only that
# package (PACKAGE_FILTER = "eco:name") is reported. With CHECK_AS_RANGE=true the
# version is a range (--package-version '^4.17.0'): an advisory matches when it
# affects some version of that range.
# CHECKED_VERSIONS keeps the message of each eco:name@version already compared,
# empty when no advisory affects it: the lockfiles of a repository name the same
# packages. The sources are all loaded before the first check.
CHECK_AS_RANGE=false
declare -A CHECKED_VERSIONS=()
check_vulnerability() {
    local eco="$1" name="$2" version="$3" source="$4"
    CHECKED_PACKAGE_COUNT=$(( ${CHECKED_PACKAGE_COUNT:-0} + 1 ))
    if [ -n "${PACKAGE_FILTER:-}" ] && [ "$eco:$name" != "$PACKAGE_FILTER" ]; then
        return 1
    fi
    if [ -n "${PACKAGE_FILTER:-}" ]; then
        # What report_no_finding says of this file.
        [ "$LOOKUP_FILE" = "$source" ] || LOOKUP_VERSIONS=""
        LOOKUP_FILE="$source"
        case ", $LOOKUP_VERSIONS, " in
            *", $version, "*) ;;
            *) LOOKUP_VERSIONS="${LOOKUP_VERSIONS:+$LOOKUP_VERSIONS, }$version" ;;
        esac
    fi
    CHECK_ECO="$eco"
    # Most installed packages have no advisory. Avoid allocating per-advisory
    # maps and parsing four empty lists for every such dependency in a lockfile.
    # Wildcard sources (CSV, JSON, reports without a purl) keep names as their
    # author wrote them: they are keyed by a loose form (lowercase, runs of
    # - _ . as one "-", see loose_name in AWK_FEED_LIB), probed the same way.
    local loose="${name,,}"
    loose="${loose//[_.]/-}"
    while [[ "$loose" == *--* ]]; do loose="${loose//--/-}"; done
    local -a go_paths=()
    if [ "$eco" = golang ]; then
        index_go_advisory_paths
        read -ra go_paths <<< "${GO_ADVISORY_PATHS[${name,,}]:-}"
    fi
    if [ ${#go_paths[@]} -eq 0 ] &&
        [ -z "${VULN_EXACT_LOOKUP[$eco:$name]+x}" ] &&
        [ -z "${VULN_RANGE_LOOKUP[$eco:$name]+x}" ] &&
        [ -z "${VULN_EXACT_LOOKUP[*:$loose]+x}" ] &&
        [ -z "${VULN_RANGE_LOOKUP[*:$loose]+x}" ]; then
        report_lookup_match "$name" "$version" "$source"
        return 1
    fi
    local result_key="${eco}:${name}@${version}"
    local -a probe_keys=("${eco}:${name}")
    [ "$eco" = "*" ] || probe_keys+=("*:${loose}")
    local pk
    for pk in "${go_paths[@]}"; do
        [ "$pk" = "$name" ] || probe_keys+=("golang:$pk")
    done
    local candidate lookup_key message="" found=false known=false
    if [ "$CHECK_AS_RANGE" = false ] && [ -n "${CHECKED_VERSIONS[$result_key]+x}" ]; then
        known=true
        message="${CHECKED_VERSIONS[$result_key]}"
        [ -z "$message" ] || found=true
        probe_keys=()
    fi
    local -a candidates
    local -A seen_candidates=() adv_ids=()
    local -a adv_list=()
    local collect=true
    [ -z "${VULN_ADVISORIES[$result_key]+x}" ] || collect=false

    for pk in "${probe_keys[@]}"; do
        IFS='|' read -ra candidates <<< "${VULN_EXACT_LOOKUP[$pk]:-}"
        for candidate in "${candidates[@]}"; do
            [ -n "$candidate" ] || continue
            lookup_key="${pk}@${candidate}"
            [ -z "${seen_candidates[$lookup_key]+x}" ] || continue
            seen_candidates["$lookup_key"]=1
            if [ "$CHECK_AS_RANGE" = true ]; then
                version_in_range "$candidate" "$version" || continue
                [ "$found" = true ] || message="(range with a vulnerable version: $candidate)"
                found=true
                [ "$collect" = false ] || record_matching_advisories "$lookup_key"
            elif version_matches_vulnerable "$version" "$candidate"; then
                if [ "$found" = false ]; then
                    if [ "$version" = "$candidate" ]; then
                        message="(vulnerable)"
                    else
                        message="(vulnerable - pre-release of $candidate)"
                    fi
                fi
                found=true
                if [ "$collect" = true ]; then
                    record_matching_advisories "$lookup_key"
                fi
            fi
        done

        # Newlines separate complete ranges, preserving OR (||) expressions.
        while IFS= read -r candidate; do
            [ -n "$candidate" ] || continue
            lookup_key="${pk}:${candidate}"
            [ -z "${seen_candidates[$lookup_key]+x}" ] || continue
            seen_candidates["$lookup_key"]=1
            if [ "$CHECK_AS_RANGE" = true ]; then
                ranges_overlap "$version" "$candidate" || { note_unmatched_range "$name" "$candidate"; continue; }
                [ "$found" = true ] || message="(range with vulnerable versions: $candidate)"
                found=true
                [ "$collect" = false ] || record_matching_advisories "$lookup_key"
            elif version_in_range "$version" "$candidate"; then
                if [ "$found" = false ]; then
                    message="(vulnerable - matches range: $candidate)"
                fi
                found=true
                if [ "$collect" = true ]; then
                    record_matching_advisories "$lookup_key"
                fi
            else
                note_unmatched_range "$name" "$candidate"
            fi
        done <<< "${VULN_RANGE_LOOKUP[$pk]:-}"
    done

    [ "$known" = true ] || [ "$CHECK_AS_RANGE" = true ] || CHECKED_VERSIONS["$result_key"]="$message"
    if [ "$found" = true ]; then
        [ "$collect" = false ] || finalize_advisories "$result_key"
        echo -e "${RED}⚠️  [$source] $name@$version $message${NC}"
        FOUND_VULNERABLE=1
        VULNERABLE_PACKAGES+=("$source|$eco|$name@$version")
        return 0
    fi
    report_lookup_match "$name" "$version" "$source"
    return 1
}
