# Order two decimal strings of any length without shell integer overflow
# (a version part may exceed 2^63). An operand that is not all digits is
# compared as text; an empty one counts as 0. Sets DIGITS_CMP (-1/0/1).
compare_digits() {
    local a="${1:-0}" b="${2:-0}"
    if [[ "$a" == *[!0-9]* || "$b" == *[!0-9]* ]]; then
        if [[ "$a" < "$b" ]]; then DIGITS_CMP=-1
        elif [[ "$a" > "$b" ]]; then DIGITS_CMP=1
        else DIGITS_CMP=0; fi
        return
    fi
    while [[ "$a" == 0?* ]]; do a="${a#0}"; done
    while [[ "$b" == 0?* ]]; do b="${b#0}"; done
    if (( ${#a} != ${#b} )); then
        (( ${#a} < ${#b} )) && DIGITS_CMP=-1 || DIGITS_CMP=1
    elif [[ "$a" < "$b" ]]; then DIGITS_CMP=-1
    elif [[ "$a" > "$b" ]]; then DIGITS_CMP=1
    else DIGITS_CMP=0; fi
}

# Compare two semver versions
# Returns: -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2
# OPTIMIZED: Sets COMPARE_RESULT global instead of echo (avoids subshell when called)
compare_versions() {
    # Build metadata never changes version precedence.
    local v1="$1"
    local v2="$2"
    v1="${v1%%+*}"
    v2="${v2%%+*}"
    # Tags such as v1.2.3 (cargo git deps, actions, swift) carry a cosmetic 'v'.
    [[ "$v1" == [vV][0-9]* ]] && v1="${v1:1}"
    [[ "$v2" == [vV][0-9]* ]] && v2="${v2:1}"

    # Split base (x.y.z[.w...]) from the pre-release tail (first '-' onward).
    local base1="${v1%%-*}"
    local base2="${v2%%-*}"

    # --- Compare every numeric base part (missing parts count as 0) ---
    local -a parts1 parts2
    IFS='.' read -ra parts1 <<< "$base1"
    IFS='.' read -ra parts2 <<< "$base2"
    local i n1 n2 nparts=${#parts1[@]}
    [ "${#parts2[@]}" -gt "$nparts" ] && nparts=${#parts2[@]}
    [ "$nparts" -lt 3 ] && nparts=3
    for (( i = 0; i < nparts; i++ )); do
        n1="${parts1[$i]:-0}"
        n2="${parts2[$i]:-0}"
        # Decimal identifiers have no size limit in SemVer. Comparing lengths
        # then ASCII digits avoids shell integer overflow.
        while [[ "$n1" == 0* && ${#n1} -gt 1 ]]; do n1="${n1#0}"; done
        while [[ "$n2" == 0* && ${#n2} -gt 1 ]]; do n2="${n2#0}"; done
        if (( ${#n1} < ${#n2} )); then COMPARE_RESULT="-1"; return; fi
        if (( ${#n1} > ${#n2} )); then COMPARE_RESULT="1"; return; fi
        if [[ "$n1" < "$n2" ]]; then COMPARE_RESULT="-1"; return; fi
        if [[ "$n1" > "$n2" ]]; then COMPARE_RESULT="1"; return; fi
    done

    # --- Pre-release comparison (base versions are equal) ---
    local pre1="" pre2=""
    [ "$v1" != "$base1" ] && pre1="${v1#*-}"
    [ "$v2" != "$base2" ] && pre2="${v2#*-}"

    # A version with a pre-release has LOWER precedence than one without.
    if [ -z "$pre1" ] && [ -z "$pre2" ]; then COMPARE_RESULT="0"; return; fi
    if [ -z "$pre1" ]; then COMPARE_RESULT="1"; return; fi
    if [ -z "$pre2" ]; then COMPARE_RESULT="-1"; return; fi

    # Both have pre-release: compare dot-split identifiers left to right.
    local ids1 ids2
    IFS='.' read -ra ids1 <<< "$pre1"
    IFS='.' read -ra ids2 <<< "$pre2"
    local len1=${#ids1[@]}
    local len2=${#ids2[@]}
    local maxlen=$len1
    [ "$len2" -gt "$maxlen" ] && maxlen=$len2

    local j id1 id2 isnum1 isnum2
    for (( j = 0; j < maxlen; j++ )); do
        # A larger set of pre-release fields (prefix-superset) wins.
        if [ "$j" -ge "$len1" ]; then COMPARE_RESULT="-1"; return; fi
        if [ "$j" -ge "$len2" ]; then COMPARE_RESULT="1"; return; fi

        id1="${ids1[$j]}"
        id2="${ids2[$j]}"
        [ "$id1" = "$id2" ] && continue

        # Numeric identifiers rank below alphanumeric ones; two numerics
        # compare numerically; two alphanumerics compare lexically (ASCII).
        case "$id1" in ''|*[!0-9]*) isnum1=0 ;; *) isnum1=1 ;; esac
        case "$id2" in ''|*[!0-9]*) isnum2=0 ;; *) isnum2=1 ;; esac

        if [ "$isnum1" = 1 ] && [ "$isnum2" = 1 ]; then
            while [[ "$id1" == 0* && ${#id1} -gt 1 ]]; do id1="${id1#0}"; done
            while [[ "$id2" == 0* && ${#id2} -gt 1 ]]; do id2="${id2#0}"; done
            if (( ${#id1} < ${#id2} )); then COMPARE_RESULT="-1"; return; fi
            if (( ${#id1} > ${#id2} )); then COMPARE_RESULT="1"; return; fi
            if [[ "$id1" < "$id2" ]]; then COMPARE_RESULT="-1"; return; fi
            if [[ "$id1" > "$id2" ]]; then COMPARE_RESULT="1"; return; fi
        elif [ "$isnum1" = 1 ]; then
            COMPARE_RESULT="-1"; return
        elif [ "$isnum2" = 1 ]; then
            COMPARE_RESULT="1"; return
        else
            if [[ "$id1" < "$id2" ]]; then COMPARE_RESULT="-1"; return; fi
            if [[ "$id1" > "$id2" ]]; then COMPARE_RESULT="1"; return; fi
        fi
    done

    COMPARE_RESULT="0"
}

# Convert one semver shorthand token (~ and ^, full or partial) into its
# comparator pair. Sets EXPANDED_RANGE (no subshell: called per distinct range).
# ~1.2.3 -> >=1.2.3 <1.3.0     ~1.2 -> >=1.2.0 <1.3.0     ~1 -> >=1.0.0 <2.0.0
# ^1.2.3 -> >=1.2.3 <2.0.0     ^0.2 -> >=0.2.0 <0.3.0     ^1 -> >=1.0.0 <2.0.0
# Anything else is returned unchanged.
expand_semver_range() {
    local range="$1"
    EXPANDED_RANGE="$range"
    [[ "$range" =~ ^([~^])([0-9]+)(\.([0-9]+))?(\.([0-9]+))?(.*)$ ]] || return 0
    local op="${BASH_REMATCH[1]}" major="${BASH_REMATCH[2]}"
    local minor="${BASH_REMATCH[4]}" patch="${BASH_REMATCH[6]}" tail="${BASH_REMATCH[7]}"
    # A partial version cannot carry a pre-release tail (~1.2-beta is not semver).
    if [ -n "$tail" ] && [ -z "$patch" ]; then return 0; fi
    local lower="$major.${minor:-0}.${patch:-0}$tail"

    if [ "$op" = "~" ]; then
        if [ -z "$minor" ]; then
            EXPANDED_RANGE=">=$lower <$((10#$major + 1)).0.0"
        else
            EXPANDED_RANGE=">=$lower <$major.$((10#$minor + 1)).0"
        fi
    elif [ "$major" != 0 ] || [ -z "$minor" ]; then
        EXPANDED_RANGE=">=$lower <$((10#$major + 1)).0.0"
    elif [ "$minor" != 0 ] || [ -z "$patch" ]; then
        EXPANDED_RANGE=">=$lower <0.$((10#$minor + 1)).0"
    else
        EXPANDED_RANGE=">=$lower <0.0.$((10#$patch + 1))"
    fi
}

# Pessimistic constraint (Ruby ~>, PEP 440 ~=, Composer ~): the last given
# part may grow. ~>2.2 -> >=2.2 <3   ~>2.2.3 -> >=2.2.3 <2.3   ~>2 -> >=2 <3
# Sets EXPANDED_RANGE ("!" when the version has no numeric part).
expand_pessimistic_range() {
    local ver="$1"
    [[ "$ver" =~ ^[vV]?([0-9]+!)?([0-9]+(\.[0-9]+)*) ]] || { EXPANDED_RANGE="!"; return 0; }
    local epoch="${BASH_REMATCH[1]}"   # PEP 440: "1!2.3" is of epoch 1
    local -a parts
    IFS='.' read -ra parts <<< "${BASH_REMATCH[2]}"
    local last=$(( ${#parts[@]} - 1 ))
    [ "$last" -eq 0 ] || { unset 'parts[last]'; last=$((last - 1)); }
    parts[last]=$(( 10#${parts[last]} + 1 ))
    local IFS='.'
    EXPANDED_RANGE=">=$ver <$epoch${parts[*]}${RANGE_BOUND_SUFFIX:-}"
}

# X-range token: an operator and a version ending in a wildcard (1.x, 1.2.*,
# ==1.*, >=2.x). $1 operator ("" = "=" = "=="), $2 the numeric prefix (1, 1.2).
# 1.x -> >=1 <2   1.2.* -> >=1.2 <1.3   >1.x -> >=2   <=1.x -> <2
# !=1.2.* -> "!x1.2:1.3" (outside [1.2, 1.3), see RANGE_EXCLUDES).
# RANGE_BOUND_SUFFIX (".dev0" for PyPI, set by _prepare_range) makes the
# generated bounds include the pre-releases of the prefix and exclude those of
# the next release, as PEP 440 prefix matching does (==1.0.* has 1.0rc1).
# Sets EXPANDED_RANGE ("!" when it cannot be expressed as one AND list).
expand_x_range() {
    local op="$1" base="$2" next epoch=""
    [[ "$base" != *"!"* ]] || epoch="${base%%!*}!"
    local -a parts
    IFS='.' read -ra parts <<< "${base#"$epoch"}"
    local last=$(( ${#parts[@]} - 1 ))
    parts[last]=$(( 10#${parts[last]} + 1 ))
    next="${parts[*]}"
    next="$epoch${next// /.}"
    local sfx="${RANGE_BOUND_SUFFIX:-}"
    case "$op" in
        ""|=|==) EXPANDED_RANGE=">=$base$sfx <$next$sfx" ;;
        "!=") EXPANDED_RANGE="!x$base$sfx:$next$sfx" ;;
        ">=") EXPANDED_RANGE=">=$base$sfx" ;;
        ">") EXPANDED_RANGE=">=$next$sfx" ;;
        "<") EXPANDED_RANGE="<$base$sfx" ;;
        "<=") EXPANDED_RANGE="<$next$sfx" ;;
        *) EXPANDED_RANGE="!" ;;
    esac
}

# Maven / NuGet interval notation -> comparator alternatives. Sets
# INTERVAL_RANGE (unchanged input when it is not an interval list).
# [1.0,2.0) -> >=1.0 <2.0   (,1.0] -> <=1.0   [1.0] -> =1.0   [1.0,) -> >=1.0
# [1.0,1.5),[2.0,2.5) -> >=1.0 <1.5 || >=2.0 <2.5
_prepare_interval() {
    local rest="$1" out="" alt low high
    local re='^[[:space:]]*([[(])([^],()]*)(,([^],()]*))?([])])[[:space:]]*(,(.*))?$'
    INTERVAL_RANGE="$1"
    while [ -n "$rest" ]; do
        [[ "$rest" =~ $re ]] || return 0
        low="${BASH_REMATCH[2]// /}" high="${BASH_REMATCH[4]// /}"
        if [ -z "${BASH_REMATCH[3]}" ]; then
            [ -n "$low" ] || return 0
            alt="=$low"
        else
            alt=""
            if [ -n "$low" ]; then
                if [ "${BASH_REMATCH[1]}" = "[" ]; then alt=">=$low"; else alt=">$low"; fi
            fi
            if [ -n "$high" ]; then
                if [ "${BASH_REMATCH[5]}" = "]" ]; then alt+="${alt:+ }<=$high"; else alt+="${alt:+ }<$high"; fi
            fi
            [ -n "$alt" ] || alt="*"
        fi
        out+="${out:+ || }$alt"
        rest="${BASH_REMATCH[7]}"
    done
    INTERVAL_RANGE="$out"
}

# Parsed form of every distinct range string seen so far: "op ver op ver ..."
# ("*" matches everything, "!" never matches), keyed "eco|range" since an
# operator may depend on the ecosystem (Composer ~1.2 is >=1.2 <2.0). Ranges
# repeat across thousands of lockfile entries, so normalization runs once per
# distinct string.
declare -A RANGE_CACHE=()
declare -A INTERVAL_CACHE=()
# Excluded intervals of a range ("LOW:HIGH ...", from PEP 440 !=1.3.*), kept
# out of RANGE_CACHE so the common case pays nothing for them.
declare -A RANGE_EXCLUDES=()

# Normalize one range (no "|" alternatives) into RANGE_CACHE[$2]. Custom
# sources write ranges in many dialects: ">=1.0,<2.0", ">= 1.0", "==1.0",
# "=1.0", "^1", "~1.2", "~>2.2", "~=2.2", "!=1.5", "1.x", "1.2.*",
# "1.2.3 - 2.3.4".
_prepare_range() {
    local raw="$1" key="$2" r="$1" token op ver parsed="" bad="" bare=0 count=0
    local RANGE_BOUND_SUFFIX=""
    [ "${key%%|*}" != pypi ] || RANGE_BOUND_SUFFIX=".dev0"
    r="${r//,/ }"
    # Hyphen range: "1.2.3 - 2.3.4" -> >=1.2.3 <=2.3.4; a partial upper bound
    # admits its whole line ("1.2 - 2" -> >=1.2 <3).
    if [[ "$r" =~ ^[[:space:]]*[vV]?([0-9][^[:space:]]*)[[:space:]]+-[[:space:]]+[vV]?([0-9][^[:space:]]*)[[:space:]]*$ ]]; then
        local lower="${BASH_REMATCH[1]}" upper="${BASH_REMATCH[2]}"
        if [[ "$upper" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
            expand_x_range "<=" "$upper"
            r=">=$lower $EXPANDED_RANGE"
        else
            r=">=$lower <=$upper"
        fi
    fi
    # Glue a detached operator to its version: ">= 1.0" -> ">=1.0".
    while [[ "$r" =~ ^(.*)(===|\>=|\<=|==|!=|~\>|~=|\>|\<|=|\^|~)[[:space:]]+(.*)$ ]]; do
        r="${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}"
    done
    local -a tokens
    read -ra tokens <<< "$r"
    local expanded=""
    for token in "${tokens[@]}"; do
        case "$token" in
            # A lone wildcard admits everything: it adds no constraint.
            "*"|x|X) continue ;;
        esac
        if [[ "$token" =~ ^(\>=|\<=|==|!=|\>|\<|=|\^|~)?[vV]?(([0-9]+!)?[0-9]+(\.[0-9]+)*)\.[xX*](\.[xX*])*$ ]]; then
            op="${BASH_REMATCH[1]}" ver="${BASH_REMATCH[2]}"
            case "$op" in
                "^"|"~") expand_semver_range "$op$ver" ;;
                *) expand_x_range "$op" "$ver" ;;
            esac
            expanded+="$EXPANDED_RANGE "
            continue
        fi
        case "$token" in
            "~>"*|"~="*) expand_pessimistic_range "${token:2}"; expanded+="$EXPANDED_RANGE " ;;
            "~"*)
                if [ "${key%%|*}" = composer ]; then
                    expand_pessimistic_range "${token:1}"
                else
                    expand_semver_range "$token"
                fi
                expanded+="$EXPANDED_RANGE " ;;
            "^"*) expand_semver_range "$token"; expanded+="$EXPANDED_RANGE " ;;
            *) expanded+="$token " ;;
        esac
    done
    if [ -z "$expanded" ]; then
        RANGE_CACHE["$key"]="*"
        return
    fi
    read -ra tokens <<< "$expanded"
    for token in "${tokens[@]}"; do
        count=$((count + 1))
        if [[ "$token" =~ ^(===|\>=|\<=|==|!=|\>|\<|=)(.+)$ ]]; then
            op="${BASH_REMATCH[1]}" ver="${BASH_REMATCH[2]}"
            # PEP 440 arbitrary equality (===) is a string match: equality.
            [ "$op" != "==" ] && [ "$op" != "===" ] || op="="
        elif [[ "$token" =~ ^!x(.+:.+)$ ]]; then
            RANGE_EXCLUDES["$key"]+="${RANGE_EXCLUDES[$key]:+ }${BASH_REMATCH[1]}"
            continue
        elif [[ "$token" =~ ^[vV]?[0-9] ]]; then
            op="=" ver="$token"     # a bare version is an exact constraint
            bare=$((bare + 1))
        else
            bad="$token"; break
        fi
        parsed+="$op $ver "
    done
    # Only exclusions ("!=1.3.*"): every other version matches.
    [ -n "$parsed" ] || [ -z "${RANGE_EXCLUDES[$key]+x}" ] || [ -n "$bad" ] || parsed="* "
    if [ -n "$bad" ] || [ -z "$parsed" ]; then
        RANGE_CACHE["$key"]="!"
        [ -n "$raw" ] && echo -e "${YELLOW}⚠️  Warning: unsupported version range '$raw' (token '$bad'); it never matches${NC}" >&2
        return
    fi
    # A list of bare versions ("1.0.0, 1.0.1") names each affected version:
    # one of them must match (AND-ed exact versions could never match).
    if [ "$bare" -gt 1 ] && [ "$bare" -eq "$count" ]; then
        parsed="${parsed//= /}"
        RANGE_CACHE["$key"]="anyof ${parsed% }"
        return
    fi
    RANGE_CACHE["$key"]="${parsed% }"
}

# Check if a version is within a range
# Range format: ">1.0.0 <=2.0.0" or ">=1.0.0 <2.0.0" etc.
# Pre-release versions are included if their base version is within the range
version_in_range() {
    local version="$1"
    local range="$2"

    # Maven / NuGet intervals become "||" alternatives first: their commas
    # separate bounds, not AND-ed constraints.
    local interval_re='^[[:space:]]*[[(]'
    if [[ "$range" =~ $interval_re ]]; then
        [ -n "${INTERVAL_CACHE[$range]+x}" ] || { _prepare_interval "$range"; INTERVAL_CACHE["$range"]="$INTERVAL_RANGE"; }
        range="${INTERVAL_CACHE[$range]}"
    fi

    # Split alternatives ("||", and Composer's single "|") before expanding
    # shorthand; otherwise the upper bound generated for the first caret
    # branch is attached to the last branch.
    if [[ "$range" == *"|"* ]]; then
        local rest="${range#*|}"
        version_in_range "$version" "${range%%|*}" && return 0
        version_in_range "$version" "${rest#|}"
        return $?
    fi
    range="${range#"${range%%[![:space:]]*}"}"
    range="${range%"${range##*[![:space:]]}"}"

    # Guard against empty range (should not match any version)
    if [ -z "$range" ]; then
        return 1
    fi
    [ "$range" = "*" ] && return 0
    local cache_key="${CHECK_ECO:-npm}|$range"
    [ -n "${RANGE_CACHE[$cache_key]+x}" ] || _prepare_range "$range" "$cache_key"
    local parsed="${RANGE_CACHE[$cache_key]}"
    [ "$parsed" = "!" ] && return 1
    local range_version
    if [ -n "${RANGE_EXCLUDES[$cache_key]+x}" ]; then
        local excluded
        for excluded in ${RANGE_EXCLUDES[$cache_key]}; do
            compare_versions_eco "${CHECK_ECO:-npm}" "$version" "${excluded%%:*}"
            [ "$COMPARE_RESULT" = "-1" ] && continue
            compare_versions_eco "${CHECK_ECO:-npm}" "$version" "${excluded#*:}"
            [ "$COMPARE_RESULT" != "-1" ] || return 1
        done
    fi
    [ "$parsed" = "*" ] && return 0
    if [[ "$parsed" == "anyof "* ]]; then
        local -a listed
        read -ra listed <<< "${parsed#anyof }"
        for range_version in "${listed[@]}"; do
            version_matches_vulnerable "$version" "$range_version" && return 0
        done
        return 1
    fi

    # Get base version for pre-release handling
    local base_version="${version%%-*}"
    base_version="${base_version%%+*}"
    local is_prerelease=false
    if [ "$version" != "$base_version" ]; then
        is_prerelease=true
    fi

    local -a conditions
    read -ra conditions <<< "$parsed"
    local idx operator

    for (( idx = 0; idx < ${#conditions[@]}; idx += 2 )); do
        operator="${conditions[$idx]}"
        range_version="${conditions[$((idx + 1))]}"

        # ">=0" admits every version, including pre-releases of 0.0.0 such as
        # Go pseudo-versions (0.0.0-2021...) and npm 0.0.0-experimental builds.
        if [ "$operator" = ">=" ] && [[ "$range_version" =~ ^[vV]?0(\.0)*$ ]]; then
            continue
        fi
        # Identical strings compare equal under every ecosystem comparator.
        if [ "$version" = "$range_version" ]; then
            COMPARE_RESULT=0
        # For pre-release versions, use base version for comparison
        # This allows 19.0.0-rc.1 to be considered as within >=19.0.0
        # OPTIMIZED: dispatch on CHECK_ECO and use COMPARE_RESULT (avoids subshell).
        # npm/everything-else routes to the shared semver comparator; only
        # ecosystems with their own comparator (e.g. golang) diverge.
        elif [ "$is_prerelease" = true ] && [ "${CHECK_ECO:-npm}" = npm ]; then
            # Special handling for >= operator with pre-release
            # 19.0.0-rc is considered >= 19.0.0 (it's a pre-release OF 19.0.0)
            if [ "$operator" = ">=" ] && [ "$base_version" = "$range_version" ]; then
                COMPARE_RESULT="0"  # Consider it equal for >= comparison
            else
                compare_versions_eco "${CHECK_ECO:-npm}" "$version" "$range_version"
            fi
        else
            compare_versions_eco "${CHECK_ECO:-npm}" "$version" "$range_version"
        fi

        case "$operator" in
            "=")
                [ "$COMPARE_RESULT" = "0" ] || return 1
                ;;
            "!=")
                [ "$COMPARE_RESULT" != "0" ] || return 1
                ;;
            ">")
                if [ "$COMPARE_RESULT" != "1" ]; then
                    return 1  # version is not > range_version
                fi
                ;;
            ">=")
                if [ "$COMPARE_RESULT" = "-1" ]; then
                    return 1  # version is < range_version
                fi
                ;;
            "<")
                if [ "$COMPARE_RESULT" != "-1" ]; then
                    return 1  # version is not < range_version
                fi
                ;;
            "<=")
                if [ "$COMPARE_RESULT" = "1" ]; then
                    return 1  # version is > range_version
                fi
                ;;
        esac
    done
    return 0
}

# True when a version string is a range: operators, spaces, wildcards (*, 1.x),
# alternatives or a Maven/NuGet interval. Same rule as range_like in
# AWK_FEED_LIB.
is_version_range() {
    local range_re='[][:space:]<>=,^~*|[(]|\.[xX](\.|$)'
    [[ "$1" =~ $range_re ]]
}

# Every version a range names as a bound, shorthands expanded, in RANGE_BOUNDS.
# Non-zero when a part of the range cannot be read. Uses CHECK_ECO.
range_bounds() {
    local range="$1" part key token parsed interval_re='^[[:space:]]*[[(]'
    RANGE_BOUNDS=()
    if [[ "$range" =~ $interval_re ]]; then
        _prepare_interval "$range"
        range="$INTERVAL_RANGE"
    fi
    while :; do
        part="${range%%|*}"
        part="${part#"${part%%[![:space:]]*}"}"
        part="${part%"${part##*[![:space:]]}"}"
        if [ -n "$part" ] && [ "$part" != "*" ]; then
            [[ "$part" == *[0-9]* ]] || return 1
            key="${CHECK_ECO:-npm}|$part"
            [ -n "${RANGE_CACHE[$key]+x}" ] || _prepare_range "$part" "$key"
            parsed="${RANGE_CACHE[$key]} ${RANGE_EXCLUDES[$key]:-}"
            [ "${parsed%% *}" != "!" ] || return 1
            for token in ${parsed//:/ }; do
                case "$token" in
                    *[0-9]*) RANGE_BOUNDS+=("$token") ;;
                    # A bound without a digit (">=oops") is no version.
                    [A-Za-z]*) [ "$token" = anyof ] || return 1 ;;
                esac
            done
        fi
        [[ "$range" == *"|"* ]] || break
        range="${range#*|}"
        range="${range#|}"
    done
}

# True when a version can satisfy both ranges. Two ranges overlap when the
# lowest version of one of them is in the other: it is one of the bounds
# they name, the version right after it (">1.2.3", ">1.2.3-rc.1"), or 0.
ranges_overlap() {
    local -a candidates=(0)
    local range bound base base_re='^[vV]?([0-9]+(\.[0-9]+)*)'
    for range in "$1" "$2"; do
        range_bounds "$range" || continue
        for bound in "${RANGE_BOUNDS[@]}"; do
            candidates+=("$bound")
            [[ "$bound" != *-* ]] || candidates+=("$bound.0")
            [[ "$bound" =~ $base_re ]] || continue
            base="${BASH_REMATCH[1]}"
            while [[ "$base" != *.*.* ]]; do base+=".0"; done
            candidates+=("${base%.*}.$(( 10#${base##*.} + 1 ))")
        done
    done
    for bound in "${candidates[@]}"; do
        if version_in_range "$bound" "$1" && version_in_range "$bound" "$2"; then return 0; fi
    done
    return 1
}

# Check if a version matches a vulnerable version (exact or pre-release of it)
version_matches_vulnerable() {
    local installed_version="$1"
    local versions="$2"
    
    # Exact match
    if [ "$installed_version" = "$versions" ]; then
        return 0
    fi

    # Other ecosystems use their own version equality. npm retains the
    # historical conservative prerelease-of-exact matching policy below.
    if [ "${CHECK_ECO:-npm}" != npm ]; then
        compare_versions_eco "$CHECK_ECO" "$installed_version" "$versions"
        [ "$COMPARE_RESULT" = 0 ]
        return $?
    fi
    
    # Check if installed version is a pre-release of the vulnerable version
    # For example: "19.0.0-rc-xxx" should match "19.0.0"
    local installed_base="${installed_version%%-*}"
    installed_base="${installed_base%%+*}"
    
    if [ "$installed_base" = "$versions" ] && [ "$installed_version" != "$installed_base" ]; then
        # It's a pre-release version (has suffix) and base matches
        return 0
    fi
    
    return 1
}
