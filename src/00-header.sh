#!/usr/bin/env bash
# GENERATED FILE NOTICE: script.sh is built from src/ by ./build.sh — edit src/, not script.sh.
# SPDX-License-Identifier: MIT
# MIT License
#
# Copyright (c) 2025 Maxime Golfier
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Package Vulnerability Checker
# Analyzes package.json and lockfiles to detect vulnerable packages from custom data sources

# Plain POSIX syntax up to the version check, so `sh script.sh` gets this
# message instead of a parse error.
# Bash 3.2 (the macOS /bin/bash) is not supported: the scan relies on
# associative arrays throughout (lookup tables, registries, per-finding
# metadata), so it fails here with the commands that fix it.
case "${BASH_VERSION:-}" in
    ""|[0-3].*)
        # shellcheck disable=SC2016 # $(brew --prefix) is printed for the user to run
        printf '%s\n' \
            "Error: package-checker requires Bash 4 or newer (this shell: ${BASH_VERSION:-not bash})." \
            '  macOS (/bin/bash is 3.2): brew install bash' \
            '      then run the script with that bash: "$(brew --prefix)/bin/bash" script.sh [PATH] [OPTIONS]' \
            '      or, piped: curl -fsSL <script URL> | "$(brew --prefix)/bin/bash" -s -- [OPTIONS]' \
            '  Debian/Ubuntu: sudo apt-get install bash   Fedora: sudo dnf install bash   Alpine: apk add bash' >&2
        exit 2 ;;
esac
set -e

# Exit codes: 0 = no vulnerable package, 1 = vulnerable packages found,
# EXIT_ERROR = the scan could not run (bad usage, unreadable or empty data,
# unexpected failure), EXIT_INCOMPLETE = the scan ran but some of it is
# missing (a requested feed, an unreadable or unsupported project file, an
# unreadable directory, a GitHub repository). 1 wins over EXIT_INCOMPLETE,
# except with --strict. CI treats any non-zero code as a failure.
EXIT_ERROR=2
EXIT_INCOMPLETE=3

# Byte-wise string comparison and character classes: version ordering
# ([[ a < b ]]), awk ranges and sort must not depend on the user's locale
# (5.0.0-beta1 vs 5.0.0-RC1 orders differently under fr_FR and C).
export LC_ALL=C

# Version - automatically updated by release workflow
# Last release: https://github.com/maxgfr/package-checker.sh/releases
# NOTE: this exact 'VERSION="..."' format is sed-matched by .releaserc.json — do not reformat.
VERSION="1.17.39"

# Default configuration
CONFIG_FILE=".package-checker.config.json"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Global variables
LOADED_SOURCE_COUNT=0
FOUND_VULNERABLE=0
VULNERABLE_PACKAGES=()

# Pre-built vulnerability lookup tables (for O(1) lookup)
declare -A VULN_EXACT_LOOKUP      # VULN_EXACT_LOOKUP[package]="ver1|ver2|..."
declare -A VULN_RANGE_LOOKUP      # VULN_RANGE_LOOKUP[package]="range1|range2|..."
# Per finding (key "eco:package@version"): the most severe advisory's fields,
# every matching advisory, and the version that fixes them all.
declare -A VULN_METADATA_SEVERITY # ="critical|high|medium|low"
declare -A VULN_METADATA_GHSA     # ="GHSA-xxxx-xxxx-xxxx"
declare -A VULN_METADATA_CVE      # ="CVE-YYYY-NNNNN"
declare -A VULN_METADATA_SOURCE   # ="ghsa|osv|custom" (merged: "ghsa, osv")
declare -A VULN_ADVISORIES        # ="sev;ghsa;cve;src;fix;id||..." (all matching advisories)
declare -A VULN_METADATA_FIX      # ="fix_version"
declare -A VULN_RECORDS           # lookup key (eco:name@version or eco:name:range) -> advisory records

# Configuration defaults (can be overridden by config file)
CONFIG_IGNORE_PATHS=("node_modules" ".yarn" ".git" "vendor")
CONFIG_DEPENDENCY_TYPES=("dependencies" "devDependencies" "optionalDependencies" "peerDependencies")
CONFIG_ECOSYSTEMS=""  # optional feed-loading override from config (options.ecosystems)
CONFIG_RUNTIME_CHECK=true  # options.runtime_check (--no-runtime-check overrides)

# Project files that could not be read (an incomplete scan is never clean)
UNREADABLE_FILE_COUNT=0
UNREADABLE_FILES=()
# Project files found but not scanned (bun.lockb without bun)
UNSUPPORTED_FILES=()
# Why the scan is incomplete (one sentence each); non-empty = exit code 3
INCOMPLETE_REASONS=()
# --strict: any incompleteness exits EXIT_INCOMPLETE, before scanning when a
# requested feed is missing
STRICT_MODE=false
# Git-ignored project files scanned (default) or skipped (--exclude-gitignored)
GITIGNORED_SCANNED=0
GITIGNORED_SKIPPED=0

# Built-in feed resolution: --data-dir (or PACKAGE_CHECKER_DATA_DIR) is tried
# first; a local feed older than MAX_FEED_AGE_DAYS (--max-feed-age, default
# PACKAGE_CHECKER_MAX_FEED_AGE, else 2; 0 = no limit) is replaced by a download when the network is reachable.
FEED_DATA_DIR="${PACKAGE_CHECKER_DATA_DIR:-}"
LOCAL_FEEDS_ONLY=false
MAX_FEED_AGE_DAYS=2
# Set when GitHub could not be reached during this run (connection failure or
# timeout): the other feeds are not tried again, so a network that drops
# packets costs one connect timeout per run, not one per feed.
FEED_REMOTE_UNREACHABLE=false
# One record per data source, fields separated by $'\x1f':
# kind|ecosystem|file|name|status|origin|entries|date|age_days|stale
# (kind: ghsa, osv, runtime, custom; status: loaded, missing, failed)
FEED_SOURCES=()

# Non-project trees pruned from discovery unless --no-default-prune (caches,
# package stores, build outputs, virtualenvs). ~/Library is pruned too when the
# home directory is under the scanned one (see default_prune_paths).
DEFAULT_PRUNE=true
# Directories the default prune list skipped in this scan (JSON files.pruned)
PRUNED_DIRS=()
DEFAULT_PRUNE_PATHS=(".Trash" ".cache" ".npm" ".pnpm-store" ".yarn/cache" ".cargo/registry" ".rustup"
    ".gradle" ".m2" "site-packages" "__pycache__" ".next" ".nuxt" "Pods" "DerivedData")

# Ecosystem registry lookup tables — derived from ECOSYSTEM_REGISTRY by
# build_ecosystem_tables() (see src/50-ecosystems/01-registry.sh)
declare -A LOCKFILE_PARSER   # LOCKFILE_PARSER[basename]="analyze_fn"
declare -A LOCKFILE_ECO      # LOCKFILE_ECO[basename]="purl-type"
KNOWN_LOCKFILE_ALIASES=""    # space-separated unique alias list (validation + help)

# Ecosystems detected in the scanned project (eco -> 1); drives default-feed loading
declare -A DETECTED_ECOSYSTEMS

# govulncheck call analysis of Go findings (--go-reachability)
declare -A VULN_REACHABILITY      # VULN_REACHABILITY[dir|golang:module@version]="called|not called"

# CycloneDX SBOMs given with --sbom (path -> 1), scanned as project inventories
declare -A SBOM_FILES
declare -A SBOM_COMPONENTS   # path -> "eco|name|version" lines (cyclonedx_components)

# bun.lockb (binary) -> its yarn v1 text, printed by `bun <file>` (temp file)
declare -A BUN_LOCKB_TEXT
