# Data formats

package-checker.sh consumes one or more **vulnerability databases**. You can use:

- **Built-in feeds** (recommended): Pre-generated GHSA and OSV feeds in the `data/` folder
- **Your own custom databases**: JSON, CSV, or PURL files
- **Scanner outputs**: SARIF, SBOM (CycloneDX), or Trivy JSON from tools like Trivy, Grype, OSV-Scanner, etc.

## Built-in Vulnerability Feeds

The repository includes pre-generated vulnerability feeds that are automatically updated every 12 hours:

- `data/ghsa.purl` — GitHub Security Advisory database (~5,000+ npm vulnerabilities)
- `data/osv.purl` — Open Source Vulnerabilities database (~206,000+ npm vulnerabilities)
- `data/ghsa-<eco>.purl` / `data/osv-<eco>.purl` — the same two databases for every other ecosystem (`pypi`, `golang`, `maven`, `cargo`, `gem`, `composer`, `nuget`, `pub`, `hex`, `swift`, `githubactions`)
- `data/osv-runtime.purl` — Node.js / PHP runtime CVEs

All of these ship in the default Docker image and the Homebrew install.

**Quick start with built-in feeds:**

```bash
# Scan your project with GHSA feed (auto-detected)
package-checker --default-source-ghsa

# Use both feeds for comprehensive scanning
package-checker --default-source-ghsa-osv

# Check a specific package against GHSA data
package-checker --default-source-ghsa --package-name lodash --package-version 4.17.20
```

**Fetch fresh feeds (optional):**

If you need the absolute latest data, you can fetch feeds yourself:

```bash
# Fetch all feeds (OSV + GHSA)
package-checker --fetch-all data

# Fetch only OSV feed
package-checker --fetch-osv data/osv.purl

# Fetch only GHSA feed
package-checker --fetch-ghsa data/ghsa.purl
```

The feeds are in PURL format with metadata (severity, GHSA ID, CVE, source) as query parameters. See the [vulnerability feeds documentation](./vulnerability-feeds.md) for detailed information.

## Custom Vulnerability Database Formats

Three custom formats are supported for your own vulnerability databases:

- **JSON** — flexible structure with named fields for exact versions and version ranges
- **CSV** — simple table, typically with `name` and `versions` columns
- **PURL** — Package URL format, a standardized way to identify software packages

## JSON format

JSON sources are objects where keys are package names. Each package entry can contain:

- `versions`: list of **exact vulnerable versions** (a single version may also be written as a string)
- `versions_range`: list of **version range expressions** (or a single string)

Example:

```json
{
  "package-name": {
    "versions": ["1.0.0", "2.0.0"]
  },
  "lodash": {
    "versions_range": [">=4.0.0 <4.17.21"]
  }
}
```

You can mix `versions` and `versions_range` entries for the same package if needed.

## CSV format

CSV sources are usually two-column files with a header:

```csv
name,versions
express,4.16.0
lodash,">=4.0.0 <4.17.21"
```

- `name` — package to match in `dependencies` / lockfiles.
- `versions` — either a single version (e.g. `4.16.0`) or a range (e.g. `">=4.0.0 <4.17.21"`).
- optional `severity`, `ghsa`, `cve` and `source` columns (found by their header name) fill the advisory details of each row:

```csv
name,versions,severity,cve,source
django,3.2.0,high,CVE-2021-31542,internal
```

If your CSV uses a different layout, specify the columns explicitly:

```bash
package-checker --source ./vulns.csv --format csv --csv-columns "name,versions"
```

## PURL format

PURL (Package URL) is a standardized format for identifying software packages. Each line contains a package URL in the format:

```text
pkg:type/namespace/name@version
```

Examples:

```text
pkg:npm/lodash@4.17.21
pkg:npm/express@4.16.0
pkg:npm/@babel/core@7.12.0
pkg:npm/react@>=16.0.0 <16.14.0
```

- `type` — package ecosystem (e.g., `npm`, `pypi`, `maven`)
- `namespace` — optional namespace or scope (e.g., `@babel`)
- `name` — package name
- `version` — exact version or version range

**Key features:**

- One package per line
- Supports exact versions: `pkg:npm/lodash@4.17.21`
- Supports version ranges: `pkg:npm/express@>=4.0.0 <4.17.0`
- Empty lines and lines starting with `#` are ignored (comments)
- The package name is extracted from the last component of the path

### Per-ecosystem PURL shapes

package-checker matches packages within their ecosystem namespace, so the `pkg:<type>/…` name must match the shape that ecosystem's lockfiles use:

| Ecosystem | PURL example | Name shape |
|---|---|---|
| npm (scoped) | `pkg:npm/@babel/traverse@<7.23.2` | `@scope/name` |
| PyPI | `pkg:pypi/django@>=3.0 <3.2.5` | normalized lower-case name (PEP 503) |
| Go | `pkg:golang/golang.org/x/text@<0.3.7` | full slashed module path |
| Maven | `pkg:maven/org.apache.logging.log4j/log4j-core@>=2.0 <2.15.0` | `groupId/artifactId` |
| Cargo | `pkg:cargo/time@>=0.1.0 <0.2.23` | crate name |
| RubyGems | `pkg:gem/rack@>=2.0.0 <2.2.6.4` | gem name |
| Composer | `pkg:composer/guzzlehttp/guzzle@<7.4.3` | `vendor/package` |
| NuGet | `pkg:nuget/newtonsoft.json@<13.0.1` | package id |
| Pub | `pkg:pub/dio@<5.0.0` | package name |
| Hex | `pkg:hex/sweet_xml@<0.7.0` | package name |
| Swift | `pkg:swift/github.com/apple/swift-nio@<2.30.0` | repository URL path |
| GitHub Actions | `pkg:githubactions/tj-actions/changed-files@>=0 <46.0.1` | `owner/repo` from the `uses:` ref |
| Runtime | `pkg:runtime/node@>=23.0.0 <24.22.1`, `pkg:runtime/php@>=8.3.0 <8.3.36` | `node` or `php`: checked against the versions the project targets (`.nvmrc`, `FROM php:`, `config.platform.php`…) |

Names and versions may be percent-encoded (`pkg:npm/%40babel/core@7.12.0`, `pkg:golang/example.com/mod@v1.2.3%2Bincompatible`).

### Version ranges

A range is a list of comparators that must all hold (`>=1.0.0 <2.0.0`, also written `>= 1.0, < 2.0`); alternatives are separated by `||` (or Composer's single `|`). Besides `>`, `>=`, `<`, `<=`, `=`/`==` and a bare version, custom sources may use:

| Syntax | Meaning |
|---|---|
| `^1.2.3`, `~1.2.3` | npm caret / tilde (`>=1.2.3 <2.0.0`, `>=1.2.3 <1.3.0`); for Composer, `~1.2` is `>=1.2 <2.0` |
| `~>2.2` (Ruby), `~=2.2` (PEP 440) | pessimistic: the last given part may grow (`>=2.2 <3`; `~>2.2.0` is `>=2.2.0 <2.3`) |
| `!=1.5.0` | excludes one version |
| `1.x`, `1.2.*`, `^1.x`, `==1.0.*` | x-ranges (`1.x` is `>=1 <2`) |
| `1.2.3 - 2.3.4` | hyphen range (`>=1.2.3 <=2.3.4`; a partial upper bound such as `- 2` admits its whole line) |
| `[1.0,2.0)`, `(,1.0]`, `[1.0]`, `[1.0,1.5),[2.0,2.5)` | Maven / NuGet intervals and interval lists |
| `*` | every version |

A range in any other dialect is reported as unsupported and never matches. When the project holds the package it is about, the scan is incomplete (exit 3 when nothing else is found), never "not vulnerable".

### Ecosystem-less (wildcard) custom feeds

If you write a **custom** feed where the ecosystem is not expressed — a CSV/JSON keyed only by package name — the entry is treated as an ecosystem **wildcard**: it can match a package of that name in **any** ecosystem. Wildcard names match loosely: case and runs of `-`, `_`, `.` are ignored (`Django` matches `django`, `zope_interface` matches `zope.interface`). This keeps simple `name,versions` CSV/JSON feeds working across the board. To scope a rule to one ecosystem, use a typed PURL (`pkg:pypi/requests@…`) instead. Built-in GHSA/OSV feeds are always fully typed, so they never match cross-ecosystem.

Example PURL file:

```purl
# Critical vulnerabilities
pkg:npm/lodash@4.17.20
pkg:npm/minimist@0.0.8

# Version ranges
pkg:npm/express@>=4.0.0 <4.17.21
pkg:npm/@babel/traverse@<7.23.2
```

Every entry needs a type (`pkg:npm/…`) and a version or a range. A line without one (`pkg:npm/lodash`) says nothing about which versions are vulnerable: it is ignored, and the number of ignored lines is printed. To flag every version of a package, write `pkg:npm/lodash@*`. A published feed holding such lines is refused when it is downloaded, and the previous copy is kept.

To use a PURL file:

```bash
package-checker --source ./vulns.purl --format purl
```

## Version ranges

Version ranges follow standard npm semver style. Supported formats:

- **Exact versions**: `1.2.3`
- **Comparison operators**: `>=4.0.0 <4.17.21`, `>1.0.0`, `<=2.0.0`
- **Tilde ranges**: `~1.2.3` (equivalent to `>=1.2.3 <1.3.0`)
- **Caret ranges**: `^1.2.3` (equivalent to `>=1.2.3 <2.0.0`)

When a range contains spaces, make sure it is quoted in CSV files so the shell and CSV parser treat it as a single field.

- A list of bare versions in one cell (`"1.0.0, 1.0.1"`) matches any of the listed versions.
- PEP 440 forms are understood for PyPI: `===1.0`, `==1.0.*` (which includes `1.0rc1`), `!=1.3.*` and `~=2.2`.
- CSV quoting follows RFC 4180: a quote opens a quoted field only at the start of a field (a stray `"` inside a description is a literal character), `""` inside a quoted field is a quote, and a quoted field may span lines. A quoted field left open at the end of the file, or `--csv-columns` names missing from the header, stop the scan with exit code 2.

## Direct Package Lookup

You can query the vulnerability database for a specific package without scanning your project:

```bash
# Check against built-in GHSA feed
package-checker --default-source-ghsa --package-name express --package-version 4.17.1

# List all vulnerable versions of a package
package-checker --default-source-ghsa-osv --package-name lodash

# Check with version ranges
package-checker --default-source-ghsa --package-name react --package-version '^17.0.0'

# Use custom vulnerability database
package-checker --source vulns.json --package-name next --package-version 16.0.3
```

This is useful for:

- Quick vulnerability checks before installing a package
- Verifying if a specific version is safe
- Security research and dependency investigation

## Configuration File

Create a `.package-checker.config.json` in your project root for persistent configuration:

```json
{
  "sources": [
    {
      "source": "https://example.com/vulnerabilities.json",
      "name": "Company Security Database"
    },
    {
      "source": "https://example.com/vulnerabilities.csv",
      "format": "csv",
      "columns": "name,versions",
      "name": "Custom Vulnerabilities"
    },
    {
      "source": "https://example.com/vulnerabilities.purl",
      "format": "purl",
      "name": "PURL Vulnerability List"
    }
  ],
  "github": {
    "org": "my-organization",
    "repo": "owner/repo",
    "token": "",
    "output": "./packages"
  },
  "options": {
    "ignore_paths": ["node_modules", ".yarn", ".git", "dist"],
    "dependency_types": ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
  }
}
```

Use it with:

```bash
package-checker --config .package-checker.config.json
```

## Adding Metadata to Vulnerability Databases

You can enrich vulnerability databases with metadata like severity, CVE IDs, and GHSA identifiers.

### JSON Format with Metadata

```json
{
  "express": {
    "versions": ["4.16.0"],
    "severity": "high",
    "cve": "CVE-2022-24999",
    "ghsa": "GHSA-rv95-896h-c2vc"
  },
  "lodash": {
    "versions_range": [">=4.17.0 <4.17.21"],
    "severity": "critical",
    "cve": "CVE-2020-8203",
    "ghsa": "GHSA-p6mc-m468-83gw"
  }
}
```

### PURL Format with Metadata

PURL supports metadata via query parameters:

```text
pkg:npm/express@4.16.0?severity=high&ghsa=GHSA-rv95-896h-c2vc&cve=CVE-2022-24999&source=ghsa
pkg:npm/lodash@4.17.20?severity=critical&ghsa=GHSA-p6mc-m468-83gw&cve=CVE-2020-8203&source=osv
```

### CSV Format with Metadata

Add additional columns for metadata:

```csv
name,versions,severity,ghsa,cve,source
express,4.16.0,high,GHSA-rv95-896h-c2vc,CVE-2022-24999,ghsa
lodash,4.17.20,critical,GHSA-p6mc-m468-83gw,CVE-2020-8203,osv
```

Specify the columns when using:

```bash
package-checker --source vulns.csv --format csv --csv-columns "name,versions"
```

### Exporting Results with Metadata

When you export scan results, metadata is automatically included:

```bash
# Export to JSON
package-checker --default-source-ghsa --export-json results.json

# Export to CSV
package-checker --default-source-ghsa --export-csv results.csv
```

**JSON export example:**

```json
{
  "vulnerabilities": [
    {
      "package": "express@4.16.0",
      "file": "./package-lock.json",
      "severity": "medium",
      "ghsa": "GHSA-rv95-896h-c2vc",
      "cve": "CVE-2022-24999",
      "source": "ghsa"
    }
  ],
  "summary": {
    "total_unique_vulnerabilities": 5,
    "total_occurrences": 12
  }
}
```

**CSV export example:**

```csv
package,file,severity,ghsa,cve,source
express@4.16.0,./package-lock.json,medium,GHSA-rv95-896h-c2vc,CVE-2022-24999,ghsa
lodash@4.17.20,./package-lock.json,high,GHSA-p6mc-m468-83gw,CVE-2020-8203,ghsa
```

## Known Limitations

package-checker is a fast, dependency-free (bash + awk) scanner, which means a few deliberate parsing trade-offs. These are by design and match how real toolchains emit their files:

- **Minified / single-line JSON lockfiles are not supported.** The JSON lockfile parsers (`package-lock.json`, `packages.lock.json`, …) are line-oriented. Real package managers always pretty-print these files (one field per line), so this is not a problem in practice — but a hand-minified single-line lockfile will not be parsed. Keep lockfiles in their tool-generated (pretty-printed) form.
- **`pom.xml` is scanned at manifest grade.** Maven `pom.xml` is a manifest, not a resolved lockfile: only concrete `<dependency>` versions are read (a `${property}` defined in the same file is resolved). Versions inherited from a parent POM or a BOM are **skipped** and counted in a warning, because resolving them would require a full Maven build. See [Maven: transitive dependencies](#maven-transitive-dependencies). `build.gradle` property interpolation has the same limitation.
- **`requirements.txt` matches exact pins only.** Only `name==version` pins (or `===`, alone or among other specifiers: `name==3.2,<4`) are checked. Range specifiers (`>=`, `~=`, `<`, …), `-r`/`-c` includes, VCS/URL installs and unpinned lines are intentionally skipped (there is no single resolved version to test). Extras (`pkg[extra]`) and environment markers (`; python_version >= "3.8"`) are stripped before matching. Use `poetry.lock` / `Pipfile.lock` / `uv.lock` for fully-resolved Python scanning.
- **`--package-name` also scans the search directory.** A direct lookup (`--package-name NAME [--package-version VER] [--ecosystem ECO]`) checks the version, or the range, against the feeds, then scans the target directory for that package (defaulting the ecosystem to `npm`) and reports where it appears. The lines printed for each file are about that package only: the version found and whether an advisory affects it (only an affected version is a finding: exports, exit code 1), or `<name> not found in this file`. Run a scan without `--package-name` to check every package. Without `--package-version`, only the second part runs.
- **GitHub org scanning does not fetch workflow files.** GitHub Actions workflows are discovered by path on local scans; the GitHub code-search-based org scanner does not fetch arbitrarily-named workflow YAML (too noisy), so `githubactions` findings require a local/checked-out scan.

### Maven: transitive dependencies

`pom.xml` lists only the direct dependencies, with the versions written in the file. The transitive dependencies, and the versions managed by a parent POM or a BOM (`spring-boot-starter-parent`, for instance), are not in it. To check them offline, scan a resolved inventory:

- **A CycloneDX SBOM**, generated by the Maven build and passed with `--sbom` (repeatable):

  ```bash
  mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
  package-checker --sbom target/bom.json --default-source-ghsa-osv
  ```

  Every component that has a purl is checked, at any nesting depth; `metadata.component` (the project itself) is not. The purl types also choose the default feeds to load. Any CycloneDX JSON SBOM works the same way (Syft, Trivy, cdxgen).
- **A `gradle.lockfile`**, written by Gradle once [dependency locking](https://docs.gradle.org/current/userguide/dependency_locking.html) is enabled.

`--sbom` reads an SBOM as the project's *inventory*. `--source FILE -f sbom-cyclonedx` reads it as a vulnerability *source* instead: only its `vulnerabilities[]` section is used.

## Scanner Output Formats

package-checker.sh can consume vulnerability reports from external scanners like Trivy, Semgrep, OSV-Scanner, Grype, and Syft.

### SARIF Format

SARIF (Static Analysis Results Interchange Format) is a standard format for static analysis tool outputs. It's supported by many security tools including Trivy, Semgrep, CodeQL, and others.

**Generating SARIF with Trivy:**

```bash
# Scan filesystem and output SARIF
trivy fs --format sarif --output vulnerabilities.sarif .

# Use with package-checker
package-checker --source vulnerabilities.sarif --format sarif
```

**Notes:**

- Auto-detected for `.sarif` file extension
- Extracts package names and installed versions from SARIF results
- Works with SARIF 2.1.0 format
- Compatible with GitHub Code Scanning uploads

### SBOM CycloneDX Format

SBOM (Software Bill of Materials) in CycloneDX format provides a complete inventory of components and their vulnerabilities. This format is generated by tools like Trivy, Syft, and others.

**Generating SBOM with Trivy:**

```bash
# Generate SBOM in CycloneDX JSON format
trivy fs --format cyclonedx --output sbom.cdx.json .

# Or use the specific CycloneDX format
trivy sbom --format cyclonedx-json --output sbom.cdx.json .

# Use with package-checker
package-checker --source sbom.cdx.json --format sbom-cyclonedx
```

**Notes:**

- Auto-detected for `.sbom`, `.cdx`, `.sbom.json`, `.cdx.json`, and `.sbom.cdx.json` file extensions
- Extracts vulnerabilities from the `vulnerabilities` array
- Parses PURL (Package URL) references to identify packages
- Supports CycloneDX 1.4+ specification

### Trivy JSON Format

Trivy's native JSON output format contains detailed vulnerability information along with package metadata.

**Generating Trivy JSON:**

```bash
# Scan filesystem with JSON output
trivy fs --format json --output trivy-report.json .

# Scan container image
trivy image --format json --output trivy-report.json nginx:latest

# Use with package-checker
package-checker --source trivy-report.json --format trivy-json
```

**Notes:**

- Auto-detected for `.trivy.json` and `.trivy` file extensions
- Extracts package names and installed versions from Trivy's `Results` array
- Works with both filesystem and container image scans
- Compatible with all Trivy vulnerability databases

### Alternative Tools

You can use any tool that generates vulnerability reports in these formats:

```bash
# Using grype for SBOM
grype dir:. -o cyclonedx-json > sbom.json
package-checker --source sbom.json --format sbom-cyclonedx

# Using osv-scanner with SARIF
osv-scanner --format sarif -r . > vulnerabilities.sarif
package-checker --source vulnerabilities.sarif --format sarif

# Using syft for SBOM
syft . -o cyclonedx-json > sbom.json
package-checker --source sbom.json --format sbom-cyclonedx
```

For more detailed information on using these tools, see the [Vulnerability Scanning Tools](./vulnerability-scanning-tools.md) guide.
