# Continuous Integration examples

This page contains CI snippets for running `package-checker.sh` in common CI systems.

**Note:** package-checker.sh includes built-in vulnerability feeds (GHSA and OSV) in the `data/` folder. You can use these feeds directly in CI without fetching external sources, or use Docker images that include the feeds.

**Command Reference:** When installed via Homebrew, the command is `package-checker`. When using the script directly, it's `./script.sh`. This documentation uses `./script.sh` for script examples and `package-checker` for Homebrew examples.

## GitHub Actions

### Reusable Workflow (Recommended)

This repository provides a reusable GitHub Actions workflow for automated vulnerability scanning.

#### Basic Usage

Add this to your `.github/workflows/security-check.yml`:

```yaml
name: Security Check

on:
  push:
    branches: [ main ]
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: '0 0 * * 1'  # Weekly on Monday

permissions:
  contents: read

jobs:
  vulnerability-check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      fail-on-vulnerabilities: true
```

**The reusable workflow enables GHSA and OSV together by default**, for every
detected ecosystem. The standalone CLI retains its GHSA-only default. The
workflow uses an isolated copy of the scanner and a separate immutable feed
snapshot for each run; the commit IDs are included in the artifact. A feed
older than two days, a missing report, or an incomplete scan fails the job,
even when findings are tolerated. Repository configuration is opt-in
(`use-config: true`); only enable it for trusted configuration.

For reproducibility, pin both the workflow reference and `script-version` to
the same release or commit containing the CI adapter. Keep `feed-version: main`
to receive the latest advisories, or pin a feed snapshot for reproducible
historical scans (`max-feed-age: 0` explicitly disables the freshness gate).

#### Workflow Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `use-ghsa` | Use the built-in GHSA feeds (every detected ecosystem) | No | `true` |
| `use-osv` | Use the built-in OSV feeds (every detected ecosystem) | No | `true` |
| `source` | Vulnerability source URL or path (single source) | No* | - |
| `sources` | Multiple vulnerability sources (one per line; takes precedence over `source`) | No* | - |
| `source-format` | Format of the last custom source (`json`, `csv`, `purl`, `sarif`, `sbom-cyclonedx`, `trivy-json`) | No | Auto-detected |
| `csv-columns` | CSV column mapping of the last custom source | No | `name,versions` |
| `working-directory` | Directory to scan | No | `.` |
| `fail-on-vulnerabilities` | Fail workflow if vulnerabilities found | No | `true` |
| `script-version` | Scanner and CI adapter ref | No | `main` |
| `feed-version` | Advisory feed snapshot ref | No | `main` |
| `max-feed-age` | Maximum generation age in days; 0 disables freshness gate | No | `2` |
| `mode` | `full` or `new` (only new package/version/file/advisory findings) | No | `full` |
| `base-ref` | Base commit SHA for `new` mode | No | PR or merge-group base SHA |
| `upload-sarif` | Upload SARIF to GitHub Code Scanning | No | `false` |
| `artifact-name` | Explicit unique artifact name | No | Generated, unique per invocation |
| `use-config` | Enable repository configuration | No | `false` |
| `checkout-submodules` | Include public Git submodules | No | `false` |
| `discover-sboms` | Automatically scan CycloneDX and SPDX JSON inventories | No | `true` |
| `extended-scan` | Supplement the local scanner with live OSV source coverage and resolution | No | `false` |
| `images` | Explicit local or remote container image references, one per line | No | - |
| `image-archives` | Container archive paths inside the working directory, one per line | No | - |
| `license-scan` | Retrieve license metadata (enables live source scan) | No | `false` |
| `license-allowlist` | Comma-separated allowed SPDX license identifiers | No | - |
| `fail-on-license-violations` | Independently fail on selected license policy violations | No | `true` |
| `fail-on-unknown-licenses` | Treat unknown license metadata as a violation of an allowlist | No | `true` |
| `minimum-severity` | Gate on any, low, moderate, high or critical; unknown is always included | No | `any` |
| `annotations` | Up to 10 inline finding annotations (full results remain in SARIF) | No | `true` |
| `ref` | Custom checkout ref (full mode, artifact reports only) | No | Event ref |
| `download-artifact` | Named same-run artifact with generated lockfiles/SBOMs (full mode) | No | - |
| `additional-args` | Extra arguments for the script | No | - |
| `only-package-json` | Scan only package.json files (skip lockfiles) | No | `false` |
| `only-lockfiles` | Scan only lockfiles (skip package.json files) | No | `false` |
| `lockfile-types` | Comma-separated list of lockfile types to scan | No | - |

\* At least one source must be provided (`use-ghsa`, `use-osv`, `source`, or `sources`).

The job uploads a uniquely named `vulnerability-scan-results-*` artifact containing:

- `reports/head/vulnerability-report.json` and `vulnerability-report.csv` (also for clean scans).
- `reports/base/` reports when comparing a PR.
- `reports/selected-findings.json` and `reports/results.sarif`.
- `metadata/provenance.json` with the immutable scanner and feed commits.

Workflow outputs: `complete`, `total-occurrences`, `selected-occurrences`,
`blocking-occurrences`, `license-violations`, and `artifact-name`. Use the artifact-name output to download results in another job.
SARIF references the manifest file at line 1 (not a source-code call site). The
job summary includes coverage counters and vulnerability totals.

#### Pull request and Code Scanning

Use the full scan on push/schedule, and the differential scan for PRs and merge
queues. The differential scan compares both revisions using the same snapshot;
existing findings are retained in the complete head report. Any failed or
incomplete baseline blocks the gate. The working directory must exist in both
revisions. Use identical, trusted advisory sources in both scans.

```yaml
name: Dependency security
on:
  push:
    branches: [main]
  pull_request:
  merge_group:
  schedule:
    - cron: '0 7 * * *'
permissions:
  contents: read
  actions: read
  security-events: write
jobs:
  scan:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      mode: ${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') && 'new' || 'full' }}
      upload-sarif: true
```

Code Scanning upload is opt-in: the caller must grant the permissions above,
and the repository must support GitHub Code Scanning. For callers without
these permissions, leave `upload-sarif: false`; the SARIF artifact remains
available. Do not use privileged `pull_request_target` to scan untrusted code.

CycloneDX `*.cdx.json`, SPDX `*.spdx.json` and CycloneDX `bom.json` inventories are discovered by
default in the working directory. Supply an inventory from a trusted build
when a manifest alone cannot enumerate all transitive dependencies (notably
Maven). The scanner does not run package-manager build or installation scripts.
Use `additional-args: '--sbom path/to/inventory.json'` for other filenames.
To consume a generated inventory from a previous job in the same workflow,
upload that job's SBOM as an artifact, set `needs` on the scan job and pass
`download-artifact: dependency-inventory`. The artifact is extracted into a
fresh `.package-checker-input/` directory below the scan root; it is scanned
as data, not executed. Custom checkout refs and downloaded artifacts are
supported in full mode only. Code Scanning upload requires the event ref.


#### Maximum coverage: extended source and image scanning

The default workflow checks the 12 native ecosystems against a frozen GHSA +
OSV feed snapshot, with no live dependency lookups. Set `extended-scan: true`
to add the checksum-pinned OSV Scanner provider. This mode also scans
additional OSV-supported inventories (including Conan/C++, Hackage/Haskell,
CRAN/R, additional .NET and Gradle formats, and SPDX) and resolves supported
Maven transitive dependencies through deps.dev. It retains the native findings
and unions them with the live findings; it also checks resolved versioned
PURLs in the 12 native ecosystems against our own feeds and any explicit
`source` / `sources` inputs. Alias-aware deduplication preserves independent
advisories. The extended provider scans broadly; native lockfile filters and
`additional-args` apply to the local scanner, not the external provider.

```yaml
jobs:
  scan:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      extended-scan: true
      license-scan: true
      license-allowlist: MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC
      minimum-severity: high
      fail-on-unknown-licenses: true
      upload-sarif: true
    permissions:
      contents: read
      actions: read
      security-events: write
```

**Privacy and trust:** extended scanning is explicit opt-in because the live
provider sends package names/versions and resolution requests to OSV.dev and
deps.dev. Do not enable it for confidential dependency inventories without
approval. Both source scans in differential mode use the same pinned provider
binary, but the online service can change between requests. Local GHSA/OSV
feeds remain frozen for both scans. The provider uses a trusted empty
configuration, disables call analysis, and never invokes its remediation
command or installs project dependencies.

For images, list explicit references (prefer immutable digests) or image
archives; the provider extracts package metadata without running the images.
The OSV provider may pull an explicitly requested image if it is not local.

```yaml
jobs:
  scan:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      extended-scan: true
      images: |
        alpine:3.22
      # Or use image-archives with a tar from a trusted build artifact.
      fail-on-vulnerabilities: true
```

Images/archives are full mode only. For an image built in another job, export
it using `docker image save`, upload the archive as an artifact, and use
`download-artifact` plus `image-archives: .package-checker-input/image.tar`.
Use OCI/Docker archives supported by the pinned provider. Image package results
remain in JSON/CSV and the gate; they are not represented as fictitious
repository locations in GitHub SARIF.

Extended artifacts include per-target raw OSV JSON and logs, normalized
findings and inventories, CycloneDX 1.5 and SPDX 2.3 inventories, and
`reports/head/combined-report.json` / `combined-report.csv`. The inventory
exports describe packages extracted by the provider (not an assertion of a
complete dependency graph). The original native JSON/CSV are unchanged.
The combined gate retains all findings; `blocking-findings.json` reflects the
severity threshold. License policy is evaluated separately and is not disabled
by `fail-on-vulnerabilities: false`. Unknown severity is never silently dropped.

Known limitations: the live provider's supported artifact types, dependency
resolution, and third-party data availability determine extended coverage.
Maven test dependencies and unresolved private artifacts may require trusted
pre-generated SBOMs. No scanner can certify the absence of all vulnerabilities.

#### Exit codes

The standalone script exits with `0` when nothing is vulnerable and the scan is complete, `1` when vulnerable packages are found, `2` on an error (invalid input, an unreadable or empty `--source`, unexpected failure, or a search that found no project file because directories could not be read) and `3` when the scan is incomplete (a requested feed missing or failing to load, all of them included, an unreadable, unparsable or unsupported project file, a lockfile that lists packages without a readable version, an unreadable directory, an unfetchable repository). The workflow uses `--strict` and validates the JSON/CSV reports, expected source snapshot and freshness before deciding the gate. `fail-on-vulnerabilities: false` tolerates findings only; errors and incomplete scans always fail. When the scanned directory holds a `bun.lockb`, the workflow installs Bun (`oven-sh/setup-bun`) first, so the binary lockfile is read instead of leaving the scan incomplete.

**Note on `lockfile-types`:** Available types are `npm`, `yarn`, `pnpm`, `bun`, `deno`, `python`, `go`, `rust`, `ruby`, `php`, `maven`, `nuget`, `dart`, `hex`, `swift`, `actions`.

#### Advanced Examples

**Check with both built-in feeds (GHSA and OSV; already the default):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      use-osv: true
      # Both feeds are already enabled by default
```

**Or explicitly specify both:**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      use-ghsa: true
      use-osv: true
```

**Check with default GHSA + OSV and custom source:**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      # GHSA and OSV are used by default
      source: 'https://example.com/custom-vulns.purl'
```

**Check with CSV source:**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      source: 'https://example.com/vulns.csv'
      source-format: 'csv'
      csv-columns: 'name,versions'
```

**Check specific directory:**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      source: './vulnerabilities.json'
      working-directory: './packages/frontend'
```

**Check without failing (report only):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      source: 'https://example.com/vulns.json'
      fail-on-vulnerabilities: false
```

**Multiple sources (custom remote sources):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      sources: |
        https://example.com/vulns1.json
        https://example.com/vulns2.purl
        https://example.com/vulns3.csv
```

**Multiple sources (local files):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      sources: |
        ./data/custom-vulns.json
        ./data/company-advisories.purl
```

**Multiple sources (built-in feeds + custom sources):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      use-ghsa: true
      use-osv: true
      sources: |
        ./data/custom-vulns.json
        https://example.com/company-advisories.purl
```

**Scan only package.json files (skip lockfiles):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      only-package-json: true
      # GHSA and OSV are used by default
```

**Scan only lockfiles (skip package.json files):**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      only-lockfiles: true
      # GHSA and OSV are used by default
```

**Scan only specific lockfile types:**

```yaml
jobs:
  check-yarn:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      lockfile-types: 'yarn'
      # GHSA and OSV are used by default
```

**Scan only npm and yarn lockfiles:**

```yaml
jobs:
  check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      only-lockfiles: true
      lockfile-types: 'npm,yarn'
      # GHSA and OSV are used by default
```

#### Using Local Source Files

You can commit vulnerability feeds directly to your repository and use them as local sources. This is useful for:

- Custom vulnerability databases specific to your organization
- Offline/air-gapped environments
- Faster CI runs (no network fetch required)

**Example workflow structure:**

```text
your-repo/
├── .github/
│   └── workflows/
│       └── security-check.yml
├── security/
│   ├── vulnerabilities.json
│   └── custom-advisories.purl
└── package.json
```

**Complete workflow example:**

```yaml
name: Security Check with Local Sources

on:
  push:
    branches: [ main ]
  pull_request:

jobs:
  vulnerability-check:
    uses: maxgfr/package-checker.sh/.github/workflows/reusable-check.yml@main
    with:
      use-osv: true  # Both default feeds are enabled
      sources: |
        ./security/custom-advisories.purl
      fail-on-vulnerabilities: true
```

This approach combines the default GHSA feed with the OSV feed and your organization's custom vulnerability database stored in the repository.

See [`.github/workflows/example-usage.yml`](../.github/workflows/example-usage.yml) for more examples.

### Using Docker Images

The easiest way to use package-checker.sh in CI with built-in feeds:

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  vulnerability-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check for vulnerabilities (uses default GHSA feed)
        run: |
          docker run -v ${{ github.workspace }}:/workspace \
            ghcr.io/maxgfr/package-checker.sh:latest
```

### Manual Script Execution

If you prefer not to use the Docker image, you can clone the repo and run the script:

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  vulnerability-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          path: project

      - name: Clone package-checker.sh
        uses: actions/checkout@v4
        with:
          repository: maxgfr/package-checker.sh
          path: package-checker

      - name: Check for vulnerabilities (uses default GHSA feed)
        working-directory: project
        run: |
          ../package-checker/script.sh

      - name: Or use custom source
        working-directory: project
        run: |
          curl -sS https://raw.githubusercontent.com/maxgfr/package-checker.sh/refs/heads/main/script.sh | bash -s -- --source https://raw.githubusercontent.com/maxgfr/package-checker.sh/refs/heads/main/data/ghsa.purl
```

To use a private vulnerability source or to increase GitHub API rate limits, supply a token:

```yaml
- name: Check with private source
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  run: |
    curl -sS https://raw.githubusercontent.com/maxgfr/package-checker.sh/refs/heads/main/script.sh | bash -s -- --source https://raw.githubusercontent.com/maxgfr/package-checker.sh/refs/heads/main/data/ghsa.purl
```

## GitLab CI

### Using Docker Image (Recommended)

Example using the official Docker image with built-in feeds:

```yaml
vulnerability-check:
  image: ghcr.io/maxgfr/package-checker.sh:latest
  script:
    - package-checker

# Or use the lightweight image: it bundles no feed, so the built-in feeds
# of the detected ecosystems are downloaded from GitHub
vulnerability-check-lite:
  image: ghcr.io/maxgfr/package-checker.sh-lite:latest
  script:
    - package-checker --default-source-ghsa
```

### Manual Installation

Example for GitLab CI using the `ubuntu:latest` image:

```yaml
vulnerability-check:
  image: ubuntu:latest
  before_script:
    - apt-get update && apt-get install -y curl git
    - git clone https://github.com/maxgfr/package-checker.sh.git /tmp/checker
  script:
    - cd /tmp/checker && ./script.sh
```

## Tips for CI

- **Use Docker images for simplicity**: The official Docker images include built-in vulnerability feeds with automatic defaults
  - Full image: `ghcr.io/maxgfr/package-checker.sh:latest` (all 12 native ecosystem feeds; ~16.6 MB compressed amd64 at v1.18.0)
  - Lightweight: `ghcr.io/maxgfr/package-checker.sh-lite:latest` (~10.5 MB compressed amd64 at v1.18.0, bring your own data)
- **Zero-setup scanning**: package-checker automatically uses the GHSA feed by default - no configuration needed
- Store secrets (GitHub tokens, private URLs) in the CI provider's secret store and reference them as environment variables
- If you only want to fetch packages from GitHub (without scanning), use `--github-only` and `--github-output` to save files for later inspection
- For reproducible results, pin the Docker image to a specific tag or pin the `script.sh` URL to a commit SHA instead of `refs/heads/main`
