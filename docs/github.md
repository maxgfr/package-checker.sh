# GitHub integration

package-checker.sh can fetch `package.json` files from GitHub organizations or single repositories, then run the vulnerability check against them.

## Requirements

- Network access to `api.github.com`
- (Recommended) A GitHub personal access token (PAT) for higher rate limits and private repositories

You can pass the token explicitly with `--github-token` or via the `GITHUB_TOKEN` environment variable. Prefer the variable: command-line arguments are visible to the other users of the machine. The script itself passes the token to `curl` through a private configuration, never as an argument.

## Scan a GitHub organization

Scan all repositories in an organization and immediately check them against your vulnerability database:

```bash
GITHUB_TOKEN="$GITHUB_TOKEN" package-checker \
  --github-org my-org \
  --source ./my-vulns.json
```

Or, passing the token as a flag:

```bash
package-checker \
  --github-org my-org \
  --github-token "$GITHUB_TOKEN" \
  --source ./my-vulns.json
```

## Scan a single repository

```bash
package-checker \
  --github-repo owner/repo \
  --github-token "$GITHUB_TOKEN" \
  --source ./my-vulns.json
```

For public repositories you may omit the token, but requests will be rate limited by GitHub.

## Fetch only (no analysis)

Sometimes you only want to download `package.json` files and inspect them locally or run several tools on them.

```bash
package-checker \
  --github-org my-org \
  --github-only \
  --github-output ./my-packages
```

This will:

- List repositories in `my-org`
- Fetch their `package.json` files
- Write them under `./my-packages`
- Skip the vulnerability scan step
- Exit with 3 when some repositories could not be fetched (0 when all were)

## Where the files are saved

Each repository is saved in `<output>/<repository>` (`--github-output`, `./packages` by default):

- The files are downloaded beside that directory and moved into place once they are all there. After a failed download, the previous copy is still complete.
- A directory that holds anything else than files saved by an earlier fetch (a local workspace, or a file you added) is left as it is and the repository is reported as not fetched. Choose another `--github-output`, or move the directory away.
- The scan covers the repositories fetched by the current run only. Copies of other repositories in the same directory are ignored.

## Using configuration files

You can put default GitHub settings in `.package-checker.config.json`:

```json
{
  "github": {
    "org": "my-org",
    "token": "",
    "output": "./packages"
  }
}
```

Then run:

```bash
package-checker --config .package-checker.config.json --source ./my-vulns.json
```

Command-line flags still override config values. See [Configuration](./configuration.md) for more details.

## Create GitHub issues automatically

You can automatically create GitHub issues for repositories with vulnerabilities. Two modes are available:

### Multiple issues (one per package)

Use `--create-multiple-issues` to create **one issue per vulnerable package**:

```bash
package-checker \
  --github-org my-org \
  --github-token "$GITHUB_TOKEN" \
  --source ./my-vulns.json \
  --create-multiple-issues
```

### Single consolidated issue

Use `--create-single-issue` to create **one issue containing all vulnerabilities**:

```bash
package-checker \
  --github-repo owner/repo \
  --github-token "$GITHUB_TOKEN" \
  --source ./my-vulns.json \
  --create-single-issue
```

### Comparison

| Flag | Issues Created | Best For |
|------|----------------|----------|
| `--create-multiple-issues` | One per vulnerable package | Tracking individual package updates |
| `--create-single-issue` | One consolidated report | Overview of all security issues |

### Issue content

Both modes include:

- Severity levels with visual indicators (🔴 Critical, 🟠 High, 🟡 Medium, 🟢 Low)
- Links to GHSA advisories and CVE details
- Affected files and versions
- Recommendations for remediation
- Automatic labeling with `security`, `vulnerability` and `dependencies` tags

**Note:** Both flags require a GitHub token with `repo` scope to create issues.

## Direct package lookup with GitHub scanning

You can combine direct package lookup with GitHub organization scanning to find where a specific package is used:

```bash
# Find all repositories using a specific package version
package-checker \
  --github-org my-org \
  --github-token "$GITHUB_TOKEN" \
  --package-name next \
  --package-version 16.0.3

# Find all repositories using any version of a package
package-checker \
  --github-org my-org \
  --github-token "$GITHUB_TOKEN" \
  --package-name lodash

# Find repositories with packages in a version range
package-checker \
  --github-org my-org \
  --github-token "$GITHUB_TOKEN" \
  --package-name express \
  --package-version '^4.17.0'
```

This is useful for:

- Incident response: "Which repos use the vulnerable version?"
- Upgrade planning: "Where do we need to update this package?"
- Dependency auditing: "Is anyone still using this deprecated package?"
