# Licenses and third-party notices

## Application

The original package-checker.sh code and documentation are licensed under
the MIT License (see [LICENSE](LICENSE)). This does not relicense external
data, tools, or the operating system packages in a container image.

## Advisory feeds

The `data/ghsa*.purl` files are adapted from the
[GitHub Advisory Database](https://github.com/github/advisory-database),
licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Credit is due to GitHub and the contributors to that database.

The `data/osv*.purl` files are adapted from
[OSV.dev](https://osv.dev/) (Google and the contributing advisory databases).
See the [source and license registry](https://google.github.io/osv.dev/data/)
for the individual upstream licenses. In particular, GitHub, PyPI, Go,
Python Software Foundation and Erlang Ecosystem Foundation advisories are
CC BY 4.0; RustSec uses CC0 1.0; OpenSSF malicious-package and Bitnami
advisories use Apache 2.0; Drupal advisories use MIT. Original advisory
IDs/aliases are preserved in the compact feed where available. The feed
generator normalizes names, versions, severity and ranges, and discards
some fields from the original records. These are modified datasets, not
official unmodified upstream publications. The upstream licenses continue
to govern the applicable data; the application's MIT license does not
override them.

## Optional extended scanner

The GitHub workflow can download the unmodified OSV Scanner binary from
its [official release](https://github.com/google/osv-scanner/releases/tag/v2.7.1).
It is an independent tool licensed under
[Apache 2.0](https://github.com/google/osv-scanner/blob/v2.7.1/LICENSE).
It is not bundled in the standard full or lite Docker images.

## Container images

The full and lite images use the official [Alpine Linux image](https://hub.docker.com/_/alpine)
and contain independently licensed runtime packages, including Bash and
GNU Awk (GPL-3.0-or-later) and curl. The application license is not the
license of every component of the image. Each image includes the application
LICENSE, this notice, and `/app/third-party-packages.tsv`, an inventory from
the APK installed database containing package/version/license, origin and
source repository commit. Alpine's build recipes and upstream source
references can be found in the [aports repository](https://gitlab.alpinelinux.org/alpine/aports).
Use the recorded commit and origin to find the corresponding recipe and
source references. See also the [Alpine package database](https://pkgs.alpinelinux.org/).

Redistributors should review each applicable package and dataset license,
including any required corresponding-source and notice obligations. The
inventory and attribution are not a certification of legal compliance.
