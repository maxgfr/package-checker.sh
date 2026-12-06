#!/usr/bin/env bash
# Install the optional scanner from a version- and checksum-pinned release.
set -euo pipefail
version=2.7.1
destination="${1:?destination required}"
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) platform=linux_amd64; digest=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 ;;
    Linux:aarch64|Linux:arm64) platform=linux_arm64; digest=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81 ;;
    Darwin:x86_64) platform=darwin_amd64; digest=b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b ;;
    Darwin:arm64) platform=darwin_arm64; digest=b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3 ;;
    *) echo 'Unsupported OSV Scanner platform' >&2; exit 2 ;;
esac
# Download only into the caller's isolated tool directory; verify before use.
temp=$(mktemp "${destination}.XXXXXX")
trap 'rm -f -- "$temp"' EXIT
curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error --retry 3 \
    --max-time 300 --output "$temp" \
    "https://github.com/google/osv-scanner/releases/download/v$version/osv-scanner_$platform"
if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$temp")
else
    actual=$(shasum -a 256 "$temp")
fi
if [ "${actual%% *}" != "$digest" ]; then
    echo 'OSV Scanner checksum mismatch; refusing to execute' >&2
    exit 2
fi
chmod 755 "$temp"
mv -- "$temp" "$destination"
"$destination" --version
