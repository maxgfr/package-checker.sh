#!/usr/bin/env python3
"""Compare complete scanner reports on the public, checked-in fixture corpus."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

ECOSYSTEMS = {"npm": "npm", "PyPI": "pypi", "Go": "golang", "Maven": "maven",
              "NuGet": "nuget", "RubyGems": "gem", "Pub": "pub", "Hex": "hex",
              "Packagist": "composer", "crates.io": "cargo", "SwiftURL": "swift",
              "GitHub Actions": "githubactions"}

# Our feeds are updated once a day: an advisory OSV published since is no missed detection yet.
GRACE = timedelta(days=2)


def is_recent(advisory, now):
    try:
        published = datetime.fromisoformat(advisory.get("published", ""))
    except ValueError:
        return False
    return published.tzinfo is not None and now - published < GRACE


def identity(package):
    ecosystem = ECOSYSTEMS.get(package["ecosystem"], package["ecosystem"])
    name, version = package["name"], package["version"]
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name.lower())
    elif ecosystem in ("npm", "nuget", "composer", "githubactions", "swift"):
        name = name.lower()
    if ecosystem in ("npm", "golang", "swift", "githubactions"):
        version = version.removeprefix("v")
    return ecosystem, name, version


def compare(ours, osv, now=None):
    now = now or datetime.now(timezone.utc)
    if ours.get("incomplete") is not False or not isinstance(osv.get("results"), list):
        raise ValueError("Both scanners must provide complete reports")
    ours_keys = {identity(p) for p in ours["vulnerabilities"]}
    osv_keys = {identity(p["package"]) for r in osv["results"] for p in r["packages"]
                if p.get("vulnerabilities") and p["package"].get("version")}
    if not osv_keys:
        raise ValueError("OSV returned no fixture findings; comparison is not meaningful")
    our_ids = {}
    for package in ours["vulnerabilities"]:
        key = identity(package)
        for advisory in package.get("advisories", []):
            for field in ("id", "cve", "ghsa"):
                our_ids.setdefault(key, set()).update(advisory.get(field, "").replace(",", " ").split())
    osv_ids, settled = {}, {}
    for result in osv["results"]:
        for entry in result["packages"]:
            if not entry["package"].get("version"):
                continue
            key = identity(entry["package"])
            for advisory in entry.get("vulnerabilities", []):
                ids = {advisory["id"], *advisory.get("aliases", [])}
                osv_ids.setdefault((key, advisory["id"]), set()).update(ids)
                settled.setdefault(key, set())
                if not is_recent(advisory, now):
                    settled[key].add(advisory["id"])
    matched_advisories = sum(bool(ids & our_ids.get(key, set())) for (key, _), ids in osv_ids.items())
    missed = sorted(osv_keys - ours_keys)
    return {"package_versions": {"package_checker": len(ours_keys), "osv": len(osv_keys),
                                  "shared": len(ours_keys & osv_keys),
                                  "only_package_checker": len(ours_keys - osv_keys),
                                  "only_osv": len(missed)},
            "missed": [{"package": "/".join(k), "advisories": sorted(settled[k])} for k in missed if settled[k]],
            "too_recent": ["/".join(k) for k in missed if not settled[k]],
            "osv_package_advisories": {"total": len(osv_ids), "matched_by_id_or_alias": matched_advisories,
                                       "unmatched": len(osv_ids) - matched_advisories},
            "coverage_by_ecosystem": {
                e: {"package_checker": sum(k[0] == e for k in ours_keys),
                    "osv": sum(k[0] == e for k in osv_keys),
                    "only_osv": sum(k[0] == e for k in osv_keys - ours_keys)}
                for e in sorted({k[0] for k in ours_keys | osv_keys})}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("package_checker", type=Path)
    parser.add_argument("osv", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = compare(json.loads(args.package_checker.read_text()), json.loads(args.osv.read_text()))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Comparison could not be completed: {exc}", file=sys.stderr)
        return 2
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 1 if result["missed"] else 0


if __name__ == "__main__":
    sys.exit(main())
