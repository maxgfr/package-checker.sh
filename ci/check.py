#!/usr/bin/env python3
"""GitHub Actions runner/reporting adapter. The standalone scanner remains Bash-only."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from urllib.parse import quote

if __package__:
    from . import extended
else:
    import extended


class ScanError(Exception):
    pass


def boolean(name, default=False):
    return os.environ.get(name, str(default).lower()) == "true"


def build_source_args():
    args = []
    for name in ("ghsa", "osv"):
        if boolean("INPUT_USE_" + name.upper(), True):
            args.append("--default-source-" + name)
    sources = [s.strip() for s in os.environ.get("INPUT_SOURCES", "").splitlines() if s.strip()]
    if not sources and os.environ.get("INPUT_SOURCE"):
        sources.append(os.environ["INPUT_SOURCE"])
    for source in sources:
        args.extend(("--source", source))
    if not args:
        raise ScanError("At least one vulnerability source is required")
    for env, flag in (("INPUT_SOURCE_FORMAT", "--format"), ("INPUT_CSV_COLUMNS", "--csv-columns")):
        if os.environ.get(env):
            if not sources:
                raise ScanError(f"{flag} requires a custom source")
            args.extend((flag, os.environ[env]))
    return args


def build_args():
    args = build_source_args()
    if boolean("INPUT_ONLY_PACKAGE_JSON") and boolean("INPUT_ONLY_LOCKFILES"):
        raise ScanError("only-package-json and only-lockfiles are mutually exclusive")
    for env, flag in (("INPUT_ONLY_PACKAGE_JSON", "--only-package-json"),
                      ("INPUT_ONLY_LOCKFILES", "--only-lockfiles")):
        if boolean(env):
            args.append(flag)
    if os.environ.get("INPUT_LOCKFILE_TYPES"):
        args.extend(("--lockfile-types", os.environ["INPUT_LOCKFILE_TYPES"]))
    if not boolean("INPUT_USE_CONFIG"):
        args.append("--no-config")
    args.extend(shlex.split(os.environ.get("INPUT_ADDITIONAL_ARGS", "")))
    return args


def read_report(path, status, feeds, max_age):
    if status not in (0, 1, 3):
        raise ScanError(f"Scanner failed (exit {status})")
    try:
        report = json.loads(path.read_text())
        if type(report["incomplete"]) is not bool or not isinstance(report["vulnerabilities"], list):
            raise ValueError("invalid report fields")
        if report["incomplete"] or status == 3:
            raise ScanError("Incomplete scan: " + "; ".join(report["incomplete_reasons"]))
        if bool(report["vulnerabilities"]) != (status == 1):
            raise ValueError("exit code disagrees with report")
        if report["summary"]["total_occurrences"] != len(report["vulnerabilities"]):
            raise ValueError("incorrect occurrence count")
        if not isinstance(report["sources"], list) or not report["sources"]:
            raise ValueError("missing source provenance")
        for source in report["sources"]:
            if source["status"] != "loaded":
                raise ScanError("A requested vulnerability source was not loaded")
            if source["kind"] not in ("ghsa", "osv", "runtime"):
                continue
            if Path(source["origin"]).resolve() != (feeds / source["file"]).resolve():
                raise ScanError("Built-in source did not come from the selected feed snapshot")
            if max_age:
                # The generation date, not the file's checkout or download time.
                first = (feeds / source["file"]).open(encoding="utf-8").readline().strip()
                if not first.startswith("# generated: "):
                    raise ScanError("Built-in feed has no generation date")
                generated = dt.datetime.fromisoformat(first.removeprefix("# generated: ").replace("Z", "+00:00"))
                age = dt.datetime.now(dt.timezone.utc) - generated
                if age > dt.timedelta(days=max_age) or age < -dt.timedelta(hours=1):
                    raise ScanError(f"Feed {source['file']} is outside the configured freshness window")
        for finding in report["vulnerabilities"]:
            if not all(isinstance(finding.get(field), str) and finding[field] for field in
                       ("name", "version", "ecosystem", "file")):
                raise ValueError("invalid finding")
        return report
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ScanError(f"Missing or invalid scanner report: {exc}") from exc


def project_path(file, working_directory):
    path = Path(file)
    if path.is_absolute() or ".." in path.parts:
        raise ScanError("Report contains a path outside the scanned project")
    return (Path(working_directory) / path).as_posix()


def advisories(finding):
    return finding.get("advisories") or [{k: finding.get(k, "") for k in
                                         ("ghsa", "cve", "id", "severity", "source", "fixed_in")}]


def aliases(advisory):
    return extended.advisory_aliases(advisory) or {"custom"}


def occurrence(finding, workdir):
    if finding.get("target", "source") != "source":
        return (finding["target"], finding["file"], finding["ecosystem"], finding["name"], finding["version"])
    return (project_path(finding["file"], workdir), *extended.identity(finding))


def new_findings(head, base, workdir):
    """Compare occurrences and advisory aliases, not just package names."""
    known = {}
    for finding in base["vulnerabilities"]:
        known.setdefault(occurrence(finding, workdir), []).extend(advisories(finding))
    results = []
    for finding in head["vulnerabilities"]:
        old = known.get(occurrence(finding, workdir), [])
        new = [a for a in advisories(finding) if not any(
            extended.same_advisory(a, previous) or (aliases(a) == aliases(previous) == {"custom"})
            for previous in old)]
        if new:
            # Full metadata remains in the head report. Do not attribute an
            # old advisory's severity, ID or fix to a newly introduced one.
            result = {k: v for k, v in finding.items()
                      if k not in ("severity", "ghsa", "cve", "source", "fixed_in")}
            results.append({**result, "advisories": new})
    return results


def sarif(findings, workdir):
    rules, results = {}, {}
    for finding in findings:
        # Image paths are paths inside an image, not Git repository locations.
        # Retain these findings in the JSON/CSV gate and image reports.
        if finding.get("target", "source") != "source":
            continue
        path, eco, name, version = occurrence(finding, workdir)
        for advisory in advisories(finding):
            ids = aliases(advisory)
            identifier = next((i for i in sorted(ids) if i.startswith("GHSA-")),
                              next((i for i in sorted(ids) if i.startswith("CVE-")), sorted(ids)[0]))
            rule_id = f"{eco}:{name}:{identifier}"
            severity = advisory.get("severity", "").lower()
            level = {"critical": "error", "high": "error", "medium": "warning",
                     "moderate": "warning", "low": "note"}.get(severity, "warning")
            rule = {"id": rule_id, "shortDescription": {"text": f"{name}: {identifier}"},
                    "defaultConfiguration": {"level": level}}
            if identifier.startswith("GHSA-"):
                rule["helpUri"] = "https://github.com/advisories/" + quote(identifier, safe="")
            elif identifier != "custom":
                rule["helpUri"] = "https://osv.dev/vulnerability/" + quote(identifier, safe="")
            rules.setdefault(rule_id, rule)
            message = f"{name}@{version} ({eco}): {identifier}"
            fix = advisory.get("fix") or advisory.get("fixed_in")
            if fix:
                message += f"; fixed in {fix}"
            fingerprint = hashlib.sha256(json.dumps([path, eco, name, version, identifier]).encode()).hexdigest()
            results[fingerprint] = {
                "ruleId": rule_id, "level": level, "message": {"text": message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(path, safe="/")},
                                                     "region": {"startLine": 1}}}],
                "partialFingerprints": {"packageAdvisory/v1": fingerprint},
            }
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "package-checker.sh",
                     "informationUri": "https://github.com/maxgfr/package-checker.sh",
                     "rules": list(rules.values())}}, "results": list(results.values())}]}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n")


def safe_workdir(root, workdir):
    if Path(workdir).is_absolute() or ".." in Path(workdir).parts:
        raise ScanError("Working directory must be relative to the checked-out repository")
    path = (root / workdir).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_dir():
        raise ScanError("Working directory must exist inside the checked-out repository")
    return path


def discover_sboms(cwd):
    """Discover CycloneDX/SPDX JSON inventories without executing project tools."""
    ignored = {".git", "node_modules", ".yarn", "vendor", ".cache", ".npm",
               ".pnpm-store", ".cargo", ".gradle", ".m2", "site-packages", "Pods"}
    for directory, dirs, files in os.walk(cwd):
        dirs[:] = sorted(d for d in dirs if d not in ignored)
        for filename in sorted(files):
            path = Path(directory) / filename
            if path.is_symlink():
                continue
            if filename.endswith((".cdx.json", ".spdx.json")):
                yield path.relative_to(cwd).as_posix()
            elif filename == "bom.json":
                # "bom.json" can also be unrelated JSON; only accept CycloneDX.
                try:
                    if json.loads(path.read_text()).get("bomFormat") == "CycloneDX":
                        yield path.relative_to(cwd).as_posix()
                except (OSError, ValueError, AttributeError):
                    pass


def scan(scanner, root, workdir, output, feeds, age, args):
    cwd = safe_workdir(root, workdir)
    output.mkdir(parents=True, exist_ok=False)
    json_path = output / "vulnerability-report.json"
    csv_path = output / "vulnerability-report.csv"
    sbom_args = []
    if boolean("INPUT_DISCOVER_SBOMS", True):
        explicit = {Path(args[i + 1]).as_posix() for i, arg in enumerate(args[:-1]) if arg == "--sbom"}
        for sbom in discover_sboms(cwd):
            if sbom not in explicit:
                sbom_args.extend(("--sbom", sbom))
    command = ["bash", str(scanner), *args, *sbom_args, "--strict", "--data-dir", str(feeds),
               "--local-feeds-only", "--max-feed-age", str(age),
               "--export-json", str(json_path), "--export-csv", str(csv_path)]
    status = subprocess.run(command, cwd=cwd, check=False).returncode
    result = read_report(json_path, status, feeds, age)
    if not csv_path.is_file() or not csv_path.stat().st_size:
        raise ScanError("Scanner did not produce a CSV report")
    return result


def emit_output(name, value):
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fp:
            fp.write(f"{name}={value}\n")


def annotations(report):
    """A short preview in Checks; SARIF and artifacts retain every result."""
    def escape(value, prop=False):
        value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        return value.replace(",", "%2C").replace(":", "%3A") if prop else value

    from urllib.parse import unquote
    for result in report["runs"][0]["results"][:10]:
        path = unquote(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
        print(f"::warning file={escape(path, True)},line=1,title=Dependency advisory::"
              + escape(result["message"]["text"]))


def summary(head, selected, mode, licenses=None, blocking=None):
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        counts = head["summary"]
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fp:
            coverage = head.get("coverage", {})
            fp.write(f"## Package checker — {mode}\n\n"
                     f"- Vulnerable package versions: **{counts['total_unique_vulnerabilities']}**\n"
                     f"- Total occurrences: **{counts['total_occurrences']}**\n"
                     f"- Occurrences subject to this check: **{len(selected)}**\n"
                     f"- Occurrences matching severity gate: **{len(blocking if blocking is not None else selected)}**\n"
                     f"- License policy violations: **{len(licenses or [])}**\n"
                     f"- Package checks: **{coverage.get('package_checks', 'unknown')}**\n"
                     f"- Lockfiles/SBOMs selected: **{coverage.get('lockfiles_discovered', 'unknown')}**\n"
                     f"- Manifests selected: **{coverage.get('manifests_discovered', 'unknown')}**\n"
                     f"- Sources loaded: **{len(head['sources'])}**\n"
                     "- Scan complete. JSON, CSV and SARIF are attached to this run.\n")
            if head.get("extended"):
                inventory = head["extended"]
                fp.write(f"- Extended inventory records: **{inventory['inventory_records']}**\n"
                         f"- Occurrences found in resolved-inventory rescan: **{inventory['inventory_rescan_occurrences']}**\n"
                         f"- Records with license metadata: **{inventory['license_inventory_records']}**\n")


def severity_gate(findings):
    minimum = os.environ.get("INPUT_MINIMUM_SEVERITY", "any").lower()
    if minimum not in ("any", *extended.RANK):
        raise ScanError("minimum-severity must be any, low, moderate, high or critical")
    if minimum == "any":
        return findings
    threshold = extended.RANK[minimum]
    # Unknown severity is conservatively included at every threshold.
    return [finding for finding in findings if any(
        extended.RANK.get(a.get("severity", "unknown").lower(), 0) >= threshold or
        extended.RANK.get(a.get("severity", "unknown").lower(), 0) == 0
        for a in advisories(finding))]


def combined_report(local, external, output):
    native = [{**row, "advisories": advisories(row)} for row in local["vulnerabilities"]]
    findings = extended.dedup_findings(native + external["findings"] + external.get("inventory_findings", []))
    report = {**local, "vulnerabilities": findings, "summary": {
        **local["summary"], "total_occurrences": len(findings),
        "total_unique_vulnerabilities": len({(r["ecosystem"], r["name"], r["version"]) for r in findings}),
    }, "extended": {"provider": "osv-scanner", "inventory_records": len(external["inventory"]),
                    "inventory_rescan_occurrences": len(external.get("inventory_findings", [])),
                    "license_inventory_records": sum(bool(p["licenses"]) for p in external["inventory"]),
                    "license_violations": external["license_violations"]}}
    write_json(output / "combined-report.json", report)
    # Preserve the scanner's original CSV; this supplemental CSV includes
    # image targets and records each advisory independently.
    import csv
    with (output / "combined-report.csv").open("w", newline="", encoding="utf-8") as fp:
        writer = csv.writer(fp)
        writer.writerow(("target", "file", "ecosystem", "name", "version", "advisory", "severity", "sources"))
        for row in findings:
            for advisory in advisories(row):
                values = (row.get("target", "source"), row["file"], row["ecosystem"], row["name"],
                          row["version"], advisory.get("id") or advisory.get("ghsa") or advisory.get("cve", ""),
                          advisory.get("severity", ""), advisory.get("source", ""))
                writer.writerow("'" + v if v.startswith(("=", "+", "-", "@", "\t", "\r")) else v for v in values)
    return report


def rescan_inventory(options, cwd, output, inventory):
    """Check resolved provider inventory against our own feed families too.

    This is what makes extended mode a union, rather than delegating all
    transitive-package vulnerability decisions to the online provider.
    """
    supported = {"npm", "pypi", "golang", "maven", "cargo", "gem", "composer",
                 "nuget", "pub", "hex", "swift", "githubactions"}
    groups = {}
    for package in inventory:
        purl = package["purl"]
        if not purl.startswith("pkg:") or purl[4:].split("/", 1)[0].lower() not in supported:
            continue
        if "@" not in purl.split("?", 1)[0].split("/", 1)[-1]:
            continue
        key = (package["target"], package["file"])
        groups.setdefault(key, {})[purl] = {
            "type": "library", "name": package["name"], "version": package["version"], "purl": purl}
    if not groups:
        return []
    directory = output / "resolved-inventory"
    directory.mkdir()
    mapping = {}
    args = build_source_args()
    for i, (key, packages) in enumerate(sorted(groups.items()), 1):
        file = directory / f"source-{i}.cdx.json"
        write_json(file, {"bomFormat": "CycloneDX", "specVersion": "1.5",
                          "components": list(packages.values())})
        mapping[file.resolve()] = key
        args.extend(("--sbom", str(file)))
    json_path = output / "inventory-vulnerability-report.json"
    command = ["bash", str(options.scanner), str(directory), *args, "--only-lockfiles",
               "--no-runtime-check", "--no-config", "--strict", "--data-dir", str(options.feeds),
               "--local-feeds-only", "--max-feed-age", str(options.max_feed_age),
               "--export-json", str(json_path)]
    status = subprocess.run(command, cwd=cwd, check=False).returncode
    report = read_report(json_path, status, options.feeds, options.max_feed_age)
    results = []
    for row in report["vulnerabilities"]:
        key = (cwd / row["file"]).resolve()
        if key not in mapping:
            raise ScanError("Inventory rescan reported a finding outside its generated inventories")
        target, path = mapping[key]
        results.append({**row, "target": target, "file": path, "advisories": advisories(row)})
    write_json(output / "inventory-rescan-findings.json", results)
    return results


def run_scan(options, root, output, args):
    local = scan(options.scanner, root, options.working_directory, output,
                 options.feeds, options.max_feed_age, args)
    if not extended.requested():
        return local
    cwd = safe_workdir(root, options.working_directory)
    external = extended.run(options.osv_scanner, cwd, output / "osv")
    external["inventory_findings"] = rescan_inventory(options, cwd, output, external["inventory"])
    return combined_report(local, external, output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scanner", type=Path, required=True)
    parser.add_argument("--feeds", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--working-directory", default=".")
    parser.add_argument("--max-feed-age", type=int, default=2)
    parser.add_argument("--osv-scanner", default="osv-scanner", help="OSV Scanner binary for optional extended coverage")
    options = parser.parse_args()
    try:
        if options.max_feed_age < 0:
            raise ScanError("max-feed-age must be non-negative")
        args = build_args()
        for field in ("scanner", "root", "feeds", "output", "base"):
            if getattr(options, field) is not None:
                setattr(options, field, getattr(options, field).resolve())
        if options.base and (extended.lines("INPUT_IMAGES") or extended.lines("INPUT_IMAGE_ARCHIVES")):
            raise ScanError("Container images and archives require full mode")
        output = options.output
        output.mkdir(parents=True, exist_ok=False)
        head = run_scan(options, options.root, output / "head", args)
        selected = head["vulnerabilities"]
        licenses = head.get("extended", {}).get("license_violations", [])
        mode = "full"
        if options.base:
            base = run_scan(options, options.base, output / "base", args)
            selected = new_findings(head, base, options.working_directory)
            prior_licenses = {extended.license_key(row) for row in base.get("extended", {}).get("license_violations", [])}
            licenses = [row for row in licenses if extended.license_key(row) not in prior_licenses]
            mode = "new"
        blocking = severity_gate(selected)
        write_json(output / "selected-findings.json", selected)
        write_json(output / "blocking-findings.json", blocking)
        write_json(output / "selected-license-violations.json", licenses)
        sarif_report = sarif(selected, options.working_directory)
        write_json(output / "results.sarif", sarif_report)
        if boolean("INPUT_ANNOTATIONS", True):
            annotations(sarif_report)
        emit_output("complete", "true")
        emit_output("total-occurrences", len(head["vulnerabilities"]))
        emit_output("selected-occurrences", len(selected))
        emit_output("blocking-occurrences", len(blocking))
        emit_output("license-violations", len(licenses))
        summary(head, selected, mode, licenses, blocking)
        return 1 if ((blocking and boolean("INPUT_FAIL_ON_VULNERABILITIES", True)) or
                     (licenses and boolean("INPUT_FAIL_ON_LICENSE_VIOLATIONS", True))) else 0
    except (ScanError, extended.ExtendedError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        # Escape the command message to prevent multiline workflow commands.
        message = str(exc).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print("::error::" + message, file=sys.stderr)
        emit_output("complete", "false")
        return 3


if __name__ == "__main__":
    sys.exit(main())
