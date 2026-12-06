"""Optional, network-backed OSV coverage and inventory adapter.

Only scan commands are used. Project build scripts, remediation and call analysis
are deliberately not executed. The offline shell scanner remains independent.
"""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

if __package__:
    from .compare_osv import identity
else:
    from compare_osv import identity

RANK = {"unknown": 0, "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}


class ExtendedError(Exception):
    pass


def flag(name, default=False):
    return os.environ.get(name, str(default).lower()) == "true"


def lines(name):
    return [value.strip() for value in os.environ.get(name, "").splitlines() if value.strip()]


def requested():
    return (flag("INPUT_EXTENDED_SCAN") or flag("INPUT_LICENSE_SCAN") or
            bool(os.environ.get("INPUT_LICENSE_ALLOWLIST")) or
            bool(lines("INPUT_IMAGES") or lines("INPUT_IMAGE_ARCHIVES")))


def source_requested():
    return (flag("INPUT_EXTENDED_SCAN") or flag("INPUT_LICENSE_SCAN") or
            bool(os.environ.get("INPUT_LICENSE_ALLOWLIST")))


def allowlist():
    value = os.environ.get("INPUT_LICENSE_ALLOWLIST", "")
    if not value.strip():
        return []
    licenses = [item.strip() for item in value.split(",")]
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]*", item) for item in licenses):
        raise ExtendedError("license-allowlist must contain comma-separated SPDX identifiers")
    return sorted(set(licenses))


def advisory_aliases(advisory):
    return ({value for field in ("id", "cve", "ghsa")
             for value in advisory.get(field, "").replace(",", " ").split()} |
            set(advisory.get("aliases", [])))


def same_advisory(left, right):
    first, second = advisory_aliases(left), advisory_aliases(right)
    ghsa_first = {a for a in first if a.startswith("GHSA-")}
    ghsa_second = {a for a in second if a.startswith("GHSA-")}
    # Preserve independent GHSA advisories sharing a CVE.
    if ghsa_first and ghsa_second and not ghsa_first.intersection(ghsa_second):
        return False
    return bool(first.intersection(second))


def package_fields(package):
    # OSV also reports commit-only packages (vendored or submoduled C/C++).
    version = package.get("version") or package.get("commit")
    name = package.get("name") or package.get("purl") or ("git-commit" if package.get("commit") else None)
    ecosystem = package.get("ecosystem") or ("git" if package.get("commit") else "unknown")
    if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
        raise ExtendedError("OSV report contains a package without an identity")
    # Preserve original ecosystem names for OS/distribution and other new ecosystems.
    eco, name, version = identity({"ecosystem": ecosystem, "name": name, "version": version})
    return {"ecosystem": eco, "name": name, "version": version,
            "package": name + "@" + version}


def normalise_advisory(vuln, groups):
    identifier = vuln["id"]
    if not isinstance(identifier, str) or not identifier:
        raise ExtendedError("OSV report contains an advisory without an ID")
    ids = sorted(set(vuln.get("aliases", [])) | {identifier})
    severity = (vuln.get("database_specific") or {}).get("severity") or ""
    severity = severity.lower() if isinstance(severity, str) else "unknown"
    if severity not in RANK:
        severity = "unknown"
    if severity == "unknown":
        for group in groups:
            if identifier not in group.get("ids", []):
                continue
            try:
                score = float(group.get("max_severity", ""))
            except (TypeError, ValueError):
                continue
            if 0 <= score <= 10:
                severity = ("critical" if score >= 9 else "high" if score >= 7 else
                            "moderate" if score >= 4 else "low" if score > 0 else "unknown")
                break
    return {"id": identifier, "aliases": ids,
            "cve": next((a for a in ids if a.startswith("CVE-")), ""),
            "ghsa": next((a for a in ids if a.startswith("GHSA-")), ""),
            "severity": severity, "source": "osv-live"}


def source_file(path, cwd):
    candidate = Path(path)
    # OSV may report absolute paths; accept only paths within the scan root.
    candidate = (cwd / candidate).resolve()
    if not candidate.is_relative_to(cwd.resolve()):
        raise ExtendedError("OSV report contains a source outside the scan root")
    return candidate.relative_to(cwd.resolve()).as_posix()


def normalize(report, cwd, target, permitted, fail_unknown):
    """Normalize results while preserving each target and its full raw report."""
    if not isinstance(report.get("results"), list):
        raise ExtendedError("Invalid OSV results")
    findings, inventory, violations = [], [], []
    for result in report["results"]:
        if not isinstance(result.get("packages"), list):
            raise ExtendedError("Invalid OSV package list")
        path = result["source"]["path"]
        if not isinstance(path, str) or not path:
            raise ExtendedError("Invalid OSV source path")
        file = source_file(path, cwd) if target == "source" else path
        for entry in result["packages"]:
            package = entry["package"]
            row = {**package_fields(package), "file": file, "target": target}
            # Store both canonical package identity and the provider PURL.
            licenses = entry.get("licenses") or []
            denied = entry.get("license_violations") or []
            if not all(isinstance(items, list) and all(isinstance(item, str) for item in items)
                       for items in (licenses, denied)):
                raise ExtendedError("Invalid OSV license metadata")
            package_row = {**row, "purl": package.get("purl") or "", "licenses": licenses}
            if package.get("os_package_name"):
                package_row["binary_package"] = package["os_package_name"]
            inventory.append(package_row)
            vuln = entry.get("vulnerabilities") or []
            if vuln:
                records = [normalise_advisory(v, entry.get("groups") or []) for v in vuln]
                findings.append({**row, "advisories": records,
                                 "severity": max((a["severity"] for a in records), key=RANK.get)})
            if permitted:
                if denied:
                    violations.append({**row, "licenses": sorted(set(denied)), "reason": "not-allowed"})
                elif (not licenses or all(lic.upper() in ("UNKNOWN", "NOASSERTION") for lic in licenses)) and fail_unknown:
                    violations.append({**row, "licenses": [], "reason": "unknown-license"})
    return {"findings": findings, "inventory": inventory, "license_violations": violations}


def finding_key(row):
    return (row.get("target", "source"), Path(row["file"]).as_posix(),
            *identity(row))


def dedup_findings(findings):
    """Union findings from local and live sources; deduplicate advisory aliases."""
    rows = {}
    for finding in findings:
        key = finding_key(finding)
        if key not in rows:
            rows[key] = {**finding, "advisories": []}
        dest = rows[key]["advisories"]
        for advisory in finding["advisories"]:
            current = dict(advisory)
            # Do not merge records without a stable ID.
            index = 0
            while index < len(dest):
                previous = dest[index]
                if not same_advisory(current, previous):
                    index += 1
                    continue
                current["aliases"] = sorted(advisory_aliases(current) | advisory_aliases(previous))
                if RANK.get(previous.get("severity"), 0) > RANK.get(current.get("severity"), 0):
                    current["severity"] = previous["severity"]
                for field in ("id", "ghsa", "cve", "fix"):
                    if previous.get(field):
                        current[field] = previous[field]
                sources = set(previous.get("source", "").split(", ")) | set(current.get("source", "").split(", "))
                current["source"] = ", ".join(sorted(s for s in sources if s))
                dest.pop(index)
                index = 0  # newly added aliases may connect other records
            dest.append(current)
        rows[key]["severity"] = max((a.get("severity", "unknown").lower() for a in dest),
                                    key=lambda s: RANK.get(s, 0), default="unknown")
    return list(rows.values())


def license_key(row):
    return (*finding_key(row), row["reason"], tuple(row["licenses"]))


def dedup_licenses(rows):
    return list({license_key(row): row for row in rows}.values())


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n")


def inventory_exports(output, inventory):
    """Export the provider inventory, not an asserted full project dependency graph."""
    distinct = {}
    for entry in inventory:
        # PURL distinguishes architecture-specific distribution packages.
        key = (entry["ecosystem"], entry["name"], entry["version"], entry["purl"], entry.get("binary_package", ""))
        distinct[key] = entry
    components, packages = [], []
    for key, entry in sorted(distinct.items()):
        ref = hashlib.sha256(json.dumps(key).encode()).hexdigest()
        name = entry.get("binary_package") or entry["name"]
        component = {"type": "library", "bom-ref": ref, "name": name, "version": entry["version"]}
        if entry["purl"].startswith("pkg:"):
            component["purl"] = entry["purl"]
        if entry["licenses"]:
            component["licenses"] = [{"license": {"name": lic}} for lic in sorted(set(entry["licenses"]))]
        components.append(component)
        package = {"SPDXID": "SPDXRef-Package-" + ref, "name": name,
                   "versionInfo": entry["version"], "downloadLocation": "NOASSERTION",
                   "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
                   "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION"}
        if entry["purl"].startswith("pkg:"):
            package["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER",
                                         "referenceType": "purl", "referenceLocator": entry["purl"]}]
        packages.append(package)
    serial = str(uuid.uuid4())
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json(output / "inventory.cdx.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:" + serial,
        "version": 1, "metadata": {"timestamp": timestamp}, "components": components})
    write_json(output / "inventory.spdx.json", {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "package-checker OSV inventory",
        "documentNamespace": "https://github.com/maxgfr/package-checker.sh/sbom/" + serial,
        "creationInfo": {"creators": ["Tool: package-checker.sh"], "created": timestamp},
        "packages": packages, "documentDescribes": [p["SPDXID"] for p in packages]})


def provider_env():
    # Only the scan runtime and optional Docker transport need environment
    # variables. Do not forward workflow tokens to this secondary process.
    allowed = ("PATH", "HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL",
               "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
               "https_proxy", "http_proxy", "no_proxy", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")
    return {k: os.environ[k] for k in allowed if k in os.environ}


def scan_target(binary, cwd, output, kind, value, permitted):
    output.mkdir(parents=True, exist_ok=False)
    config = output / "trusted-empty.toml"
    config.write_text("")
    path = output / "osv-report.json"
    command = [str(binary), "scan", "source" if kind == "source" else "image",
               "--all-packages", "--all-vulns", "--no-call-analysis=go", "--no-call-analysis=rust",
               "--config", str(config), "--format=json", "--output-file", str(path)]
    if kind == "source":
        command.extend(("--recursive", "--allow-no-lockfiles"))
    elif kind == "archive":
        command.append("--archive")
    if permitted:
        command.append("--licenses=" + ",".join(permitted))
    elif flag("INPUT_LICENSE_SCAN"):
        command.append("--licenses")
    command.extend(("--", str(value)))
    with (output / "osv.log").open("w") as log:
        status = subprocess.run(command, cwd=cwd, env=provider_env(), stdout=log, stderr=subprocess.STDOUT,
                                timeout=900, check=False).returncode
    if status not in (0, 1):
        raise ExtendedError(f"OSV {kind} scan failed (exit {status}); see osv.log")
    try:
        report = json.loads(path.read_text())
        target = "source" if kind == "source" else f"{kind}:{value}"
        # Relative archive names remain stable across runs.
        result = normalize(report, cwd, target, permitted, flag("INPUT_FAIL_ON_UNKNOWN_LICENSES", True))
        if kind != "source" and not result["inventory"]:
            raise ExtendedError("OSV found no packages in the requested image")
        if status == 1 and not (result["findings"] or result["license_violations"]):
            raise ExtendedError("OSV returned findings status but no recognized findings")
        write_json(output / "normalized.json", result)
        inventory_exports(output, result["inventory"])
        return result
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ExtendedError(f"Invalid OSV {kind} report: {exc}") from exc


def run(binary, cwd, output):
    """Scan only explicitly selected targets, never execute the target images."""
    permitted = allowlist()
    images = lines("INPUT_IMAGES")
    archives = lines("INPUT_IMAGE_ARCHIVES")
    jobs = []
    if source_requested():
        jobs.append(("source", ".", "source"))
    for i, image in enumerate(images, 1):
        if image.startswith("-") or any(c.isspace() for c in image):
            raise ExtendedError("Invalid image reference")
        jobs.append(("image", image, f"image-{i}"))
    for i, archive in enumerate(archives, 1):
        p = Path(archive)
        if p.is_absolute() or ".." in p.parts or not (cwd / p).resolve().is_relative_to(cwd.resolve()) or not (cwd / p).is_file():
            raise ExtendedError("Image archive must be a file inside the scan directory")
        jobs.append(("archive", p.as_posix(), f"archive-{i}"))
    total = {"findings": [], "inventory": [], "license_violations": []}
    for kind, value, label in jobs:
        result = scan_target(binary, cwd, output / label, kind, value, permitted)
        for key in total:
            total[key].extend(result[key])
    total["findings"] = dedup_findings(total["findings"])
    total["license_violations"] = dedup_licenses(total["license_violations"])
    write_json(output / "summary.json", {k: len(v) for k, v in total.items()})
    return total
