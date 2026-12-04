import json
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib import request
from urllib.error import URLError

MANIFEST_FILES = frozenset({"requirements.txt", "pyproject.toml", "pom.xml", "build.gradle"})

# Curated advisory baseline: (ecosystem, package_lower) -> (fixed_version, cve_id, severity, summary)
LOCAL_ADVISORIES: dict[tuple[str, str], tuple[str, str, str, str]] = {
    ("PyPI", "django"): ("4.2.16", "CVE-2024-45231", "High", "Upgrade Django to >= 4.2.16 to address known security advisories."),
    ("PyPI", "flask"): ("2.3.2", "CVE-2023-30861", "High", "Upgrade Flask to >= 2.3.2 to fix session cookie Vary header issue."),
    ("PyPI", "requests"): ("2.32.0", "CVE-2024-35195", "Medium", "Upgrade requests to >= 2.32.0 to ensure strict TLS session verification."),
    ("PyPI", "pyyaml"): ("6.0.1", "CVE-2020-14343", "Critical", "Upgrade PyYAML to >= 6.0.1 and use yaml.safe_load()."),
    ("PyPI", "urllib3"): ("2.2.2", "CVE-2024-37891", "Medium", "Upgrade urllib3 to >= 2.2.2 to avoid Proxy-Authorization header leaks."),
    ("PyPI", "jinja2"): ("3.1.4", "CVE-2024-34064", "Medium", "Upgrade Jinja2 to >= 3.1.4 to fix XSS in xmlattr filter."),
    ("PyPI", "cryptography"): ("42.0.5", "CVE-2024-26130", "High", "Upgrade cryptography to >= 42.0.5."),
    ("PyPI", "pillow"): ("10.3.0", "CVE-2024-28219", "High", "Upgrade Pillow to >= 10.3.0."),
    ("Maven", "org.apache.logging.log4j:log4j-core"): ("2.17.1", "CVE-2021-44228", "Critical", "Upgrade log4j-core to >= 2.17.1 to remediate Log4Shell RCE."),
    ("Maven", "com.fasterxml.jackson.core:jackson-databind"): ("2.15.0", "CVE-2022-42003", "High", "Upgrade jackson-databind to >= 2.15.0."),
    ("Maven", "org.springframework:spring-webmvc"): ("6.0.0", "CVE-2022-22965", "Critical", "Upgrade spring-webmvc to >= 6.0.0 (Spring4Shell)."),
    ("Maven", "org.yaml:snakeyaml"): ("2.0", "CVE-2022-1471", "Critical", "Upgrade snakeyaml to >= 2.0 to prevent unsafe deserialization."),
}


def _parse_version(raw: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", raw)
    return tuple(int(p) for p in parts[:4]) if parts else (0,)


def _is_below(version: str, fixed_version: str) -> bool:
    v_parts = list(_parse_version(version))
    f_parts = list(_parse_version(fixed_version))
    max_len = max(len(v_parts), len(f_parts))
    v_parts.extend([0] * (max_len - len(v_parts)))
    f_parts.extend([0] * (max_len - len(f_parts)))
    return tuple(v_parts) < tuple(f_parts)


def _extract_dependencies(filename: str, content: str) -> list[tuple[str, str, str, int, str]]:
    """Return list of (ecosystem, package_name, version, line_number, snippet)."""
    lowered = filename.lower()
    deps: list[tuple[str, str, str, int, str]] = []
    lines = content.splitlines()

    if lowered == "requirements.txt":
        req_re = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(?:==|<=)\s*([0-9][A-Za-z0-9._-]*)")
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = req_re.match(stripped)
            if match:
                deps.append(("PyPI", match.group(1), match.group(2), idx, stripped[:200]))
    elif lowered == "pyproject.toml":
        toml_re = re.compile(r"[\"']([A-Za-z0-9._-]+)\s*(?:==|<=)\s*([0-9][A-Za-z0-9._-]*)[\"']")
        for idx, line in enumerate(lines, start=1):
            for match in toml_re.finditer(line):
                deps.append(("PyPI", match.group(1), match.group(2), idx, line.strip()[:200]))
    elif lowered == "pom.xml":
        try:
            root = ET.fromstring(content)
            for dep in root.iter():
                if dep.tag.endswith("dependency"):
                    group_id = next((c.text.strip() for c in dep if c.tag.endswith("groupId") and c.text), "")
                    artifact_id = next((c.text.strip() for c in dep if c.tag.endswith("artifactId") and c.text), "")
                    version = next((c.text.strip() for c in dep if c.tag.endswith("version") and c.text), "")
                    if group_id and artifact_id and version and not version.startswith("${"):
                        pkg = f"{group_id}:{artifact_id}"
                        line_num = next(
                            (i for i, l in enumerate(lines, start=1) if artifact_id in l),
                            1,
                        )
                        deps.append(("Maven", pkg, version, line_num, f"{pkg}:{version}"[:200]))
        except ET.ParseError:
            return deps
    elif lowered == "build.gradle":
        gradle_re = re.compile(r"[\"']([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([0-9][^\"']+)[\"']")
        for idx, line in enumerate(lines, start=1):
            for match in gradle_re.finditer(line):
                deps.append(("Maven", match.group(1), match.group(2), idx, line.strip()[:200]))
    return deps


def _query_osv_batch(
    deps: list[tuple[str, str, str, int, str]],
    timeout: int = 10,
) -> tuple[list[dict[str, Any]], str | None]:
    if not deps:
        return [], None
    queries = [
        {"package": {"name": pkg, "ecosystem": eco}, "version": ver}
        for eco, pkg, ver, _, _ in deps
    ]
    req = request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        results = payload.get("results", [])
        findings: list[dict[str, Any]] = []
        for idx, entry in enumerate(results):
            vulns = entry.get("vulns") if isinstance(entry, dict) else None
            if not vulns or idx >= len(deps):
                continue
            _, pkg, ver, line_num, snippet = deps[idx]
            first_id = str(vulns[0].get("id") or "OSV-ADVISORY")
            findings.append({
                "rule_id": first_id,
                "vulnerability_type": "Vulnerable Dependency",
                "severity": "High",
                "line_number": line_num,
                "code_snippet": snippet,
                "description": f"{pkg}=={ver} matched {len(vulns)} advisory record(s) in OSV ({first_id}). Upgrade to a patched release.",
                "scanner_source": "dependency",
                "status": "confirmed",
            })
        return findings, None
    except (URLError, TimeoutError, OSError, json.JSONDecodeError):
        return [], "OSV dependency advisory lookup unavailable; local advisory rules were used."


def scan_dependencies(
    filename: str,
    content: str,
    enable_osv: bool = False,
) -> dict[str, Any]:
    deps = _extract_dependencies(filename, content)
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen: set[tuple[str, int]] = set()

    for eco, pkg, ver, line_num, snippet in deps:
        advisory = LOCAL_ADVISORIES.get((eco, pkg.lower()))
        if advisory and _is_below(ver, advisory[0]):
            fixed_ver, cve_id, severity, summary = advisory
            findings.append({
                "rule_id": cve_id,
                "vulnerability_type": "Vulnerable Dependency",
                "severity": severity,
                "file_name": filename,
                "line_number": line_num,
                "code_snippet": snippet,
                "description": f"Vulnerable package {pkg} ({ver} < {fixed_ver}). {summary}",
                "scanner_source": "dependency",
                "status": "confirmed",
            })
            seen.add((cve_id, line_num))

    if enable_osv and deps:
        osv_findings, osv_warning = _query_osv_batch(deps)
        if osv_warning:
            warnings.append(osv_warning)
        for item in osv_findings:
            key = (str(item["rule_id"]), int(item["line_number"]))
            if key not in seen:
                item["file_name"] = filename
                findings.append(item)
                seen.add(key)

    return {
        "findings": findings,
        "warnings": warnings,
        "status": "partially_completed" if warnings else "completed",
    }
