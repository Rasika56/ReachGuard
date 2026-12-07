
"""OSV vulnerability checker for ReachGuard."""

from __future__ import annotations

import requests

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
EPSS_QUERY_URL = "https://api.first.org/data/v1/epss"

def query_osv(name: str, version: str, ecosystem: str) -> dict:
    """Query OSV for vulnerabilities affecting a package version."""

    if not name or not version or not ecosystem:
        raise ValueError("Name, version, and ecosystem are required.")

    payload = {
        "package": {
            "name": name,
            "ecosystem": ecosystem,
        },
        "version": version,
    }

    response = requests.post(
        OSV_QUERY_URL,
        json=payload,
        timeout=15,
    )
    response.raise_for_status()

    return response.json()

def query_epss(cve_id: str) -> dict:
    response = requests.get(
        EPSS_QUERY_URL,
        params={"cve": cve_id},
        timeout=15
    )

    response.raise_for_status()

    data = response.json().get("data", [])

    if not data:
        return {
            "epss_score": None,
            "epss_percentile": None,
            "epss_date": None
        }

    result = data[0]

    return {
        "epss_score": float(result["epss"]),
        "epss_percentile": float(result["percentile"]),
        "epss_date": result["date"]
    }

def scan_components(components):
    """Check all OSV-supported SBOM components."""

    results = []

    for component in components:
        if not component.osv_supported:
            results.append({
                "package": component.name,
                "version": component.version,
                "status": "UNSUPPORTED",
                "vulnerabilities": [],
            })
            continue

        ecosystem = component.ecosystem

        if not ecosystem and component.purl:
            ecosystem = _ecosystem_from_purl(component.purl)

        if not ecosystem:
            results.append({
                "package": component.name,
                "version": component.version,
                "status": "UNSUPPORTED",
                "vulnerabilities": [],
            })
            continue

        try:
            response = query_osv(
                component.name,
                component.version,
                ecosystem,
            )
            vulnerabilities = response.get("vulns", [])

            for vulnerability in vulnerabilities:
                severity_info = vulnerability.get("severity", [])
                cvss_vector = None
                cvss_score = None

                for item in severity_info:
                    if item.get("type") == "CVSS_V3":
                        cvss_vector = item.get("score")
                        break

                if cvss_vector:
                    try:
                        from cvss import CVSS3
                        cvss_score = CVSS3(cvss_vector).scores()[0]
                    except (TypeError, ValueError):
                        cvss_score = None

                vulnerability["cvss_vector"] = cvss_vector
                vulnerability["cvss_score"] = cvss_score

                aliases = vulnerability.get("aliases", [])
                cve_id = next(
                    (alias for alias in aliases if alias.startswith("CVE-")),
                    None,
                )

                if cve_id:
                    try:
                        epss_data = query_epss(cve_id)
                    except requests.RequestException:
                        epss_data = {
                            "epss_score": None,
                            "epss_percentile": None,
                            "epss_date": None,
                        }
                else:
                    epss_data = {
                        "epss_score": None,
                        "epss_percentile": None,
                        "epss_date": None,
                    }

                vulnerability.update(epss_data)

            results.append({
                "package": component.name,
                "version": component.version,
                "status": (
                    "VULNERABLE" if vulnerabilities else "NO_KNOWN_VULNERABILITIES"
                ),
                "vulnerabilities": vulnerabilities,
            })
        except (requests.RequestException, ValueError) as exc:
            results.append({
                "package": component.name,
                "version": component.version,
                "status": "ERROR",
                "error": str(exc),
                "vulnerabilities": [],
            })

    return results


def _ecosystem_from_purl(purl: str) -> str | None:
    """Derive the OSV ecosystem using the existing SBOM parser."""
    from .sbom_parser import ecosystem_from_purl

    return ecosystem_from_purl(purl)
