
"""CISA Known Exploited Vulnerabilities (KEV) client."""

import requests

KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def get_kev_catalog() -> dict:
    """Download the CISA KEV catalog and index entries by CVE ID."""

    response = requests.get(KEV_CATALOG_URL, timeout=30)
    response.raise_for_status()

    catalog = response.json()

    vulnerabilities = catalog.get("vulnerabilities", [])

    kev_index = {}

    for vulnerability in vulnerabilities:
        cve_id = vulnerability.get("cveID")

        if cve_id:
            kev_index[cve_id] = {
                "date_added": vulnerability.get("dateAdded"),
                "due_date": vulnerability.get("dueDate"),
                "ransomware_use": vulnerability.get(
                    "knownRansomwareCampaignUse"
                )
            }

    return kev_index


def lookup_kev(cve_id: str | None, kev_index: dict) -> dict:
    """Check whether a CVE is present in the KEV catalog."""

    if not cve_id:
        return {
            "is_kev": False,
            "kev_date_added": None,
            "kev_due_date": None,
            "kev_ransomware_use": None
        }

    entry = kev_index.get(cve_id)

    if not entry:
        return {
            "is_kev": False,
            "kev_date_added": None,
            "kev_due_date": None,
            "kev_ransomware_use": None
        }

    return {
        "is_kev": True,
        "kev_date_added": entry["date_added"],
        "kev_due_date": entry["due_date"],
        "kev_ransomware_use": entry["ransomware_use"]
    }
