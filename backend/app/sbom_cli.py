
"""Command-line runner for ReachGuard: generate SBOM, parse and scan."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .sbom_parser import parse_sbom_file, summarize
from .scanner import generate_sbom
from .osv_client import scan_components


def main() -> int:
    try:
        # Step 1: Generate SBOM
        sbom_path = generate_sbom()

        # Step 2: Parse SBOM
        components = parse_sbom_file(sbom_path)

        # Step 3: Scan components using OSV
        results = scan_components(components)

        # Step 4: Summarize vulnerability results
        counts = {
            "total": len(results),
            "vulnerable": sum(
                1 for r in results if r["status"] == "VULNERABLE"
            ),
            "no_known_vulnerabilities": sum(
                1 for r in results
                if r["status"] == "NO_KNOWN_VULNERABILITIES"
            ),
            "unsupported": sum(
                1 for r in results if r["status"] == "UNSUPPORTED"
            ),
            "errors": sum(
                1 for r in results if r["status"] == "ERROR"
            ),
        }

        # Step 5: Create final report
        report = {
            "project": "ReachGuard",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "sbom_file": str(sbom_path),
            "component_summary": summarize(components),
            "scan_summary": counts,
            "results": results,
        }

        # Step 6: Save report
        report_path = sbom_path.parent / "vulnerability_report.json"
        report_path.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8",
        )

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print("\n========== REACHGUARD SCAN REPORT ==========")
    print(f"SBOM: {sbom_path}")
    print(f"Report: {report_path}")
    print(json.dumps(counts, indent=2))

    print("\n========== COMPONENT RESULTS ==========")

    for result in results:
        print(
            f'{result["package"]}@{result["version"]} '
            f'[{result["status"]}]'
        )

        for vulnerability in result.get("vulnerabilities", []):
            print(f'  Vulnerability ID: {vulnerability.get("id", "N/A")}')

    print("\nScan completed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
