# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""Repository patch exporters: Dublin Core XML, RFC-4180 CSV, Exceptions Queue, and Markdown."""

from __future__ import annotations

import csv
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from livellum.models import AuditVerdict


def export_dublin_core_xml(verdicts: list[AuditVerdict], xml_path: Path) -> Path:
    """
    Generate Glassbox Dublin Core XML patch metadata for DSpace / EPrints / Pure.
    Original citations are never overwritten; archive proxies are appended cleanly.
    """
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    root = ET.Element("dublin_core", attrib={"schema": "dc"})

    for v in verdicts:
        if not v.recovered or not v.best_match:
            continue
        el_rel = ET.SubElement(root, "dcvalue", attrib={"element": "relation", "qualifier": "isReplacedBy"})
        el_rel.text = v.best_match.archive_url

        el_prov = ET.SubElement(root, "dcvalue", attrib={"element": "description", "qualifier": "provenance"})
        el_prov.text = (
            f"Original URI: {v.citation.url} | Status: {v.status} ({v.http_code or 'ERR'}) | "
            f"Recovered via {v.best_match.source} ({v.best_match.snapshot_date}) | "
            f"Verified UTC: {v.checked_utc}"
        )

    ET.indent(root, space="  ")
    ET.ElementTree(root).write(str(xml_path), encoding="utf-8", xml_declaration=True)
    return xml_path


def export_remediation_csv(verdicts: list[AuditVerdict], csv_path: Path) -> Path:
    """Export RFC-4180 UTF-8-SIG librarian remediation spreadsheet."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Source_File",
            "Page",
            "Extraction_Layer",
            "Original_URL",
            "Status",
            "HTTP_Code",
            "Recovered",
            "Archive_Source",
            "Archive_URL",
            "Archive_Date",
            "Recommended_Action",
        ])
        for v in verdicts:
            writer.writerow([
                v.citation.source_file,
                v.citation.page or "",
                v.citation.extraction_layer,
                v.citation.url,
                v.status,
                v.http_code or "",
                "YES" if v.recovered else "NO",
                v.best_match.source if v.best_match else "",
                v.best_match.archive_url if v.best_match else "",
                v.best_match.snapshot_date if v.best_match else "",
                v.recommended_action,
            ])
    return csv_path


def export_exceptions_queue(verdicts: list[AuditVerdict], json_path: Path, csv_path: Path) -> tuple[Path, Path]:
    """Export unresolved non-LIVE citations into a concise Exceptions Queue (JSON + CSV)."""
    exceptions = [v for v in verdicts if v.status not in ("LIVE", "SKIPPED") and not v.recovered]
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps([v.to_dict() for v in exceptions], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Source_File", "Page", "Original_URL", "Status", "HTTP_Code", "Reason"])
        for v in exceptions:
            writer.writerow([
                v.citation.source_file,
                v.citation.page or "",
                v.citation.url,
                v.status,
                v.http_code or "",
                v.reason,
            ])
    return json_path, csv_path
