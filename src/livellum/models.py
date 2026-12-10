# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""Typed data models for deterministic citation extraction, auditing, resolution, and sealing."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class CitationRecord:
    """Single extracted reference from a source document."""
    source_file: str
    url: str
    page: Optional[int] = None
    extraction_layer: str = "text"  # pdf_uri_annotation | pdf_layout_text | docx | latex | oai_dc
    doi: Optional[str] = None
    context: str = ""
    doc_date: Optional[str] = None  # YYYY-MM-DD

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ArchiveCandidate:
    """Candidate archival snapshot or persistent identifier match."""
    source: str          # ukwa_cdxj | wayback_availability | wayback_cdx | memento_rfc7089 | crossref | zenodo | swhid
    archive_url: str
    snapshot_date: str   # YYYY-MM-DD or persistent label
    temporal_delta_days: Optional[int] = None
    on_or_before_doc_date: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AuditVerdict:
    """Deterministic liveness, drift, and archival recovery result for a citation."""
    citation: CitationRecord
    status: str  # LIVE | SOFT_404_OR_PARKED | DEAD_HTTP | DEAD_DNS | PAYWALLED_OR_BLOCKED | TIMEOUT | SKIPPED
    http_code: Optional[int] = None
    final_url: Optional[str] = None
    reason: str = ""
    checked_utc: str = ""
    recovered: bool = False
    best_match: Optional[ArchiveCandidate] = None
    candidates: list[ArchiveCandidate] = field(default_factory=list)
    recommended_action: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
