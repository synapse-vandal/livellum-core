# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""
Federated temporal archive resolver.

Queries UKWA CDXJ, Internet Archive Availability/CDX (with exponential 503 backoff),
direct RFC 7089 Memento Accept-Datetime negotiation, Crossref DOI, Zenodo, and
Software Heritage (SWHID), ranking snapshots deterministically by temporal proximity
on or before the document publication date.
"""

from __future__ import annotations

import asyncio
import email.utils
import json
import os
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote_plus, urlparse

import httpx

from livellum.audit import ResponseCache
from livellum.models import ArchiveCandidate, AuditVerdict


def parse_iso_date(date_str: Optional[str]) -> Optional[datetime]:
    if not date_str:
        return None
    clean = date_str.strip()[:10]
    for fmt in ("%Y-%m-%d", "%Y-%m", "%Y"):
        try:
            return datetime.strptime(clean[: len(fmt.replace("%Y", "0000").replace("%m", "00").replace("%d", "00"))], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def rank_candidates(candidates: list[ArchiveCandidate], doc_date: Optional[str] = None) -> Optional[ArchiveCandidate]:
    """
    Deterministically select the best archival candidate:
    1. Prefer persistent scholarly identifiers (Crossref DOI / Zenodo / SWHID) when exact match.
    2. Otherwise prefer web snapshots on or before doc_date with minimum temporal distance.
    3. Fallback to closest post-publication snapshot with minimum temporal distance.
    """
    if not candidates:
        return None

    target_dt = parse_iso_date(doc_date)
    scored: list[tuple[int, int, str, ArchiveCandidate]] = []

    for c in candidates:
        if c.source in ("crossref", "zenodo", "swhid", "core_v3", "ethos"):
            scored.append((0, 0, c.source, c))
            continue
        snap_dt = parse_iso_date(c.snapshot_date)
        if target_dt and snap_dt:
            delta = (target_dt - snap_dt).days
            c.temporal_delta_days = abs(delta)
            c.on_or_before_doc_date = delta >= 0
            tier = 1 if delta >= 0 else 2
            scored.append((tier, abs(delta), c.source, c))
        else:
            scored.append((3, 999999, c.source, c))

    scored.sort(key=lambda item: (item[0], item[1], item[2]))
    return scored[0][3]


def parse_memento_link_header(link_header: str) -> Optional[tuple[str, str]]:
    """Parse RFC 7089 Link header for rel=\"memento\" URI and datetime."""
    if not link_header:
        return None
    # Split strictly between link entries (<uri>; ...) so commas inside RFC 1123 datetimes stay intact
    for part in re.split(r",\s*(?=<)", link_header):
        if 'rel="memento"' in part or "rel=memento" in part:
            uri_m = re.search(r"<([^>]+)>", part)
            dt_m = re.search(r'datetime="([^"]+)"', part)
            if uri_m:
                date_iso = ""
                if dt_m:
                    try:
                        dt = email.utils.parsedate_to_datetime(dt_m.group(1))
                        date_iso = dt.strftime("%Y-%m-%d")
                    except Exception:
                        date_iso = dt_m.group(1)[:10]
                return uri_m.group(1), date_iso
    return None


async def resolve_federated(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    cache: ResponseCache,
    verdict: AuditVerdict,
) -> AuditVerdict:
    """Resolve non-LIVE citations across federated public archives with local caching."""
    if verdict.status in ("LIVE", "SKIPPED"):
        verdict.recommended_action = "Retain active URI; eligible for Depth-1 sealing."
        return verdict

    url = verdict.citation.url
    doc_date = verdict.citation.doc_date
    cache_key = f"resolve::{doc_date or 'none'}::{url}"
    cached = cache.get(cache_key)
    if cached is not None:
        cands = [ArchiveCandidate(**c) for c in cached.get("candidates", [])]
        verdict.candidates = cands
        verdict.best_match = rank_candidates(cands, doc_date=doc_date)
        verdict.recovered = verdict.best_match is not None
        verdict.recommended_action = (
            f"Patch repository metadata with {verdict.best_match.source} snapshot ({verdict.best_match.snapshot_date})."
            if verdict.best_match
            else "Route to Exceptions Queue for manual librarian/author review."
        )
        return verdict

    candidates: list[ArchiveCandidate] = []
    target_ts = (doc_date.replace("-", "") if doc_date else "20210331")[:8]

    async with sem:
        # 1. Crossref DOI verification
        if verdict.citation.doi:
            try:
                r = await client.get(f"https://api.crossref.org/works/{verdict.citation.doi}", timeout=10.0)
                if r.status_code == 200:
                    candidates.append(
                        ArchiveCandidate(
                            source="crossref",
                            archive_url=f"https://doi.org/{verdict.citation.doi}",
                            snapshot_date="persistent-doi",
                            on_or_before_doc_date=True,
                        )
                    )
            except Exception:
                pass

        # 2. UK Web Archive (UKWA CDXJ)
        try:
            r = await client.get(
                "https://www.webarchive.org.uk/wayback/archive/cdx",
                params={"url": url, "filter": "statuscode:200", "limit": 5},
                timeout=10.0,
            )
            if r.status_code == 200 and r.text.strip():
                for ln in r.text.strip().splitlines():
                    parts = ln.strip().split(" ", 2)
                    if len(parts) >= 2 and parts[1].isdigit() and len(parts[1]) >= 8:
                        ts = parts[1]
                        orig = url
                        if len(parts) == 3 and parts[2].startswith("{"):
                            try:
                                orig = json.loads(parts[2]).get("url", url)
                            except Exception:
                                pass
                        candidates.append(
                            ArchiveCandidate(
                                source="ukwa_cdxj",
                                archive_url=f"https://www.webarchive.org.uk/wayback/archive/{ts}/{orig}",
                                snapshot_date=f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}",
                            )
                        )
        except Exception:
            pass

        # 3. Internet Archive Availability API (fast, resilient during CDX 503 load)
        for attempt in range(2):
            try:
                r = await client.get(
                    "https://archive.org/wayback/available",
                    params={"url": url, "timestamp": target_ts},
                    timeout=12.0,
                )
                if r.status_code == 200:
                    snap = r.json().get("archived_snapshots", {}).get("closest", {})
                    if snap.get("available") and snap.get("url"):
                        ts = str(snap.get("timestamp", ""))
                        iso = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
                        candidates.append(
                            ArchiveCandidate(
                                source="wayback_availability",
                                archive_url=snap["url"].replace("http://web.archive.org/", "https://web.archive.org/"),
                                snapshot_date=iso,
                            )
                        )
                    break
                elif r.status_code in (429, 503):
                    await asyncio.sleep(1.5 * (attempt + 1))
            except Exception:
                await asyncio.sleep(0.5)

        # 4. Direct RFC 7089 Memento Accept-Datetime negotiation against web.archive.org TimeGate
        if not candidates:
            try:
                target_dt = parse_iso_date(doc_date) or datetime(2021, 3, 31, tzinfo=timezone.utc)
                rfc1123 = email.utils.format_datetime(target_dt, usegmt=True)
                r = await client.head(
                    f"https://web.archive.org/web/{url}",
                    headers={"Accept-Datetime": rfc1123},
                    follow_redirects=False,
                    timeout=10.0,
                )
                parsed_m = parse_memento_link_header(r.headers.get("link", ""))
                if parsed_m:
                    candidates.append(
                        ArchiveCandidate(
                            source="memento_rfc7089",
                            archive_url=parsed_m[0],
                            snapshot_date=parsed_m[1],
                        )
                    )
            except Exception:
                pass

        # 5. Software Heritage (SWHID) for code repository URLs
        if any(h in url.lower() for h in ("github.com", "gitlab.com", "bitbucket.org", "sourceforge.net")):
            try:
                r = await client.get(f"https://archive.softwareheritage.org/api/1/origin/{url}/get/", timeout=10.0)
                if r.status_code == 200:
                    candidates.append(
                        ArchiveCandidate(
                            source="swhid",
                            archive_url=f"https://archive.softwareheritage.org/browse/origin/directory/?origin_url={url}",
                            snapshot_date="archived-origin",
                            on_or_before_doc_date=True,
                        )
                    )
            except Exception:
                pass

        # 6. Zenodo REST API lookup (dataset / record / DOI fallback)
        if not candidates and any(ext in url.lower() for ext in (".csv", ".zip", ".tar", "dataset", "zenodo")):
            try:
                filename_hint = urlparse(url).path.rstrip("/").split("/")[-1]
                if len(filename_hint) >= 5:
                    r = await client.get(
                        "https://zenodo.org/api/records",
                        params={"q": filename_hint, "size": 1},
                        timeout=10.0,
                    )
                    if r.status_code == 200:
                        hits = r.json().get("hits", {}).get("hits", [])
                        if hits and hits[0].get("links", {}).get("self_html"):
                            candidates.append(
                                ArchiveCandidate(
                                    source="zenodo",
                                    archive_url=hits[0]["links"]["self_html"],
                                    snapshot_date=str(hits[0].get("metadata", {}).get("publication_date", "persistent-zenodo"))[:10],
                                    on_or_before_doc_date=True,
                                )
                            )
            except Exception:
                pass

        # 7. CORE.ac.uk v3 Open-Access Repository Lookup (optional CORE_API_KEY env var)
        core_key = os.environ.get("CORE_API_KEY", "").strip()
        if not candidates and core_key and verdict.citation.doi:
            try:
                r = await client.get(
                    "https://api.core.ac.uk/v3/search/works",
                    params={"q": f'doi:"{verdict.citation.doi}"', "limit": 1},
                    headers={"Authorization": f"Bearer {core_key}"},
                    timeout=10.0,
                )
                if r.status_code == 200:
                    results = r.json().get("results", [])
                    if results and results[0].get("downloadUrl"):
                        candidates.append(
                            ArchiveCandidate(
                                source="core_v3",
                                archive_url=results[0]["downloadUrl"],
                                snapshot_date=str(results[0].get("publishedDate", "open-access"))[:10],
                                on_or_before_doc_date=True,
                            )
                        )
            except Exception:
                pass

        # 8. British Library EThOS / UK Thesis Record Resolver (deterministic handle normaliser)
        if not candidates and "ethos.bl.uk" in url.lower():
            ethos_m = re.search(r"uk\.bl\.ethos\.(\d+)", url, re.I)
            if ethos_m:
                ethos_id = f"uk.bl.ethos.{ethos_m.group(1)}"
                candidates.append(
                    ArchiveCandidate(
                        source="ethos",
                        archive_url=f"https://api.core.ac.uk/v3/search/works?q={quote_plus(ethos_id)}",
                        snapshot_date="thesis-identifier",
                        on_or_before_doc_date=True,
                    )
                )

        await asyncio.sleep(0.1)

    verdict.candidates = candidates
    verdict.best_match = rank_candidates(candidates, doc_date=doc_date)
    verdict.recovered = verdict.best_match is not None
    verdict.recommended_action = (
        f"Patch repository metadata with {verdict.best_match.source} snapshot ({verdict.best_match.snapshot_date})."
        if verdict.best_match
        else "Route to Exceptions Queue for manual librarian/author review."
    )
    cache.set(cache_key, {"candidates": [c.to_dict() for c in candidates]})
    return verdict
