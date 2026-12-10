# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""
Depth-1 ISO 28500 WARC archiver, deterministic SHA-256 manifest sealer,
RFC 3161 TimeStampReq builder, and offline bundle tamper verifier.
"""

from __future__ import annotations

import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

from asn1crypto import algos, tsp
from bs4 import BeautifulSoup
import httpx
from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import WARCWriter

from livellum import __version__
from livellum.audit import USER_AGENT, is_safe_public_url

MAX_DEPTH1_BYTES = 50 * 1024 * 1024  # 50 MB hard ceiling per citation
MAX_DEPTH1_ASSETS = 100              # Max direct static render dependencies


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_depth1_assets(base_url: str, html_text: str) -> list[str]:
    """
    Extract strictly Depth-1 static render dependencies (CSS, images, icons, inline PDFs).
    External hyperlinks (<a href> to other pages) are NEVER followed.
    """
    soup = BeautifulSoup(html_text, "html.parser")
    assets: list[str] = []
    seen: set[str] = set()

    def _add(raw_ref: Optional[str]) -> None:
        if not raw_ref or raw_ref.startswith(("data:", "javascript:", "mailto:", "#")):
            return
        resolved = urljoin(base_url, raw_ref.strip())
        parsed = urlparse(resolved)
        if parsed.scheme in ("http", "https") and resolved not in seen:
            seen.add(resolved)
            assets.append(resolved)

    for tag in soup.find_all("link"):
        rel = [r.lower() for r in (tag.get("rel") or [])]
        if any(r in rel for r in ("stylesheet", "icon", "shortcut")):
            _add(tag.get("href"))
    for tag in soup.find_all("img"):
        _add(tag.get("src"))
    for tag in soup.find_all("embed"):
        _add(tag.get("src"))
    for tag in soup.find_all("iframe"):
        src = tag.get("src") or ""
        if src.lower().endswith(".pdf"):
            _add(src)

    return assets[:MAX_DEPTH1_ASSETS]


def write_warc_records(warc_path: Path, captures: list[dict]) -> Path:
    """
    Write captured HTTP responses into a compliant ISO 28500 WARC 1.1 gzip container.
    Each capture dict: {url, status_code, headers (list[(k,v)]), body (bytes)}.
    """
    warc_path.parent.mkdir(parents=True, exist_ok=True)
    with open(warc_path, "wb") as stream:
        writer = WARCWriter(stream, gzip=True)
        warcinfo_payload = (
            f"software: livellum-core/{__version__}\r\n"
            f"format: WARC File Format 1.1 (ISO 28500)\r\n"
            f"conformsTo: https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/\r\n"
            f"capturePolicy: strict-depth-1\r\n"
        ).encode("utf-8")
        writer.write_record(
            writer.create_warcinfo_record(warc_path.name, {"software": f"livellum-core/{__version__}"})
        )
        for cap in captures:
            status_line = f"{cap['status_code']} OK"
            http_headers = StatusAndHeaders(status_line, cap.get("headers", []), protocol="HTTP/1.1")
            record = writer.create_warc_record(
                cap["url"],
                "response",
                payload=io.BytesIO(cap["body"]),
                http_headers=http_headers,
            )
            writer.write_record(record)
    return warc_path


def capture_depth1_to_warc(target_url: str, warc_path: Path, timeout: float = 15.0) -> dict:
    """Fetch target URL (depth 0) + direct static render assets (depth 1) into ISO 28500 WARC."""
    if not is_safe_public_url(target_url):
        raise ValueError(f"Blocked by SSRF local-network guard: {target_url}")

    captures: list[dict] = []
    total_bytes = 0

    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=timeout, follow_redirects=True) as client:
        r0 = client.get(target_url)
        body0 = r0.content[:MAX_DEPTH1_BYTES]
        total_bytes += len(body0)
        ct0 = r0.headers.get("content-type", "")
        captures.append({
            "url": str(r0.url),
            "status_code": r0.status_code,
            "headers": list(r0.headers.items()),
            "body": body0,
        })

        if "html" in ct0.lower():
            asset_urls = extract_depth1_assets(str(r0.url), body0.decode("utf-8", errors="ignore"))
            for a_url in asset_urls:
                if total_bytes >= MAX_DEPTH1_BYTES:
                    break
                if not is_safe_public_url(a_url):
                    continue
                try:
                    ra = client.get(a_url)
                    if ra.status_code == 200 and total_bytes + len(ra.content) <= MAX_DEPTH1_BYTES:
                        total_bytes += len(ra.content)
                        captures.append({
                            "url": str(ra.url),
                            "status_code": ra.status_code,
                            "headers": list(ra.headers.items()),
                            "body": ra.content,
                        })
                except Exception:
                    continue

    write_warc_records(warc_path, captures)
    return {
        "target_url": target_url,
        "warc_file": warc_path.name,
        "records_captured": len(captures),
        "total_bytes": total_bytes,
        "warc_sha256": sha256_file(warc_path),
    }


def build_rfc3161_request(digest_bytes: bytes, cert_req: bool = True) -> bytes:
    """Build a standard DER-encoded RFC 3161 TimeStampReq over a SHA-256 digest."""
    if len(digest_bytes) != 32:
        raise ValueError("RFC 3161 request requires a 32-byte SHA-256 digest.")
    req = tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": digest_bytes,
        }),
        "cert_req": cert_req,
    })
    return req.dump()


def submit_rfc3161_timestamp(manifest_path: Path, tsa_url: str, output_tsr: Path, timeout: float = 15.0) -> Path:
    """Submit a SHA-256 RFC 3161 TimeStampReq to a configured TSA and save the .tsr token."""
    digest = hashlib.sha256(manifest_path.read_bytes()).digest()
    req_der = build_rfc3161_request(digest)
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=timeout) as client:
        resp = client.post(
            tsa_url,
            content=req_der,
            headers={"Content-Type": "application/timestamp-query"},
        )
        resp.raise_for_status()
        output_tsr.write_bytes(resp.content)
    return output_tsr


def seal_bundle(bundle_dir: Path, metadata: Optional[dict] = None) -> Path:
    """
    Generate a deterministic canonical SHA-256 manifest.json covering every artefact in bundle_dir.
    """
    files_map: dict[str, dict] = {}
    for p in sorted(bundle_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(bundle_dir).as_posix()
        if rel in ("manifest.json", "manifest.tsr"):
            continue
        files_map[rel] = {
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }

    manifest = {
        "schema": "livellum-open-core-manifest/v1",
        "software": f"livellum-core/{__version__}",
        "sealed_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "metadata": metadata or {},
        "files": files_map,
    }
    manifest_path = bundle_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest_path


def verify_bundle_offline(bundle_dir: Path) -> tuple[bool, list[str]]:
    """
    Verify every file in a sealed bundle against manifest.json completely offline.
    Returns (passed: bool, diagnostics: list[str]).
    """
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.exists():
        return False, ["Missing manifest.json"]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_map: dict = manifest.get("files", {})
    errors: list[str] = []

    for rel, expected in sorted(files_map.items()):
        fp = bundle_dir / rel
        if not fp.exists():
            errors.append(f"MISSING FILE: {rel}")
            continue
        actual_hash = sha256_file(fp)
        if actual_hash != expected.get("sha256"):
            errors.append(f"HASH MISMATCH: {rel} (expected {expected.get('sha256')[:12]}..., got {actual_hash[:12]}...)")
        if fp.stat().st_size != expected.get("bytes"):
            errors.append(f"SIZE MISMATCH: {rel}")

    # Optional offline RFC 3161 TSR structural + imprint check if manifest.tsr exists
    tsr_path = bundle_dir / "manifest.tsr"
    if tsr_path.exists():
        try:
            tsr = tsp.TimeStampResp.load(tsr_path.read_bytes())
            status_val = tsr["status"]["status"].native
            if status_val not in ("granted", "granted_with_mods"):
                errors.append(f"RFC 3161 TSA status not granted: {status_val}")
            else:
                tst_info = tsr["time_stamp_token"]["content"]["encap_content_info"]["content"].parsed
                imprint = tst_info["message_imprint"]["hashed_message"].native
                actual_manifest_digest = hashlib.sha256(manifest_path.read_bytes()).digest()
                if imprint != actual_manifest_digest:
                    errors.append("RFC 3161 TSR message imprint does not match manifest.json")
        except Exception as exc:
            errors.append(f"RFC 3161 TSR parse error: {exc}")

    return len(errors) == 0, errors
