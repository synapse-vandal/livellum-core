# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""Deterministic HTTP liveness, soft-404, domain-parking, SSRF guard, and SQLite cache."""

from __future__ import annotations

import asyncio
import html as html_lib
import ipaddress
import json
import re
import socket
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx

from livellum.models import AuditVerdict, CitationRecord

USER_AGENT = "LiVellum-OpenCore/0.1.0 (+https://livellum.co.uk)"

SOFT_404_TITLE_PATTERNS = [
    r"\b404\b",
    r"page not found",
    r"file not found",
    r"document not found",
    r"page cannot be found",
    r"error 404",
    r"domain for sale",
    r"buy this domain",
    r"domain has expired",
    r"this domain is parked",
    r"sedo domain parking",
    r"hugedomains",
]

PARKING_HOSTS = {
    "sedoparking.com",
    "hugedomains.com",
    "dan.com",
    "afternic.com",
    "bodis.com",
    "parkingcrew.net",
    "above.com",
    "buydomains.com",
}


def is_safe_public_url(url: str) -> bool:
    """Block non-HTTP(S) schemes, loopback, RFC 1918 private networks, and link-local hosts."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        return False
    # Direct IP literal check before DNS
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        pass
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
        return True
    except socket.gaierror:
        return True
    except Exception:
        return False


def detect_soft_404(
    orig_url: str,
    final_url: str,
    status_code: int,
    content_type: str,
    body_sample: str,
) -> tuple[bool, str]:
    """Deterministic soft-404, root-redirect, and domain-parking detector (zero LLM)."""
    if status_code != 200:
        return False, ""

    orig_p = urlparse(orig_url)
    final_p = urlparse(final_url)
    orig_host = (orig_p.hostname or "").lower().removeprefix("www.")
    final_host = (final_p.hostname or "").lower().removeprefix("www.")

    for ph in PARKING_HOSTS:
        if final_host == ph or final_host.endswith("." + ph):
            return True, f"Redirected to domain-parking host ({final_host})"

    orig_path = orig_p.path.strip("/")
    final_path = final_p.path.strip("/")
    if len(orig_path) >= 12 and final_path == "" and not final_p.query:
        return True, f"Deep path silently redirected to root homepage ({final_host}/)"

    if "html" in (content_type or "").lower() and body_sample:
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body_sample, re.I | re.S)
        title = re.sub(r"\s+", " ", html_lib.unescape(title_m.group(1))).strip().lower() if title_m else ""
        for pat in SOFT_404_TITLE_PATTERNS:
            if re.search(pat, title, re.I):
                return True, f"Soft-404 / expired page title matched ('{title[:60]}')"

    return False, ""


class ResponseCache:
    """Local SQLite response cache to avoid redundant network traffic."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path) if db_path else ":memory:")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS responses (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def get(self, key: str) -> Optional[dict]:
        cur = self.conn.execute("SELECT payload_json FROM responses WHERE cache_key = ?", (key,))
        row = cur.fetchone()
        return json.loads(row[0]) if row else None

    def set(self, key: str, payload: dict) -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.conn.execute(
            "INSERT OR REPLACE INTO responses (cache_key, payload_json, updated_utc) VALUES (?, ?, ?)",
            (key, json.dumps(payload), now),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


async def check_citation_liveness(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    cache: ResponseCache,
    citation: CitationRecord,
) -> AuditVerdict:
    """Check HTTP liveness, soft-404s, and paywalls politely with local caching."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cache_key = "live::" + citation.url
    cached = cache.get(cache_key)
    if cached:
        return AuditVerdict(
            citation=citation,
            status=cached["status"],
            http_code=cached.get("http_code"),
            final_url=cached.get("final_url"),
            reason=cached.get("reason", ""),
            checked_utc=cached.get("checked_utc", now_utc),
        )

    if not is_safe_public_url(citation.url):
        verdict = AuditVerdict(
            citation=citation,
            status="SKIPPED",
            reason="Blocked by SSRF local-network guard",
            checked_utc=now_utc,
        )
        cache.set(cache_key, {"status": verdict.status, "reason": verdict.reason, "checked_utc": now_utc})
        return verdict

    async with sem:
        try:
            async with client.stream("GET", citation.url, follow_redirects=True) as resp:
                code = resp.status_code
                final_url = str(resp.url)
                ct = resp.headers.get("content-type", "")
                chunks = []
                read_bytes = 0
                if "html" in ct.lower() or code >= 400:
                    async for chunk in resp.aiter_bytes():
                        chunks.append(chunk)
                        read_bytes += len(chunk)
                        if read_bytes >= 32768:
                            break
                body = b"".join(chunks).decode("utf-8", errors="ignore")

            if code == 200:
                is_soft, reason = detect_soft_404(citation.url, final_url, code, ct, body)
                if is_soft:
                    status = "SOFT_404_OR_PARKED"
                elif "just a moment..." in body[:2000].lower() and "cloudflare" in body[:4000].lower():
                    status = "PAYWALLED_OR_BLOCKED"
                    reason = "Bot-wall interstitial challenge"
                else:
                    status = "LIVE"
                    reason = "HTTP 200 OK"
            elif code in (401, 403, 429):
                status = "PAYWALLED_OR_BLOCKED"
                reason = f"Restricted or bot-blocked (HTTP {code})"
            else:
                status = "DEAD_HTTP"
                reason = f"HTTP {code} error"

            verdict = AuditVerdict(
                citation=citation,
                status=status,
                http_code=code,
                final_url=final_url,
                reason=reason,
                checked_utc=now_utc,
            )
        except httpx.TimeoutException:
            verdict = AuditVerdict(citation=citation, status="TIMEOUT", reason="Connection or read timeout", checked_utc=now_utc)
        except Exception as exc:
            verdict = AuditVerdict(citation=citation, status="DEAD_DNS", reason=f"{type(exc).__name__}: {str(exc)[:80]}", checked_utc=now_utc)

    cache.set(
        cache_key,
        {
            "status": verdict.status,
            "http_code": verdict.http_code,
            "final_url": verdict.final_url,
            "reason": verdict.reason,
            "checked_utc": verdict.checked_utc,
        },
    )
    return verdict
