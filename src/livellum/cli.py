# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""Command-line interface for LiVellum Open Core (100% deterministic, zero GenAI)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import httpx

from livellum import __version__
from livellum.audit import USER_AGENT, ResponseCache, check_citation_liveness
from livellum.export import export_dublin_core_xml, export_exceptions_queue, export_remediation_csv
from livellum.extract import extract_citations
from livellum.resolve import resolve_federated
from livellum.seal import capture_depth1_to_warc, seal_bundle, verify_bundle_offline


async def _run_audit_pipeline(input_path: Path, out_dir: Path, doc_date: str | None, cache_path: Path | None) -> int:
    citations = extract_citations(input_path, doc_date=doc_date)
    out_dir.mkdir(parents=True, exist_ok=True)
    cache = ResponseCache(cache_path)
    live_sem = asyncio.Semaphore(10)
    arch_sem = asyncio.Semaphore(4)

    timeout = httpx.Timeout(connect=6.0, read=10.0, write=6.0, pool=8.0)
    async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, timeout=timeout) as client:
        verdicts = await asyncio.gather(*(check_citation_liveness(client, live_sem, cache, c) for c in citations))
        await asyncio.gather(*(resolve_federated(client, arch_sem, cache, v) for v in verdicts))
    cache.close()

    (out_dir / "audit_results.json").write_text(
        json.dumps([v.to_dict() for v in verdicts], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    export_dublin_core_xml(verdicts, out_dir / "dublin_core.xml")
    export_remediation_csv(verdicts, out_dir / "remediation.csv")
    export_exceptions_queue(verdicts, out_dir / "exceptions_queue.json", out_dir / "exceptions_queue.csv")
    seal_bundle(out_dir, metadata={"input": str(input_path.name), "doc_date": doc_date or ""})

    live_n = sum(1 for v in verdicts if v.status == "LIVE")
    rec_n = sum(1 for v in verdicts if v.recovered)
    exc_n = sum(1 for v in verdicts if v.status not in ("LIVE", "SKIPPED") and not v.recovered)
    print(f"Audited {len(verdicts)} citations: {live_n} LIVE, {rec_n} RECOVERED, {exc_n} EXCEPTIONS -> {out_dir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="livellum",
        description="LiVellum Open Core: Deterministic citation recovery & Depth-1 archival preservation.",
    )
    p.add_argument("--version", action="version", version=f"livellum-core {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    p_ext = sub.add_parser("extract", help="Extract citations deterministically from PDF, DOCX, LaTeX, or XML.")
    p_ext.add_argument("--input", "-i", required=True, type=Path)
    p_ext.add_argument("--doc-date", default=None, help="Document publication date (YYYY-MM-DD)")
    p_ext.add_argument("--out", "-o", required=True, type=Path)

    p_aud = sub.add_parser("audit", help="Extract, audit liveness/soft-404s, resolve archives, and export patches.")
    p_aud.add_argument("--input", "-i", required=True, type=Path)
    p_aud.add_argument("--doc-date", default=None, help="Document publication date (YYYY-MM-DD)")
    p_aud.add_argument("--out", "-o", required=True, type=Path)
    p_aud.add_argument("--cache", default=None, type=Path, help="Optional SQLite cache path")

    p_cap = sub.add_parser("capture", help="Perform strict Depth-1 capture of a URL into ISO 28500 WARC.")
    p_cap.add_argument("--url", required=True)
    p_cap.add_argument("--out", "-o", required=True, type=Path)

    p_ver = sub.add_parser("verify", help="Verify a sealed preservation bundle completely offline.")
    p_ver.add_argument("--bundle", "-b", required=True, type=Path)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "extract":
        recs = extract_citations(args.input, doc_date=args.doc_date)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps([r.to_dict() for r in recs], indent=2) + "\n", encoding="utf-8")
        print(f"Extracted {len(recs)} citations -> {args.out}")
        return 0

    if args.command == "audit":
        return asyncio.run(_run_audit_pipeline(args.input, args.out, args.doc_date, args.cache))

    if args.command == "capture":
        args.out.mkdir(parents=True, exist_ok=True)
        info = capture_depth1_to_warc(args.url, args.out / "capture.warc.gz")
        seal_bundle(args.out, metadata=info)
        print(json.dumps(info, indent=2))
        return 0

    if args.command == "verify":
        ok, errs = verify_bundle_offline(args.bundle)
        if ok:
            print(f"VERIFIED OK: {args.bundle}")
            return 0
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
