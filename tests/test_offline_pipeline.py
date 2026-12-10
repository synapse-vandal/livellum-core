# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""100% offline deterministic unit and integration test suite for livellum-core."""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import docx
import fitz
from warcio.archiveiterator import ArchiveIterator

from livellum.audit import detect_soft_404, is_safe_public_url
from livellum.export import export_dublin_core_xml, export_exceptions_queue, export_remediation_csv
from livellum.extract import (
    extract_citations,
    normalize_url,
    stitch_broken_lines,
)
from livellum.models import ArchiveCandidate, AuditVerdict, CitationRecord
from livellum.resolve import parse_memento_link_header, rank_candidates
from livellum.seal import (
    build_rfc3161_request,
    extract_depth1_assets,
    seal_bundle,
    verify_bundle_offline,
    write_warc_records,
)


def test_url_normalization_and_prose_glue():
    assert normalize_url("https://github.com/TrustAI/DeepConcolic,withthe") == "https://github.com/TrustAI/DeepConcolic"
    assert normalize_url(r"https://example.org/policy\_report\-2021.pdf.") == "https://example.org/policy_report-2021.pdf"
    assert normalize_url("https://münchen.de/forschung/bericht.html") == "https://xn--mnchen-3ya.de/forschung/bericht.html"
    assert normalize_url("ftp://example.org/file.txt") is None


def test_latex_and_pdf_line_stitching():
    broken = "See http://www.sciencedirect.com/science/article/B6TJM-\n4D07THF-F/2/hash for details."
    stitched = stitch_broken_lines(broken)
    assert "http://www.sciencedirect.com/science/article/B6TJM-4D07THF-F/2/hash" in stitched


def test_dual_layer_pdf_extraction(tmp_path: Path):
    pdf_path = tmp_path / "sample_thesis.pdf"
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Primary link text: https://example.org/report-2020.pdf")
    rect = fitz.Rect(72, 90, 260, 110)
    page.insert_text((72, 104), "Annotated link label")
    page.insert_link({"kind": fitz.LINK_URI, "from": rect, "uri": "https://example.edu/annotated-dataset/v1"})
    doc.save(str(pdf_path))
    doc.close()

    recs = extract_citations(pdf_path, doc_date="2020-06-15")
    urls = {r.url for r in recs}
    layers = {r.url: r.extraction_layer for r in recs}
    assert "https://example.edu/annotated-dataset/v1" in urls
    assert layers["https://example.edu/annotated-dataset/v1"] == "pdf_uri_annotation"
    assert "https://example.org/report-2020.pdf" in urls


def test_docx_latex_and_oai_dc_extraction(tmp_path: Path):
    # DOCX
    d_path = tmp_path / "memo.docx"
    d = docx.Document()
    d.add_paragraph("Reference URL: https://example.org/policy-whitepaper.pdf")
    d.save(str(d_path))
    d_recs = extract_citations(d_path)
    assert [r.url for r in d_recs] == ["https://example.org/policy-whitepaper.pdf"]

    # LaTeX
    t_path = tmp_path / "paper.tex"
    t_path.write_text(
        "% Commented link https://ignored.example.org/skip\n"
        "\\href{https://doi.org/10.1016/j.nima.2004.07.056}{NIM Paper}\n"
        "\\url{https://example.org/dataset/2021}\n",
        encoding="utf-8",
    )
    t_recs = extract_citations(t_path)
    t_urls = {r.url for r in t_recs}
    assert "https://doi.org/10.1016/j.nima.2004.07.056" in t_urls
    assert "https://example.org/dataset/2021" in t_urls
    assert "https://ignored.example.org/skip" not in t_urls

    # LaTeX .bbl bibliography
    bbl_path = tmp_path / "paper.bbl"
    bbl_path.write_text(
        "\\bibitem{ref1} Author (2020). \\url{https://example.ac.uk/thesis/2020.pdf}\n",
        encoding="utf-8",
    )
    bbl_recs = extract_citations(bbl_path)
    assert [r.url for r in bbl_recs] == ["https://example.ac.uk/thesis/2020.pdf"]

    # OAI-DC XML
    x_path = tmp_path / "record.xml"
    x_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<oai_dc:dc xmlns:oai_dc="http://www.openarchives.org/OAI/2.0/oai_dc/" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        "<dc:identifier>https://example.ac.uk/handle/1000/42</dc:identifier>"
        "</oai_dc:dc>",
        encoding="utf-8",
    )
    x_recs = extract_citations(x_path)
    assert [r.url for r in x_recs] == ["https://example.ac.uk/handle/1000/42"]


def test_ssrf_guard_and_soft_404():
    assert is_safe_public_url("http://127.0.0.1/admin") is False
    assert is_safe_public_url("http://169.254.169.254/latest/meta-data/") is False
    assert is_safe_public_url("http://10.0.0.1/internal") is False
    assert is_safe_public_url("file:///etc/passwd") is False

    is_soft, _ = detect_soft_404(
        "https://example.org/reports/2018/climate-annex.pdf",
        "https://example.org/",
        200,
        "text/html",
        "<html><title>Welcome</title></html>",
    )
    assert is_soft is True

    is_parked, _ = detect_soft_404(
        "https://old-project.org/docs/spec.html",
        "https://sedoparking.com/lander",
        200,
        "text/html",
        "<html><title>Domain For Sale</title></html>",
    )
    assert is_parked is True


def test_temporal_ranking_and_memento_parsing():
    cands = [
        ArchiveCandidate(source="wayback_availability", archive_url="https://web.archive.org/web/20240101/https://x.org", snapshot_date="2024-01-01"),
        ArchiveCandidate(source="ukwa_cdxj", archive_url="https://www.webarchive.org.uk/wayback/archive/20201110/https://x.org", snapshot_date="2020-11-10"),
        ArchiveCandidate(source="wayback_cdx", archive_url="https://web.archive.org/web/20180501/https://x.org", snapshot_date="2018-05-01"),
    ]
    best = rank_candidates(cands, doc_date="2021-03-31")
    assert best is not None
    assert best.source == "ukwa_cdxj"
    assert best.on_or_before_doc_date is True

    link_hdr = '<https://web.archive.org/web/20201015000000/https://example.org>; rel="memento"; datetime="Thu, 15 Oct 2020 00:00:00 GMT"'
    parsed = parse_memento_link_header(link_hdr)
    assert parsed == ("https://web.archive.org/web/20201015000000/https://example.org", "2020-10-15")


def test_depth1_assets_warc_seal_rfc3161_and_tamper_detection(tmp_path: Path):
    sample_html = (
        '<html><head><link rel="stylesheet" href="/css/main.css"></head>'
        '<body><img src="img/chart.png"><a href="https://external.example.com/do-not-crawl">Link</a></body></html>'
    )
    assets = extract_depth1_assets("https://example.org/paper/index.html", sample_html)
    assert "https://example.org/css/main.css" in assets
    assert "https://example.org/paper/img/chart.png" in assets
    assert "https://external.example.com/do-not-crawl" not in assets

    bundle_dir = tmp_path / "sealed_bundle"
    warc_path = bundle_dir / "citation_001.warc.gz"
    write_warc_records(
        warc_path,
        [{
            "url": "https://example.org/paper/index.html",
            "status_code": 200,
            "headers": [("Content-Type", "text/html; charset=utf-8")],
            "body": sample_html.encode("utf-8"),
        }],
    )
    # Read back WARC records to verify ISO 28500 compliance
    rec_types = []
    with open(warc_path, "rb") as stream:
        for rec in ArchiveIterator(stream):
            rec_types.append(rec.rec_type)
    assert "warcinfo" in rec_types
    assert "response" in rec_types

    manifest_path = seal_bundle(bundle_dir, metadata={"case": "offline-test"})
    ok, errs = verify_bundle_offline(bundle_dir)
    assert ok is True
    assert errs == []

    # Verify RFC 3161 DER TimeStampReq generation
    digest = hashlib.sha256(manifest_path.read_bytes()).digest()
    tsq = build_rfc3161_request(digest)
    assert len(tsq) > 40

    # Tamper detection: alter 1 byte in WARC and confirm verification fails
    warc_bytes = bytearray(warc_path.read_bytes())
    warc_bytes[-1] ^= 0xFF
    warc_path.write_bytes(bytes(warc_bytes))
    ok2, errs2 = verify_bundle_offline(bundle_dir)
    assert ok2 is False
    assert any("HASH MISMATCH" in e for e in errs2)


def test_glassbox_exports_and_exceptions_queue(tmp_path: Path):
    rec_ok = CitationRecord(source_file="thesis.pdf", url="https://old.example.org/dead", page=12)
    rec_exc = CitationRecord(source_file="thesis.pdf", url="https://paywall.example.org/secret", page=15)
    v1 = AuditVerdict(
        citation=rec_ok,
        status="DEAD_HTTP",
        http_code=404,
        checked_utc="2026-12-10T04:45:00Z",
        recovered=True,
        best_match=ArchiveCandidate(
            source="ukwa_cdxj",
            archive_url="https://www.webarchive.org.uk/wayback/archive/20200101/https://old.example.org/dead",
            snapshot_date="2020-01-01",
        ),
        recommended_action="Patch metadata",
    )
    v2 = AuditVerdict(
        citation=rec_exc,
        status="PAYWALLED_OR_BLOCKED",
        http_code=403,
        reason="Access restricted",
        checked_utc="2026-12-10T04:45:00Z",
        recovered=False,
        recommended_action="Manual review",
    )

    xml_p = export_dublin_core_xml([v1, v2], tmp_path / "dublin_core.xml")
    root = ET.parse(str(xml_p)).getroot()
    vals = [el.text for el in root.findall("dcvalue")]
    assert any("webarchive.org.uk" in (v or "") for v in vals)
    assert any("Original URI: https://old.example.org/dead" in (v or "") for v in vals)

    csv_p = export_remediation_csv([v1, v2], tmp_path / "remediation.csv")
    assert "Original_URL" in csv_p.read_text(encoding="utf-8-sig")

    exc_json, exc_csv = export_exceptions_queue([v1, v2], tmp_path / "exc.json", tmp_path / "exc.csv")
    exc_data = json.loads(exc_json.read_text(encoding="utf-8"))
    assert len(exc_data) == 1
    assert exc_data[0]["citation"]["url"] == "https://paywall.example.org/secret"
    assert "paywall.example.org/secret" in exc_csv.read_text(encoding="utf-8-sig")
