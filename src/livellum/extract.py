# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Sami Nazih Ayubi / Veranuity Ltd

"""
Deterministic multi-format citation and URL extractors.

Supports:
- PDF dual-layer extraction: PyMuPDF (/URI annotations) + pdfplumber (layout text with
  deterministic line-wrap stitching and soft-hyphen de-mangling).
- DOCX OOXML hyperlink relationship and body/footnote extraction.
- LaTeX (.tex / .bib) \\url, \\href, and BibTeX URL/DOI extraction.
- OAI-PMH v2.0 / Dublin Core XML extraction.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, urlunparse

from livellum.models import CitationRecord

# Patterns
RAW_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]\u201c\u201d\u2018\u2019]+")
DOI_RE = re.compile(r"(?:https?://(?:dx\.)?doi\.org/|doi:\s*)(10\.\d{4,9}/[^\s<>\"'\)\],;]+)", re.I)
LATEX_HREF_RE = re.compile(r"\\(?:href|url)\{([^}]+)\}")
BIBTEX_URL_RE = re.compile(r"\b(?:url|howpublished)\s*=\s*[\{\"]([^\}\"]+)[\}\"]", re.I)

# Known trailing English prose words glued onto PDF URLs when whitespace is dropped
PROSE_GLUE_RE = re.compile(
    r",(?:and|with|withthe|the|in|on|at|for|to|from|by|accessed|available|retrieved).*$",
    re.I,
)


def stitch_broken_lines(text: str) -> str:
    """
    Deterministically stitch URLs split across line breaks in PDF/LaTeX text.
    Handles soft hyphens (U+00AD) and hard hyphenated line-wraps inside URLs.
    """
    if not text:
        return ""
    # Remove soft hyphens followed by newline/spaces
    text = re.sub(r"\u00ad\s*\r?\n\s*", "", text)
    # Stitch explicit URL continuations where a line ending in a URL token wraps onto the next line
    lines = text.splitlines()
    stitched: list[str] = []
    i = 0
    while i < len(lines):
        cur = lines[i]
        # If current line contains an http(s):// token near the end and ends with '-' or '/' or '_'
        while i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            has_url = bool(re.search(r"https?://\S+$", cur.rstrip()))
            if has_url and nxt and not nxt.startswith(("http://", "https://")):
                first_tok = nxt.split()[0]
                if cur.rstrip().endswith("-"):
                    # Keep literal hyphen for slug paths if next token starts lowercase/digit only after stripping LaTeX break
                    # Specifically handles ScienceDirect/PII style breaks like B6TJM-\n4D07THF -> B6TJM-4D07THF or de-hyphenation
                    if re.match(r"^[A-Za-z0-9/_~.?&=+%-]+$", first_tok) and ("/" in first_tok or len(first_tok) >= 6):
                        cur = cur.rstrip() + first_tok
                        rest = nxt[len(first_tok):].strip()
                        if rest:
                            stitched.append(cur)
                            cur = rest
                            i += 1
                            break
                        i += 1
                        continue
                elif cur.rstrip().endswith(("/", "_", "=", "?", "&", "%")) and re.match(r"^[A-Za-z0-9/_~.?&=+%-]+", first_tok):
                    cur = cur.rstrip() + first_tok
                    rest = nxt[len(first_tok):].strip()
                    if rest:
                        stitched.append(cur)
                        cur = rest
                        i += 1
                        break
                    i += 1
                    continue
            break
        stitched.append(cur)
        i += 1
    return "\n".join(stitched)


def normalize_url(raw: str) -> Optional[str]:
    """Deterministically clean, unescape, IDN-normalise, and validate an extracted URL."""
    if not raw:
        return None
    u = raw.strip()
    # Unescape Markdown/LaTeX escapes
    u = re.sub(r"\\([_\-~.#()&=?/%+:])", r"\1", u)
    # Strip invisible characters
    u = u.replace("\u00ad", "").replace("\u200b", "").replace("\ufeff", "")
    # Strip PDF comma-glued trailing prose (e.g. "https://github.com/org/repo,withthe")
    u = PROSE_GLUE_RE.sub("", u)
    # Strip trailing sentence punctuation
    while u and u[-1] in ".,;:!?\"'<>]}\u201d\u2019":
        u = u[:-1]
    # Balance unmatched trailing parentheses
    while u.endswith(")") and u.count(")") > u.count("("):
        u = u[:-1]

    parsed = urlparse(u)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None
    try:
        ascii_host = parsed.hostname.encode("idna").decode("ascii").lower()
    except Exception:
        return None
    if "." not in ascii_host:
        return None
    netloc = ascii_host
    if parsed.port:
        netloc = f"{ascii_host}:{parsed.port}"
    normalized = urlunparse((
        parsed.scheme.lower(),
        netloc,
        parsed.path,
        parsed.params,
        parsed.query,
        "",  # strip fragment for deterministic archival resolution
    ))
    if len(normalized) < 12 or " " in normalized:
        return None
    return normalized


def extract_doi(text_or_url: str) -> Optional[str]:
    m = DOI_RE.search(text_or_url or "")
    if not m:
        return None
    return m.group(1).rstrip(".,;)")


def extract_from_pdf(pdf_path: Path, doc_date: Optional[str] = None) -> list[CitationRecord]:
    """Dual-layer PDF extractor: Layer A (/URI annotations via PyMuPDF) + Layer B (pdfplumber layout text)."""
    import fitz
    import pdfplumber

    records: list[CitationRecord] = []
    seen: set[tuple[str, Optional[int]]] = set()

    # Layer A: Explicit PDF /URI link annotations (immune to visual line-wrap truncation)
    doc = fitz.open(str(pdf_path))
    try:
        for page_idx, page in enumerate(doc, start=1):
            for link in page.get_links():
                uri = link.get("uri")
                if not uri:
                    continue
                clean = normalize_url(uri)
                if clean and (clean, page_idx) not in seen:
                    seen.add((clean, page_idx))
                    records.append(
                        CitationRecord(
                            source_file=pdf_path.name,
                            url=clean,
                            page=page_idx,
                            extraction_layer="pdf_uri_annotation",
                            doi=extract_doi(clean),
                            context="",
                            doc_date=doc_date,
                        )
                    )
    finally:
        doc.close()

    # Layer B: Layout-aware text extraction with line-wrap stitching
    with pdfplumber.open(str(pdf_path)) as pdf:
        for page_idx, page in enumerate(pdf.pages, start=1):
            raw_text = page.extract_text() or ""
            stitched = stitch_broken_lines(raw_text)
            for m in RAW_URL_RE.finditer(stitched):
                clean = normalize_url(m.group(0))
                if not clean:
                    continue
                if (clean, page_idx) in seen:
                    continue
                # Avoid duplicate truncated prefix when full /URI annotation already captured on same page
                if any(u.startswith(clean) and p == page_idx for u, p in seen):
                    continue
                seen.add((clean, page_idx))
                start = max(0, m.start() - 60)
                end = min(len(stitched), m.end() + 60)
                ctx = re.sub(r"\s+", " ", stitched[start:end]).strip()
                records.append(
                    CitationRecord(
                        source_file=pdf_path.name,
                        url=clean,
                        page=page_idx,
                        extraction_layer="pdf_layout_text",
                        doi=extract_doi(clean),
                        context=ctx,
                        doc_date=doc_date,
                    )
                )

    return records


def extract_from_docx(docx_path: Path, doc_date: Optional[str] = None) -> list[CitationRecord]:
    """Deterministic DOCX OOXML hyperlink relationship and paragraph text extractor."""
    import docx

    d = docx.Document(str(docx_path))
    records: list[CitationRecord] = []
    seen: set[str] = set()

    # 1. Explicit OOXML hyperlink relationships
    for rel in d.part.rels.values():
        if "hyperlink" in rel.reltype and getattr(rel, "_target", None):
            clean = normalize_url(str(rel._target))
            if clean and clean not in seen:
                seen.add(clean)
                records.append(
                    CitationRecord(
                        source_file=docx_path.name,
                        url=clean,
                        extraction_layer="docx",
                        doi=extract_doi(clean),
                        doc_date=doc_date,
                    )
                )

    # 2. Bare URLs in body paragraphs and tables
    texts = [p.text for p in d.paragraphs if p.text]
    for table in d.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text:
                    texts.append(cell.text)

    for block in texts:
        for m in RAW_URL_RE.finditer(block):
            clean = normalize_url(m.group(0))
            if clean and clean not in seen:
                seen.add(clean)
                records.append(
                    CitationRecord(
                        source_file=docx_path.name,
                        url=clean,
                        extraction_layer="docx",
                        doi=extract_doi(clean),
                        context=re.sub(r"\s+", " ", block[:140]).strip(),
                        doc_date=doc_date,
                    )
                )
    return records


def extract_from_latex(tex_path: Path, doc_date: Optional[str] = None) -> list[CitationRecord]:
    """Deterministic LaTeX (.tex / .bib) citation URL and DOI extractor."""
    content = tex_path.read_text(encoding="utf-8", errors="replace")
    # Strip unescaped LaTeX comments
    cleaned_lines = [re.sub(r"(?<!\\)%.*$", "", ln) for ln in content.splitlines()]
    body = stitch_broken_lines("\n".join(cleaned_lines))

    records: list[CitationRecord] = []
    seen: set[str] = set()
    candidates: list[str] = []
    candidates.extend(m.group(1) for m in LATEX_HREF_RE.finditer(body))
    candidates.extend(m.group(1) for m in BIBTEX_URL_RE.finditer(body))
    candidates.extend(m.group(0) for m in RAW_URL_RE.finditer(body))

    for raw in candidates:
        clean = normalize_url(raw)
        if clean and clean not in seen:
            seen.add(clean)
            records.append(
                CitationRecord(
                    source_file=tex_path.name,
                    url=clean,
                    extraction_layer="latex",
                    doi=extract_doi(clean),
                    doc_date=doc_date,
                )
            )
    return records


def extract_from_oai_dc(xml_path: Path, doc_date: Optional[str] = None) -> list[CitationRecord]:
    """Deterministic OAI-PMH / Dublin Core XML citation extractor."""
    tree = ET.parse(str(xml_path))
    root = tree.getroot()
    records: list[CitationRecord] = []
    seen: set[str] = set()

    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if tag in ("identifier", "relation", "source", "description") and elem.text:
            for m in RAW_URL_RE.finditer(elem.text):
                clean = normalize_url(m.group(0))
                if clean and clean not in seen:
                    seen.add(clean)
                    records.append(
                        CitationRecord(
                            source_file=xml_path.name,
                            url=clean,
                            extraction_layer="oai_dc",
                            doi=extract_doi(clean),
                            context=f"dc:{tag}",
                            doc_date=doc_date,
                        )
                    )
    return records


def extract_citations(input_path: Path, doc_date: Optional[str] = None) -> list[CitationRecord]:
    """Dispatch deterministic extraction by file extension or directory walk."""
    if input_path.is_dir():
        all_recs: list[CitationRecord] = []
        for p in sorted(input_path.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".pdf", ".docx", ".tex", ".bib", ".bbl", ".xml"):
                all_recs.extend(extract_citations(p, doc_date=doc_date))
        return all_recs

    ext = input_path.suffix.lower()
    if ext == ".pdf":
        return extract_from_pdf(input_path, doc_date=doc_date)
    if ext == ".docx":
        return extract_from_docx(input_path, doc_date=doc_date)
    if ext in (".tex", ".bib", ".bbl"):
        return extract_from_latex(input_path, doc_date=doc_date)
    if ext == ".xml":
        return extract_from_oai_dc(input_path, doc_date=doc_date)
    raise ValueError(f"Unsupported input format: {ext} ({input_path})")
