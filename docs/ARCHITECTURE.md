# LiVellum Open Core (`livellum-core`) Technical Specification

**Version:** `0.1.0-alpha`  
**Date:** `2026-12-10T04:24 GMT | 2026-12-10T04:24Z | Thu`  
**Author & Sole Maintainer:** Sami Nazih Ayubi (Principal Engineer & Sole Director, Veranuity Ltd, UK Company No. `17620110`)  
**Licence:** GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)  
**Target Public Repository:** `https://github.com/synapse-vandal/livellum-core`  
**Website:** `https://livellum.co.uk`  
**AI / Determinism Guarantee:** `100%` deterministic local-first software. **Zero Generative AI, zero LLM dependencies, zero cloud inference.**

---

## 1. Plain-English Overview

Web links inside university research, policy reports, and public records quietly break or change over time. Almost four in ten web pages from a decade ago are no longer available at their original addresses. When a cited link disappears, the document remains on file, but the underlying evidence vanishes.

**LiVellum Open Core (`livellum-core`)** is a free, open-source command-line tool that runs directly on local hardware. It does two practical jobs without locking institutions into a proprietary cloud service:

1. **Retrospective Link Recovery:** Reads existing documents (PDFs, Word files, LaTeX manuscripts, and library repository exports), finds broken or silently altered web links, and locates the closest pre-publication copy across public web and scholarly archives.
2. **Depth-1 Point-of-Deposit Preservation:** Captures a newly cited web page and the exact images, stylesheets, and embedded files needed to read it, seals the copy in an open international archive format (`ISO 28500 WARC`) with tamper-evident cryptographic proofs (`SHA-256` and `RFC 3161`), and stops there without crawling endless links within links.

Every automated result is transparent ("Glassbox" design): the software never silently overwrites an author's original citation, and any link that cannot be resolved cleanly (such as paywalled articles or unarchived pages, typically `10%` to `20%` of broken links) is separated into a concise **Exceptions Queue** for human review.

---

## 2. Open-Core Scope & Commercial Boundary

To guarantee public digital-commons integrity and full compliance with open-internet grant frameworks (including NLnet Restack), the boundary between `livellum-core` and commercial services is explicit and permanent:

| Layer | Included in `livellum-core` (`AGPL-3.0-or-later`) | Outside Open Core (Commercial Services via `Veranuity Ltd`) |
|---|---|---|
| **Core Engine** | Full CLI, document extractors, HTTP/soft-404 auditor, federated archive resolver, Depth-1 WARC archiver, `SHA-256` & `RFC 3161` sealing/verification, `Dublin Core XML` & CSV patch exporters, Exceptions Queue, test suites. | None: the full preservation engine is libre software with zero artificial feature gating or proprietary lock-in. |
| **Operations & Legal Delivery** | Self-hosted execution by any university, library, researcher, or archivist on modest commodity hardware. | Turnkey managed institutional audits, SLA-backed repository support, custom integrations, and bespoke court-formatted legal e-bundle preparation (`CPR Part 32` / `s.8 CEA 1995`). |

---

## 3. Architectural Principles

1. **100% Deterministic Execution (Zero GenAI):** All parsing, canonicalisation, soft-404 heuristics, temporal ranking, archival packaging, and cryptographic verification use deterministic algorithms. Given identical inputs and cached archive responses, `livellum-core` produces byte-reproducible reports and manifests.
2. **Local-First & Zero Cloud Egress:** Source documents (doctoral theses, unpublished manuscripts, internal drafts) never leave the operator's machine. Only extracted URLs, DOIs, or bibliographic identifiers are sent in polite, rate-limited queries to public archive endpoints.
3. **Glassbox Provenance:** Original citations are preserved verbatim alongside recovered snapshot URIs, HTTP status chains, capture timestamps, match rules, and cryptographic hashes. Librarians and authors approve every repository patch.
4. **Strict Depth-1 Capture Ceiling:** Point-of-deposit preservation captures the exact target resource plus direct render dependencies (CSS, fonts, embedded images, inline linked PDFs) under hard per-citation byte and asset ceilings. Recursive link crawling is forbidden by design.
5. **Polite Infrastructure Stewardship:** Built-in per-host token-bucket rate limiting, exponential backoff (handling transient `HTTP 429/503` responses gracefully), corpus-wide URI deduplication, and local SQLite response caching protect public archive infrastructure from redundant traffic.
6. **Open Standards Only:** `ISO 28500` (WARC 1.1), `RFC 7089` (Memento), `RFC 3161` (Time-Stamp Protocol), `RFC 4180` (CSV), `SHA-256` (`FIPS 180-4`), `OAI-PMH v2.0`, and `Dublin Core XML`.

---

## 4. Pipeline Architecture & Module Layout

```text
livellum-core/
├── LICENSE                       # GNU AGPL-3.0-or-later
├── README.md                     # Plain-English + specialist quickstart
├── pyproject.toml                # Python >= 3.11 packaging & CLI entrypoint (`livellum`)
├── src/livellum/
│   ├── __init__.py
│   ├── cli.py                    # Subcommands: extract, audit, resolve, capture, seal, verify, export
│   ├── models.py                 # Typed dataclasses / JSON schemas (CitationRecord, AuditVerdict, etc.)
│   ├── extract/
│   │   ├── pdf.py                # Dual-layer PDF extractor: /URI annotations (PyMuPDF) + layout text (pdfplumber)
│   │   ├── docx.py               # OOXML hyperlink & footnote extractor
│   │   ├── latex.py              # Deterministic \url, \href, \cite & BibTeX parser
│   │   ├── oai_dc.py             # OAI-PMH v2.0 & Dublin Core XML reader
│   │   └── normalize.py          # Line-wrap stitching, de-hyphenation, trailing prose/punctuation trim, IDN/UTF-8
│   ├── audit/
│   │   ├── liveness.py           # Polite async HTTP HEAD -> GET fallback, redirect trace, TLS/DNS classification
│   │   ├── soft404.py            # Deterministic soft-404, domain-parking & content-drift heuristics
│   │   └── cache.py              # Local SQLite response cache + per-host rate limiter & backoff
│   ├── resolve/
│   │   ├── federated.py          # Orchestrator & temporal-proximity ranker (closest snapshot <= document date)
│   │   ├── ukwa.py               # UK Web Archive CDXJ resolver (webarchive.org.uk)
│   │   ├── wayback.py            # Internet Archive CDX & Availability API resolver (with 503 backoff)
│   │   ├── memento.py            # Direct RFC 7089 Accept-Datetime negotiation + configurable aggregator
│   │   ├── scholarly.py          # Crossref DOI (direct + bibliographic metadata lookup) & Zenodo REST resolver
│   │   └── swhid.py              # Software Heritage (SWHID) origin & snapshot resolver
│   ├── capture/
│   │   ├── depth1.py             # Strict Depth-1 dependency fetcher with byte/asset caps
│   │   ├── warc_writer.py        # ISO 28500 WARC 1.1 container writer (warcio)
│   │   └── snapshot_pdf.py       # Offline readable snapshot renderer (optional headless print / static render)
│   ├── seal/
│   │   ├── manifest.py           # Deterministic SHA-256 manifest generator (sorted canonical JSON)
│   │   ├── rfc3161.py            # Independent RFC 3161 TSA timestamp request & offline ASN.1 verifier
│   │   └── verify.py             # Standalone offline bundle verifier (exit code 0 on pass, non-zero on tamper)
│   └── export/
│       ├── dublin_core.py        # DSpace / EPrints / Pure Dublin Core XML patch generator
│       ├── csv_export.py         # RFC-4180 UTF-8-SIG librarian remediation CSV
│       ├── exceptions.py         # Structured Exceptions Queue (JSON + CSV) for the 10% to 20% manual review slice
│       └── report_html.py        # Zero-dependency standalone HTML/Markdown audit summary
├── tests/
│   ├── fixtures/                 # Synthetic PDFs, LaTeX, DOCX, XML, mocked CDX/CDXJ/WARC/TSA responses
│   └── ...                       # 100% offline deterministic unit & integration suite
└── docs/
    ├── ARCHITECTURE.md
    ├── OPERATOR_HANDBOOK.md      # Plain-English guide for librarians, archivists & researchers
    └── MULTILINGUAL_BENCHMARK.md # UTF-8 / IDN / RTL script benchmark specification
```

---

## 5. Technical Specifications by Milestone (NLnet Restack Alignment)

### Milestone 1: Deterministic Extractor & Link-Health Auditor
* **Dual-Layer PDF Extraction (Solving Real-World PDF Mangling):**
  * Layer A reads explicit PDF hyperlink annotations (`/URI` targets via `PyMuPDF` / `fitz`), avoiding visual line-wrap truncation completely where embedded annotations exist.
  * Layer B parses layout text via `pdfplumber` with deterministic line-break stitching, soft-hyphen removal (`B6TJM-\n4D07THF` -> `B6TJM4D07THF`), and trailing prose/punctuation boundary stripping (preventing word-glue errors such as `.../repo,withthe`).
  * Records exact physical page number, document date (explicit CLI flag or deterministic PDF/LaTeX metadata), and surrounding citation snippet.
* **Additional Input Formats:** DOCX (`word/_rels/*.rels` + body/footnotes), LaTeX (`\url{}`, `\href{}{}`, `.bib` URL/DOI fields), and OAI-PMH / Dublin Core XML exports.
* **Deterministic Health Classification:**
  * `LIVE`: Resolves cleanly (`HTTP 200`, canonical host/content intact).
  * `SOFT_404_OR_PARKED`: Returns `HTTP 200` but matches deterministic parking/hijack/not-found heuristics (expired-domain lander signatures, cross-domain redirect to root `/` or unrelated commercial host, boilerplate "page not found" title/status patterns, or drastic structural drift against contemporaneous archive metadata).
  * `DEAD_HTTP`: Permanent `404`, `410`, or `5xx` error.
  * `DEAD_DNS`: `NXDOMAIN`, TLS mismatch on retired host, or connection refused.
  * `PAYWALLED_OR_BLOCKED`: `HTTP 401`, `403`, or bot-wall challenge page (`cf-mitigated` / WAF interstitial).
  * `TIMEOUT`: Host exceeded configurable connect/read timeout.
* **CLI Interface:**
  * `livellum audit --input <file-or-dir> --doc-date YYYY-MM-DD --out ./audit_out --cache ./cache.sqlite`

### Milestone 2: Federated Temporal Archive Resolver
* **Multi-Archive Resolution Cascade (Rate-Limited & Cached):**
  1. **Scholarly Persistent Identifiers:** `Crossref` (direct DOI check + deterministic title/author/PII retro-DOI resolution for legacy publisher links) and `Zenodo` (dataset/record lookup).
  2. **Source Code Provenance:** `Software Heritage` (`SWHID`) lookup for dead `github.com`, `gitlab.com`, `sourceforge.net`, and departmental code URLs.
  3. **Web Archive Temporal Resolution:**
     * **UK Web Archive (`webarchive.org.uk` CDXJ):** Primary UK/academic/government web snapshot lookup.
     * **Internet Archive Wayback CDX (`web.archive.org/cdx/search/cdx`):** Broad global historical capture lookup with exponential backoff for `HTTP 503` and fallback to `web.archive.org/wayback/available`.
     * **Direct Memento (`RFC 7089`) Negotiation:** Sends `Accept-Datetime` directly to configured TimeGate endpoints (plus optional user-supplied Memento aggregator URLs, avoiding single-point reliance on `timetravel.mementoweb.org`).
* **Contemporaneous Temporal Ranking:** Ranks candidate snapshots by minimum absolute distance on or immediately prior to `doc_date` (`snapshot_date <= doc_date` preferred, preventing anachronistic drift or post-hijack snapshots).
* **Exceptions Queue:** Any URL classified as `DEAD_*`, `PAYWALLED_OR_BLOCKED`, or `SOFT_404_OR_PARKED` without a verified archival match above deterministic confidence thresholds is routed automatically into `exceptions_queue.json` and `exceptions_queue.csv` with exact failure codes and recommended librarian actions.

### Milestone 3: Strict Depth-1 Point-of-Deposit Archiver (`ISO 28500 WARC`)
* **Strict Depth-1 Resolution:** Fetches the exact cited target URI (`depth = 0`) and only its direct static render dependencies (`depth = 1`: linked CSS, fonts, `<img>` assets, and direct target PDF/CSV documents). Hyperlinks (`<a href>`) to external pages are **never** crawled.
* **Resource Safety Caps:** Configurable hard limits per citation (default: `50 MB` total payload, `100` embedded assets, `30s` total capture budget) preventing archive-bomb or storage-bloat failure modes.
* **ISO 28500 WARC 1.1 Output:** Writes compliant `warcinfo`, `request`, `response`, and `metadata` records via `warcio` with deterministic record ordering and gzip compression (`*.warc.gz`).
* **Offline Readable Companion Snapshot:** Optionally generates a static offline readable snapshot (PDF/HTML bundle) paired directly to the WARC record ID so non-technical reviewers can inspect archived evidence without specialist WARC tooling.

### Milestone 4: Cryptographic Sealing & Repository Patch Generators
* **Deterministic `SHA-256` Manifest (`manifest.json`):** Canonical key-sorted JSON listing input document digest, every WARC file digest, every recovered snapshot URI, retrieval timestamp (`UTC ISO 8601`), and software version.
* **Independent `RFC 3161` Trusted Timestamping:**
  * Generates an `RFC 3161` TimeStampReq over the `SHA-256` digest of `manifest.json` (and individual WARC files), submits to any user-configured public or institutional TSA (e.g. FreeTSA, DigiCert, Sectigo, or university PKI TSA), and saves the binary `.tsr` token alongside the TSA certificate chain.
  * `livellum verify <bundle_dir>` verifies every file hash against `manifest.json` and validates the `RFC 3161` cryptographic signature completely **offline** (zero network calls required at verification time).
* **Repository Remediation Patch Exporters:**
  * **Dublin Core XML (`dublin_core.xml`):** Standardised `dc.relation.isReplacedBy`, `dc.relation.uri`, and `dc.description.provenance` patch files tested against local `DSpace` and `EPrints` repository sandboxes.
  * **RFC-4180 CSV (`remediation.csv`):** UTF-8-SIG spreadsheet for `DSpace`, `EPrints`, `Pure`, and `Samvera` batch review workflows.

### Milestone 5: Packaging, Multilingual Corpus Benchmark & `v1.0.0` Release
* **Cross-Platform Packaging:** Standard Python wheel (`pip install livellum-core`), pinned dependency lockfile, and minimal reproducible `Dockerfile` (Linux x86_64/arm64 + Windows 11 tested).
* **Multilingual & IDN Benchmark:** Deterministic test corpus validating UTF-8 percent-encoding, Punycode IDN (`xn--`) domains, and non-Latin / RTL path handling across English, French, German, Italian, and Arabic scholarly/public URLs.
* **Operator Handbook:** Plain-English documentation written for university librarians, digital archivists, and researchers with worked examples for retrospective recovery and point-of-deposit workflows.

---

## 6. Dependencies & Runtime Footprint

`livellum-core` targets **Python 3.11+** on modest commodity hardware (dual-core CPU, `2 GB` RAM, zero GPU):

* **Required Core Dependencies:** `pdfplumber`, `PyMuPDF` (`fitz`), `httpx` (async polite HTTP/2), `beautifulsoup4`, `warcio`, `cryptography`, `asn1crypto`, `pydantic`, `typer` (or stdlib `argparse` for minimal footprint).
* **Optional Format Extras:** `python-docx` (`[docx]`), `lxml` (`[xml]`).
* **Forbidden Dependencies:** Zero LLM SDKs, zero cloud telemetry, zero proprietary binary blobs.

---

## 7. Security, Privacy & Legal Compliance Design

1. **SSRF & Local-Network Protection:** Before issuing any outbound HTTP request during auditing or Depth-1 capture, resolved IP addresses are validated to block loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local metadata endpoints (`169.254.169.254`), and non-HTTP(S) schemes (`file://`, `ftp://`, `gopher://`).
2. **Copyright & Pointer-Remediation Posture:** Retrospective recovery operates exclusively on bibliographic pointers and public archive indices without scraping or redistributing paywalled proprietary journal content.
3. **No Secret Leakage:** All optional API polite-pool emails or institutional TSA endpoints are supplied strictly via environment variables or CLI flags, never written into manifests or git repositories.
