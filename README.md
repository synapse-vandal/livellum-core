# LiVellum Open Core (`livellum-core`)

**Deterministic, local-first citation recovery and Depth-1 archival preservation engine (`AGPL-3.0-or-later`).**

> **100% Deterministic. Zero Generative AI.**  
> `livellum-core` contains zero LLM SDKs, zero cloud AI calls, and zero probabilistic classifiers. Given identical inputs and cached archive responses, it produces byte-reproducible audits, open archival containers, and cryptographic verification bundles on modest local hardware.

---

## Why This Exists (Plain English)

Nearly four in ten web pages from ten years ago have disappeared. When a cited web link dies or quietly changes inside a doctoral thesis, policy report, or public record, the document stays on file while the evidence behind it vanishes.

**LiVellum Open Core** solves two practical preservation problems without locking libraries, researchers, or archivists into proprietary cloud subscriptions:

1. **Retrospective Recovery:** Reads existing PDF, DOCX, LaTeX, and OAI-PMH / Dublin Core exports locally, detects dead links, soft-404s, and parked domains, and recovers the closest pre-publication snapshot across federated public archives (`UK Web Archive`, `Internet Archive`, `RFC 7089 Memento`, `Crossref`, `Zenodo`, and `Software Heritage`).
2. **Strict Depth-1 Point-of-Deposit Capture:** Archives a newly cited web page plus the exact static assets needed to view it (CSS, images, inline PDFs) without crawling endless links within links, sealing the output into open **`ISO 28500 WARC`** containers with **`SHA-256`** manifests and **`RFC 3161`** trusted timestamps.

Original citations are **never** silently overwritten (Glassbox provenance). Stubborn items such as paywalled journals or unarchived pages (typically `10%` to `20%` of decayed links) are routed cleanly into a structured **Exceptions Queue** (`JSON` / `CSV`) for human review.

---

## Key Capabilities

* **Dual-Layer PDF Extraction:** Combines `PyMuPDF` (`/URI` annotation targets) with `pdfplumber` layout extraction, deterministic line-break stitching, soft-hyphen de-mangling, and trailing punctuation trimming.
* **Multi-Format Ingestion:** Supports PDF, DOCX (`python-docx`), LaTeX (`.tex` / `.bib`), and OAI-PMH / Dublin Core XML.
* **Deterministic Link-Health & Soft-404 Auditor:** Polite async `httpx` probing with SSRF local-network protection, redirect-chain tracing, domain-parking signatures, and SQLite response caching.
* **Federated Temporal Resolver:** Resolves broken citations across `Crossref`, `UKWA CDXJ`, `Internet Archive` Availability/CDX (with exponential `503` backoff), direct `RFC 7089` Memento header negotiation, `Zenodo`, and `Software Heritage (SWHID)`, preferring snapshots on or before document publication date.
* **Open Archival Sealing & Offline Verification:** Packages Depth-1 captures into `ISO 28500 WARC 1.1` (`warcio`), writes canonical sorted `SHA-256` manifests, builds `RFC 3161` timestamp requests (`asn1crypto`), and verifies bundle integrity completely offline.
* **Repository Patch Exporters:** Emits `Dublin Core XML` (`dc.relation.isReplacedBy`, `dc.description.provenance`) and `RFC-4180` UTF-8-SIG librarian CSV patches compatible with `DSpace`, `EPrints`, and `Pure`.

---

## Quick Start

```bash
# Install locally in editable mode (Python 3.11+)
pip install -e ".[dev]"

# Run the 100% offline deterministic test suite
pytest -v

# Extract citations from a PDF, DOCX, LaTeX, or Dublin Core XML file
livellum extract --input paper.pdf --out citations.json

# Audit links and resolve archives locally (cached in SQLite)
livellum audit --input paper.pdf --doc-date 2021-03-31 --out ./audit_out

# Verify an existing sealed preservation bundle offline
livellum verify --bundle ./sealed_bundle
```

---

## Open-Core Governance & Licence

* **Licence:** GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).
* **Author & Maintainer:** Sami Nazih Ayubi ([Veranuity Ltd](https://livellum.co.uk), UK Company No. `17620110`).
* **Architecture Specification:** See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
* **Commercial Boundary:** The complete preservation engine in this repository is free/libre open-source software with zero feature gating. Commercial turnkey managed institutional audits, SLA support, and bespoke court-formatted legal e-bundle services are provided separately via [livellum.co.uk](https://livellum.co.uk).
