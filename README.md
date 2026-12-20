<div align="center">

# 🛡️ ShadowLens XDR

**A lightweight, modular forensic file-analysis and threat-triage CLI tool — one scan, one 0–100 risk score, every angle covered.**

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Kali%20%7C%20Linux-557C94?style=for-the-badge&logo=linux&logoColor=white)](#)
[![Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-brightgreen?style=for-the-badge)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

![ShadowLens XDR preview](assets/preview.gif)

**▶ [Watch preview video](assets/preview.mp4)**

</div>

---

Point ShadowLens at a suspicious file and it tells you what the file **actually is** (from its magic bytes, not its extension), what is **hidden inside it**, and **how risky it looks** — with a clear 0–100 score, a color-coded terminal report, and optional JSON/TXT export. It unifies the tools an analyst normally juggles (ExifTool, a URL reputation check, a phishing-keyword scan, manual file inspection) into a single command. It runs on the Python standard library only; `exiftool` is an optional extra for richer metadata.

## 📸 Screenshots

| Scan banner and critical risk score | Findings and indicators of compromise |
|---|---|
| ![Scan banner](assets/screenshots/01-scan-banner-critical.png) | ![Findings](assets/screenshots/03-findings-and-iocs.png) |

| Critical verdict | Low-risk report |
|---|---|
| ![Critical verdict](assets/screenshots/04-critical-verdict.png) | ![Low risk report](assets/screenshots/05-low-risk-report.png) |

| Scan start | System flowchart |
|---|---|
| ![Scan start](assets/screenshots/02-scan-start.png) | ![Flowchart](assets/screenshots/06-system-flowchart.png) |

## ✨ Features

The analysis runs as an 8-stage pipeline:

1. **File ingestion and type detection** — true file type from magic bytes, including OOXML sub-typing (DOCX/XLSX/PPTX).
2. **Universal analysis** — metadata extraction (via `exiftool` if installed) with anomaly checks, Shannon entropy analysis for hidden encrypted/compressed payloads, and ASCII + UTF-16 string extraction with URL/IP/email parsing.
3. **Format-specific modules** — PDF (JavaScript, OpenAction, Launch, embedded files), Office (VBA macros, DDE injection, external relationships), Archives (password protection, path traversal, zip bombs), Images (trailing-data/steganography check), Email (SPF/DKIM/DMARC, Reply-To spoofing).
4. **URL reputation** — suspicious TLDs, known shorteners, typosquat detection, live DNS resolution, optional VirusTotal lookup.
5. **Phishing detection** — urgency language, credential-harvesting phrases, Unicode homograph characters.
6. **Obfuscation detection** — Base64/hex blocks decoded and checked for embedded executables, PowerShell `-EncodedCommand` detection.
7. **Risk scoring** — severity-weighted, sigmoid-compressed 0–100 score with a Clean / Low / Medium / High / Critical verdict.
8. **Reporting** — color-coded terminal report plus optional JSON/TXT export into `reports/`.

## 🛠️ Tech Stack

- **Language:** Python 3.8+ (standard library only, no pip packages required)
- **Optional system tool:** `exiftool` for full metadata extraction
- **Platform:** Linux / Kali Linux
- **CI:** GitHub Actions (`.github/workflows/python-app.yml`)

## 🗂️ Project Structure

```
shadowlens-xdr/
├── shadowlens.py          # CLI entry point
├── install.sh             # Optional dependency installer (exiftool)
├── requirements.txt       # Informational — stdlib only
├── Project is.docx        # Project report document
├── assets/                # Preview GIF/video and screenshots
└── modules/
    ├── filetype.py        # Stage 1 — magic-byte type detection
    ├── metadata.py        # Stage 2 — metadata and anomalies
    ├── entropy.py         # Stage 2 — Shannon entropy
    ├── string_extractor.py# Stage 2 — strings, URLs, IPs, emails
    ├── pdf_module.py      # Stage 3 — PDF threats
    ├── office_module.py   # Stage 3 — macros, DDE, relationships
    ├── archive_module.py  # Stage 3 — zip bombs, traversal
    ├── image_module.py    # Stage 3 — steganography check
    ├── email_module.py    # Stage 3 — SPF/DKIM/DMARC, spoofing
    ├── url_reputation.py  # Stage 4 — URL checks
    ├── phishing.py        # Stage 5 — social engineering
    ├── obfuscation.py     # Stage 6 — encoded payloads
    ├── scoring.py         # Stage 7 — 0–100 risk score
    └── report.py          # Stage 8 — terminal/JSON/TXT reports
```

## 🚀 How to Run

```bash
git clone https://github.com/marwat-12/shadowlens-xdr.git
cd shadowlens-xdr
bash install.sh        # optional: installs exiftool for richer metadata

python3 shadowlens.py path/to/file.pdf
python3 shadowlens.py suspicious.docx --save-report --format json
python3 shadowlens.py archive.zip --no-dns
```

| Flag | Description |
|---|---|
| `--save-report` | Save the full report into `reports/` |
| `--format` | `json` (default) or `txt` report format |
| `--vt-key KEY` | Optional VirusTotal API key for URL lookups |
| `--no-dns` | Skip live DNS resolution of extracted URLs |

## 📄 Documents Included

- `Project is.docx` — full project report with methodology, flowchart and scan screenshots (the screenshots above are taken from it).

## ⚠️ Disclaimer

This is a defensive triage and learning tool, not a substitute for a full antivirus/EDR product or a professional incident-response process. Always analyze untrusted files in an isolated or sandboxed environment.

## 👤 Author

**Mudassir Ghazi** — [@marwat-12](https://github.com/marwat-12)

## 📜 License

Released under the [MIT License](LICENSE).
