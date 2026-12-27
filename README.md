# 🛡️ AI-QShield

[![Tests](https://github.com/HashiniReddy/AI-Qshield/actions/workflows/tests.yml/badge.svg)](https://github.com/HashiniReddy/AI-Qshield/actions/workflows/tests.yml)

**Explainable multi-layer QR quishing detection and attack fingerprinting.**

AI-QShield analyses the content of a QR code for signs of QR-code phishing
("quishing"). It uses rule-based security checks rather than a machine-learning
classifier, so every point in a risk score can be traced to a named indicator.

> **Status: in active development.** The core analysis pipeline works as a
> Python library. There is no web interface, camera input or dashboard yet.

## Features

- **QR decoding** with OpenCV, including corner points and margin geometry
- **Image forensics**: sharpness, contrast and finder-region density
- **URL analysis**: shorteners, IP-address hosts, sensitive keywords, encoded
  delimiters, Unicode hostnames, `@` in the authority and more
- **Redirect analysis** (opt-in): HTTPS downgrades, loops, hop limit and
  redirects to localhost or non-public IP addresses
- **Threat intelligence** (opt-in): VirusTotal domain reputation
- **Explainable risk score** from 0 to 100 with a per-indicator breakdown
- **Attack fingerprints** and correlation of evidence across sources
- **Investigator report** with a severity summary and recommended action

A separate domain analyser (`src/domain_engine`) is implemented and tested but
is not yet connected to the pipeline.

## Architecture

```mermaid
flowchart TD
    A[QR image] --> B[QR decoder]
    B --> C[Image forensics]
    B --> D[URL analysis]
    D -. opt-in .-> E[Redirect analysis]
    D -. opt-in .-> F[VirusTotal lookup]
    D --> G[Risk scoring]
    E --> G
    D --> H[Attack fingerprinting]
    E --> H
    F --> H
    H --> I[Evidence correlation]
    C --> J[Analysis result]
    G --> J
    I --> J
    J --> K[Investigator report]
```

See [docs/architecture/system_architecture.md](docs/architecture/system_architecture.md)
for component details and planned layers.

## Technology

Python, OpenCV, NumPy, Requests, tldextract, python-dotenv and pytest.

## Installation

```bash
git clone https://github.com/HashiniReddy/AI-Qshield.git
cd AI-Qshield
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Run from the repository root:

```python
from src.qr_engine.analysis_pipeline import QRAnalysisPipeline

result = QRAnalysisPipeline().analyze("dataset/test_qr.png")

report = result["risk_report"]
print(report["decoded_content"])
print(report["risk_score"], report["risk_level"])
print(report["severity_summary"])
```

Output for the sample image:

```text
https://example.com
0 MINIMAL
No configured risk indicators were detected.
```

Redirect analysis and reputation lookup are off by default because they use the
network:

```python
result = QRAnalysisPipeline().analyze(
    "dataset/test_qr.png",
    check_redirects=True,     # sends requests to the decoded URL
    check_threat_intel=True,  # sends the hostname to VirusTotal
)
```

For reputation lookups, copy `.env.example` to `.env` and add your VirusTotal
API key.

## Risk levels

| Score | Level |
|---|---|
| 0 | MINIMAL |
| 1–34 | LOW |
| 35–69 | MEDIUM |
| 70–100 | HIGH |

The score is a heuristic for prioritising review. It is not a probability or
proof that a link is malicious. VirusTotal results appear as evidence and
fingerprints but do not currently change the score.

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest tests
```

The suite has 137 tests covering decoding, forensics, URL and domain analysis,
redirects, threat intelligence, scoring, fingerprinting and reporting. GitHub
Actions runs it on every push to main and on every pull request.

Detection accuracy (precision, recall, false-positive rate) has **not** been
measured yet. Early image experiments are documented here:

- [QR forensics under blur and cropping](docs/experiments/day02_forensics_results.md)
- [Image-quality measurements](docs/experiments/day05_image_quality_results.md)

To reproduce the experiment images:

```bash
python create_test_images.py
python compare_image_quality.py
```

## Limitations

- Only QR image files are supported.
- Keyword and structure rules can raise false positives and miss attacks.
- The redirect checker blocks localhost names and non-public IP literals, but
  does not resolve hostnames. A domain that resolves to a private address is not
  blocked, so do not run redirect analysis on a sensitive network.

## Roadmap

- [x] QR decoding and image forensics
- [x] URL, redirect and threat-intelligence analysis
- [x] Explainable risk scoring, fingerprinting and reports
- [ ] Connect domain analysis to the pipeline
- [ ] Behavioral analysis layer
- [ ] DNS-aware redirect protection
- [ ] Command-line or web interface
- [ ] SOC dashboard
- [ ] Evaluation on a labelled dataset

## Security

Please read [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## Author

Hashini Reddy — [@HashiniReddy](https://github.com/HashiniReddy)
