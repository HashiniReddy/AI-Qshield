# AI-QShield System Architecture

## Implemented

| Layer | Module | Responsibility |
|---|---|---|
| Pipeline | `src/qr_engine/analysis_pipeline.py` | Coordinates the analysis steps |
| QR intelligence | `src/qr_engine/qr_decoder.py` | Decodes images, classifies content, measures geometry |
| Image forensics | `src/qr_forensics/` | Sharpness, contrast and finder-region measurements |
| URL intelligence | `src/url_engine/url_analyzer.py` | Structural and keyword indicators |
| Redirect intelligence (opt-in) | `src/redirect_engine/redirect_analyzer.py` | Redirect chain and destination checks |
| Threat intelligence (opt-in) | `src/threat_intel/threat_intel_client.py` | VirusTotal domain reputation |
| Risk scoring | `src/risk_engine/` | 0–100 heuristic score and severity guidance |
| Attack fingerprinting | `src/attack_fingerprint/attack_fingerprinter.py` | Named patterns and evidence correlation |
| Reporting | `src/report_engine/risk_report.py` | Explainable investigator report |

## Implemented, not yet connected

- **Domain intelligence** (`src/domain_engine/domain_analyzer.py`): registrable
  domain, public suffix, punycode, subdomain and hyphen indicators.

## Planned

- **Input:** camera capture
- **Behavioral analysis:** encoding, entropy, suspicious parameters and
  impersonation patterns
- **Response:** warnings and evidence preservation
- **SOC dashboard:** scan history, trends, evidence and reports
