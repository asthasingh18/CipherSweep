# CipherSweep

**A local-first, privacy-preserving WhatsApp message cleanup system with human approval at its core.**

CipherSweep is designed to help users identify unnecessary WhatsApp messages—such as expired OTPs, promotional messages, delivery notifications, and social noise—while protecting sensitive information and keeping users in control of cleanup decisions.

The goal is to make message cleanup safer through local processing, deterministic safeguards, and human approval rather than automatically deleting messages.

## Project Goals

- Process WhatsApp chat exports locally.
- Detect and redact personally identifiable information (PII).
- Prepare privacy-protected messages for local AI classification.
- Prioritize user safety and prevent accidental deletion.
- Keep cleanup decisions transparent and auditable.

## Current Implementation: Phase 1

Phase 1 establishes the offline ingestion and privacy foundation.

| Component | Implementation |
|---|---|
| WhatsApp ingestion | Exported `.txt` chat parser |
| Message parsing | Timestamps, senders, multiline messages, system messages |
| Regex-based redaction | Phone numbers, email addresses, UPI IDs, bank account numbers, OTPs |
| Presidio integration | Person and location detection |
| Privacy pipeline | Combines regex and Presidio redaction |
| Failure handling | Blocks pipeline completion if Presidio fails |
| Automated testing | 31 passing tests |

## Architecture

```text
WhatsApp Export (.txt)
          |
          v
   WhatsApp Parser
          |
          v
    PII Scrubber
          |
          v
   Presidio Redactor
          |
          v
    Privacy Pipeline
          |
          v
 Privacy-Protected Text
```

## Technology Stack

- **Language:** Python
- **PII Detection:** Microsoft Presidio
- **NLP:** spaCy
- **Testing:** pytest
- **Version Control:** Git and GitHub

## Project Structure

```text
CipherSweep/
├── src/
│   ├── ingestion/
│   │   └── whatsapp_parser.py
│   └── privacy/
│       ├── pii_scrubber.py
│       ├── presidio_engine.py
│       └── privacy_pipeline.py
├── tests/
│   ├── test_whatsapp_parser.py
│   ├── test_pii_scrubber.py
│   ├── test_presidio_engine.py
│   └── test_privacy_pipeline.py
├── data/
│   └── sample/
├── logs/
├── docs/
├── requirements.txt
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.10 or later
- pip
- Git

### Installation

Clone the repository:

```bash
git clone https://github.com/asthasingh18/CipherSweep.git
cd CipherSweep
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

### Run Tests

```bash
python -m pytest -v
```

## Privacy and Safety Principles

CipherSweep is being developed around the following principles:

- **Local-first processing:** Sensitive message content should remain on the user's machine.
- **PII redaction:** Sensitive information is redacted before future AI classification.
- **Fail-closed behavior:** A Presidio failure prevents the privacy pipeline from returning a successful result.
- **Human approval:** Cleanup actions are intended to require explicit user approval.
- **Data minimization:** The privacy result does not retain the original message text.

Regex and NLP-based detection are not guaranteed to identify every form of sensitive information. The privacy pipeline is an important safeguard, not a guarantee of complete anonymization.

## Development Roadmap

- [x] WhatsApp text-export parser
- [x] Regex-based PII redaction
- [x] Presidio-based person and location detection
- [x] Combined privacy pipeline
- [x] Automated privacy and ingestion tests
- [ ] Local AI message classification using Ollama
- [ ] Structured classification using Pydantic
- [ ] Deterministic safety and deletion guardrails
- [ ] Streamlit human-review dashboard
- [ ] Local audit logging and encrypted backups
- [ ] WhatsApp integration

## Project Status

CipherSweep is under active development. Phase 1 establishes the ingestion and privacy foundation; subsequent phases will build the local classification and human-reviewed cleanup workflow.

---

**Built with privacy, safety, and user control in mind.**