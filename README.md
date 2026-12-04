# Security Assessment Console

An authorized dual-perspective security assessment platform for:

- Passive public website assessment
- Static source-code analysis
- Private network TCP and optional Nmap scanning

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
brew install nmap  # optional
python app.py
```

Open `http://127.0.0.1:5000`.

## Safety

Only assess systems and code you own or are explicitly authorized to test. Website assessments reject private, loopback, reserved, and localhost targets. Network scans are restricted to private or loopback IPv4 targets.
