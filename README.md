# Automated Phishing Triage

`phishing_triage.py` performs read-only triage of an RFC 822 `.eml` file. It extracts selected headers, plain-text/HTML URLs, public IP addresses, and attachment metadata including SHA-256 hashes. Attachments are never executed, unpacked, or uploaded.

## Usage

```bash
python3 phishing_triage.py suspicious.eml --pretty
python3 phishing_triage.py suspicious.eml --no-network --output report.json
```

Threat-intelligence lookups are opt-in. The script automatically reads a local `.env` file (if present); process environment variables take precedence:

```bash
export VT_API_KEY='your VirusTotal key'
export ABUSEIPDB_API_KEY='your AbuseIPDB key'
python3 phishing_triage.py suspicious.eml --pretty
```

VirusTotal is queried for URLs and attachment SHA-256 hashes. AbuseIPDB is queried for public IPv4 addresses found in URLs and selected headers. The script does not upload files or email contents. API errors are recorded in the JSON report and do not stop local analysis.

For VirusTotal’s free public API, the tool persists request timestamps in `.vt_usage.json` and enforces the documented limits of 4 requests/minute, 500 requests/day, and 15,500 requests/month. It also records HTTP 429 quota responses. The local state file contains timestamps only, and is ignored by Git. Free VirusTotal public API access is intended for non-commercial, non-business workflows; do not use this tool with that API key in a commercial service or business workflow.

The score is a heuristic triage signal, not a verdict: `low` (0–24), `medium` (25–59), or `high` (60–100). Review the `findings` array and the raw TI results before taking action.
