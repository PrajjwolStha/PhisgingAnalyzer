#!/usr/bin/env python3
"""Defensive .eml triage with optional VirusTotal and AbuseIPDB lookups.

The tool is intentionally read-only: attachments are hashed but never opened,
executed, or uploaded. Network lookups happen only when an API key is supplied.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any


URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".hta", ".bat", ".cmd",
    ".ps1", ".lnk", ".iso", ".img", ".jar", ".msi", ".com", ".dll",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "cutt.ly"}
VT_REQUESTS_PER_MINUTE = 4
VT_DAILY_QUOTA = 500
VT_MONTHLY_QUOTA = 15_500


@dataclass
class Finding:
    points: int
    reason: str


class VTQuotaLimit(Exception):
    """Raised when the local public VirusTotal quota guard is exhausted."""


def load_dotenv(path: Path = Path(".env")) -> dict[str, str]:
    """Load simple KEY=value dotenv entries without replacing process env vars."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key.strip()] = value
    return values


def secret(name: str, dotenv: dict[str, str]) -> str | None:
    aliases = {
        "VT_API_KEY": ("VT_API_KEY", "VIRUSTOTAL_API_KEY", "VIRUS_TOTAL_API_KEY"),
        "ABUSEIPDB_API_KEY": ("ABUSEIPDB_API_KEY", "ABUSE_IP_DB_API_KEY"),
    }
    for candidate in aliases.get(name, (name,)):
        value = os.getenv(candidate) or dotenv.get(candidate)
        if value:
            return value
    return None


class VTQuotaGuard:
    """Persisted client-side guard for VirusTotal's free public API quotas."""

    def __init__(self, state_path: Path):
        self.state_path = state_path
        self.timestamps = self._read()

    def _read(self) -> list[float]:
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            return [float(value) for value in raw.get("requests", []) if isinstance(value, (int, float))]
        except (OSError, ValueError, TypeError):
            return []

    def _write(self) -> None:
        self.state_path.write_text(json.dumps({"requests": self.timestamps[-VT_MONTHLY_QUOTA:]}), encoding="utf-8")

    @staticmethod
    def _same_month(first: float, second: float) -> bool:
        return datetime.fromtimestamp(first, timezone.utc).strftime("%Y-%m") == datetime.fromtimestamp(second, timezone.utc).strftime("%Y-%m")

    def acquire(self) -> None:
        now = time.time()
        self.timestamps = [stamp for stamp in self.timestamps if now - stamp < 32 * 24 * 60 * 60]
        today = datetime.fromtimestamp(now, timezone.utc).date()
        daily = sum(datetime.fromtimestamp(stamp, timezone.utc).date() == today for stamp in self.timestamps)
        monthly = sum(self._same_month(stamp, now) for stamp in self.timestamps)
        if daily >= VT_DAILY_QUOTA:
            raise VTQuotaLimit("local VirusTotal daily quota reached (500 requests); lookups skipped")
        if monthly >= VT_MONTHLY_QUOTA:
            raise VTQuotaLimit("local VirusTotal monthly quota reached (15,500 requests); lookups skipped")

        while True:
            now = time.time()
            recent = [stamp for stamp in self.timestamps if now - stamp < 60]
            if len(recent) < VT_REQUESTS_PER_MINUTE:
                break
            time.sleep(max(0.1, 60 - (now - min(recent))))
        self.timestamps.append(time.time())
        self._write()


def clean_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}>")


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for match in URL_RE.findall(text):
        url = clean_url(html.unescape(match))
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in found:
            found.append(url)
    return found


def public_ips(values: list[str]) -> list[str]:
    result = []
    for value in values:
        for candidate in IP_RE.findall(value):
            try:
                address = ipaddress.ip_address(candidate)
                if address.is_global and candidate not in result:
                    result.append(candidate)
            except ValueError:
                pass
    return result


def api_json(url: str, headers: dict[str, str], params: dict[str, str] | None = None, quota_guard: VTQuotaGuard | None = None) -> tuple[dict[str, Any] | None, str | None]:
    if params:
        url += "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers=headers)
    try:
        if quota_guard:
            quota_guard.acquire()
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8")), None
    except VTQuotaLimit as exc:
        return None, str(exc)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            return None, "HTTP 429: VirusTotal quota exceeded (minute, daily, or monthly)"
        return None, f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return None, str(exc)


def virustotal_url(api_key: str, url: str, quota_guard: VTQuotaGuard | None = None) -> dict[str, Any]:
    identifier = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    data, error = api_json(
        f"https://www.virustotal.com/api/v3/urls/{identifier}",
        {"x-apikey": api_key, "accept": "application/json"},
        quota_guard=quota_guard,
    )
    if error:
        return {"url": url, "error": error}
    attrs = (((data or {}).get("data") or {}).get("attributes") or {})
    stats = attrs.get("last_analysis_stats") or {}
    return {"url": url, "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0), "reputation": attrs.get("reputation")}


def virustotal_hash(api_key: str, sha256: str, quota_guard: VTQuotaGuard | None = None) -> dict[str, Any]:
    data, error = api_json(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        {"x-apikey": api_key, "accept": "application/json"},
        quota_guard=quota_guard,
    )
    if error:
        return {"sha256": sha256, "error": error}
    attrs = (((data or {}).get("data") or {}).get("attributes") or {})
    stats = attrs.get("last_analysis_stats") or {}
    return {"sha256": sha256, "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0), "type": attrs.get("type_description")}


def abuseipdb(api_key: str, ip: str) -> dict[str, Any]:
    data, error = api_json(
        "https://api.abuseipdb.com/api/v2/check",
        {"Key": api_key, "Accept": "application/json"},
        {"ipAddress": ip, "maxAgeInDays": "90"},
    )
    if error:
        return {"ip": ip, "error": error}
    return {"ip": ip, **((data or {}).get("data") or {})}


def parse_eml(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        message = BytesParser(policy=policy.default).parse(handle)

    headers: dict[str, Any] = {}
    for name, value in message.items():
        values = message.get_all(name, [])
        headers[name] = values if len(values) > 1 else value

    text_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename or part.get_content_disposition() == "attachment":
            digest = hashlib.sha256(payload).hexdigest()
            attachments.append({
                "filename": filename or "unnamed",
                "content_type": part.get_content_type(),
                "size": len(payload),
                "sha256": digest,
            })
        elif part.get_content_type() in {"text/plain", "text/html"}:
            try:
                text_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            except LookupError:
                text_parts.append(payload.decode("utf-8", errors="replace"))

    body = "\n".join(text_parts)
    urls = extract_urls(body)
    header_text = "\n".join(f"{key}: {value}" for key, value in headers.items())
    ips = public_ips(urls + [header_text])
    sender = parseaddr(str(message.get("From", "")))[1]
    return {"headers": headers, "sender": sender, "urls": urls, "ips": ips, "attachments": attachments, "body_preview": body[:500]}


def score_report(parsed: dict[str, Any], vt_urls: list[dict[str, Any]], vt_files: list[dict[str, Any]], abuse: list[dict[str, Any]]) -> tuple[int, str, list[dict[str, Any]]]:
    findings: list[Finding] = []
    auth = " ".join(parsed["headers"].get("Authentication-Results", [])) if isinstance(parsed["headers"].get("Authentication-Results"), list) else str(parsed["headers"].get("Authentication-Results", ""))
    if auth and re.search(r"\b(?:spf|dkim|dmarc)=fail\b", auth, re.I):
        findings.append(Finding(25, "Authentication checks contain a failure"))
    if parsed["headers"].get("Reply-To") and parsed["sender"]:
        reply = parseaddr(str(parsed["headers"]["Reply-To"]))[1]
        if reply and reply.lower().split("@")[-1] != parsed["sender"].lower().split("@")[-1]:
            findings.append(Finding(15, "Reply-To domain differs from From domain"))
    for url in parsed["urls"]:
        host = urllib.parse.urlparse(url).hostname or ""
        if host.lower() in SHORTENERS:
            findings.append(Finding(10, f"URL shortener used: {host}"))
        if urllib.parse.urlparse(url).scheme == "http":
            findings.append(Finding(5, "URL uses unencrypted HTTP"))
    for attachment in parsed["attachments"]:
        suffix = Path(attachment["filename"]).suffix.lower()
        if suffix in SUSPICIOUS_EXTENSIONS:
            findings.append(Finding(25, f"Potentially dangerous attachment type: {suffix}"))
    for item in vt_urls + vt_files:
        if item.get("malicious", 0):
            findings.append(Finding(35, f"VirusTotal reports {item['malicious']} malicious detections"))
        elif item.get("suspicious", 0):
            findings.append(Finding(15, f"VirusTotal reports {item['suspicious']} suspicious detections"))
    for item in abuse:
        if item.get("abuseConfidenceScore", 0) >= 50:
            findings.append(Finding(25, f"AbuseIPDB confidence is {item['abuseConfidenceScore']}% for {item['ip']}"))
    score = min(100, sum(item.points for item in findings))
    level = "low" if score < 25 else "medium" if score < 60 else "high"
    return score, level, [{"points": item.points, "reason": item.reason} for item in findings]


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only phishing triage for .eml files")
    parser.add_argument("eml", type=Path, help="Path to an .eml file")
    parser.add_argument("-o", "--output", type=Path, help="Write JSON report to this path")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    parser.add_argument("--no-network", action="store_true", help="Disable all threat-intelligence lookups")
    parser.add_argument("--vt-usage-file", type=Path, default=Path(".vt_usage.json"), help="Local VirusTotal quota state file (default: .vt_usage.json)")
    args = parser.parse_args()
    if not args.eml.is_file():
        parser.error(f"file not found: {args.eml}")
    try:
        parsed = parse_eml(args.eml)
        vt_urls: list[dict[str, Any]] = []
        vt_files: list[dict[str, Any]] = []
        abuse: list[dict[str, Any]] = []
        if not args.no_network:
            dotenv = load_dotenv()
            vt_key = secret("VT_API_KEY", dotenv)
            abuse_key = secret("ABUSEIPDB_API_KEY", dotenv)
            if vt_key:
                vt_guard = VTQuotaGuard(args.vt_usage_file)
                vt_urls = [virustotal_url(vt_key, url, vt_guard) for url in parsed["urls"]]
                vt_files = [virustotal_hash(vt_key, item["sha256"], vt_guard) for item in parsed["attachments"]]
            if abuse_key:
                abuse = [abuseipdb(abuse_key, ip) for ip in parsed["ips"]]
        score, level, findings = score_report(parsed, vt_urls, vt_files, abuse)
        report = {"file": str(args.eml), "risk_score": score, "risk_level": level, "findings": findings, "analysis": parsed, "threat_intelligence": {"virustotal_urls": vt_urls, "virustotal_files": vt_files, "abuseipdb": abuse}}
        rendered = json.dumps(report, indent=2 if args.pretty else None, ensure_ascii=False)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
