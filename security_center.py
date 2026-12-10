"""Defensive CyberShield risk analysis primitives.

This module deliberately performs no network probing and no remediation by itself.
Only analyze assets that the owner has explicitly registered and authorized.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import urlparse
import json


@dataclass(frozen=True)
class Finding:
    asset: str
    category: str
    severity: str
    title: str
    detail: str
    recommendation: str
    score: int

    def to_dict(self):
        return asdict(self)


def analyze_website_observation(asset: str, observation: dict) -> list[Finding]:
    """Score supplied, passively collected website configuration observations.

    observation keys may include: https, hsts, csp, x_content_type_options,
    frame_protection, referrer_policy, server_banner, exposed_debug, tls_valid.
    No requests are sent by this function.
    """
    parsed = urlparse(asset if "://" in asset else "https://" + asset)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or any(ch.isspace() for ch in parsed.netloc) or parsed.username or parsed.password:
        raise ValueError("Asset must be a valid http(s) URL or hostname")
    out: list[Finding] = []

    def add(category, severity, title, detail, recommendation, score):
        out.append(Finding(parsed.hostname, category, severity, title, detail, recommendation, score))

    if not observation.get("https", parsed.scheme == "https"):
        add("transport", "high", "HTTPS not confirmed", "The observation does not confirm HTTPS enforcement.",
            "Enable HTTPS and redirect HTTP to HTTPS.", 25)
    if observation.get("tls_valid") is False:
        add("transport", "critical", "TLS validation failed", "The supplied observation reports an invalid TLS certificate.",
            "Replace or renew the certificate and verify the full chain.", 40)
    for key, title, recommendation, score in (
        ("hsts", "HSTS missing", "Enable Strict-Transport-Security after confirming HTTPS works.", 10),
        ("csp", "Content Security Policy missing", "Define a restrictive Content-Security-Policy and test it in report-only mode first.", 10),
        ("x_content_type_options", "MIME-sniffing protection missing", "Set X-Content-Type-Options: nosniff.", 5),
        ("frame_protection", "Clickjacking protection missing", "Use frame-ancestors in CSP or an appropriate frame policy.", 5),
        ("referrer_policy", "Referrer policy missing", "Set a privacy-preserving Referrer-Policy.", 3),
    ):
        if observation.get(key) is False:
            add("http_headers", "medium" if score >= 5 else "low", title,
                "The supplied observation reports that this control is absent.", recommendation, score)
    if observation.get("exposed_debug") is True:
        add("configuration", "critical", "Debug interface exposed",
            "The supplied observation reports a publicly exposed debug interface.",
            "Restrict the interface immediately and rotate any credentials it may have exposed.", 40)
    if observation.get("server_banner") is True:
        add("information_disclosure", "low", "Detailed server banner exposed",
            "The server appears to disclose implementation details.",
            "Minimize server identification headers where practical.", 3)
    return out


def risk_summary(findings: Iterable[Finding]) -> dict:
    items = list(findings)
    score = min(100, sum(item.score for item in items))
    level = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 15 else "low"
    return {
        "score": score,
        "level": level,
        "finding_count": len(items),
        "counts": {name: sum(1 for item in items if item.severity == name)
                   for name in ("critical", "high", "medium", "low")},
    }


def build_report(asset: str, findings: Iterable[Finding]) -> dict:
    items = list(findings)
    return {
        "report_type": "cybershield_security_assessment",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "asset": asset,
        "summary": risk_summary(items),
        "findings": [item.to_dict() for item in items],
        "limitations": [
            "This report covers only observations supplied by authorized integrations.",
            "It does not prove that an asset is malware-free or continuously protected.",
            "No external account, device, or website was modified by this assessment.",
        ],
    }


def report_json(asset: str, findings: Iterable[Finding]) -> str:
    return json.dumps(build_report(asset, findings), ensure_ascii=False, indent=2)
