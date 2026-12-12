"""Notification webhook des nouveaux findings high après un scan (best effort)."""

import sys

import requests

WEBHOOK_TIMEOUT_SECONDS = 5
MAX_FINDINGS_PER_NOTIFICATION = 50


def build_findings_payload(findings) -> dict:
    findings = list(findings)
    return {
        "event": "security.findings",
        "high_count": len(findings),
        "findings": [
            {
                "id": f.id,
                "rule": f.rule,
                "severity": f.severity,
                "source": f.source,
                "line": f.line,
                "message": f.message,
            }
            for f in findings[:MAX_FINDINGS_PER_NOTIFICATION]
        ],
    }


def send_findings_webhook(url: str, findings) -> None:
    """POST unique ; toute erreur réseau/HTTP est journalisée sans faire échouer le scan."""
    payload = build_findings_payload(findings)
    try:
        response = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT_SECONDS)
        response.raise_for_status()
    except Exception as exc:  # best effort : le scan ne doit jamais échouer ici
        print(f"warning: notification webhook failed: {exc}", file=sys.stderr)
