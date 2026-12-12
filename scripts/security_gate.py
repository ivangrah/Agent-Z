#!/usr/bin/env python3
"""Gate CI Agent-Z : échoue (code 1) si un finding high non résolu existe.

La clé API est lue dans la variable d'environnement API_KEY, jamais en argument.
Codes de sortie : 0 = ok, 1 = finding high non résolu, 2 = erreur d'appel.
"""

import argparse
import os
import sys

import requests

DEFAULT_API_URL = "http://localhost:8000/api/v1"
REQUEST_TIMEOUT_SECONDS = 10


def fetch_findings(api_url: str, api_key: str) -> list[dict]:
    response = requests.get(
        f"{api_url.rstrip('/')}/findings",
        headers={"X-API-Key": api_key},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json().get("data", [])


def is_unresolved_high(finding: dict) -> bool:
    return finding.get("severity") == "high" and finding.get("status", "new") != "resolved"


def summarize(findings: list[dict]) -> str:
    counts: dict[str, int] = {}
    for finding in findings:
        severity = finding.get("severity", "unknown")
        counts[severity] = counts.get(severity, 0) + 1
    by_severity = ", ".join(f"{name}={counts[name]}" for name in sorted(counts))
    unresolved = sum(1 for finding in findings if is_unresolved_high(finding))
    return (
        f"{len(findings)} findings ({by_severity or 'none'}); "
        f"unresolved high: {unresolved}"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail when unresolved high-severity findings exist."
    )
    parser.add_argument("--api-url", default=DEFAULT_API_URL)
    args = parser.parse_args(argv)

    api_key = os.environ.get("API_KEY")
    if not api_key:
        print("error: API_KEY environment variable is required", file=sys.stderr)
        return 2
    try:
        findings = fetch_findings(args.api_url, api_key)
    except Exception as exc:
        print(f"error: cannot fetch findings: {exc}", file=sys.stderr)
        return 2

    print(summarize(findings))
    blocking = [finding for finding in findings if is_unresolved_high(finding)]
    for finding in blocking:
        print(
            f"  HIGH unresolved {finding.get('rule')} "
            f"{finding.get('source')}:{finding.get('line')} {finding.get('message')}"
        )
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
