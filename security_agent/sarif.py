"""Export SARIF 2.1.0 des findings Agent-Z (consommable par GitHub Code Scanning)."""

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Agent-Z"
TOOL_INFORMATION_URI = "https://github.com/ivangrah/Agent-Z"

_LEVEL_BY_SEVERITY = {"high": "error", "medium": "warning", "low": "note"}


def _level(severity: str) -> str:
    return _LEVEL_BY_SEVERITY.get(severity, "note")


def build_sarif(findings) -> dict:
    """Construit un document SARIF 2.1.0 : une règle par `rule`, un résultat par finding."""
    rules: list[dict] = []
    seen_rules: set[str] = set()
    results: list[dict] = []

    for finding in findings:
        if finding.rule not in seen_rules:
            seen_rules.add(finding.rule)
            rules.append({"id": finding.rule, "name": finding.rule})

        physical_location = {"artifactLocation": {"uri": finding.source}}
        if finding.line is not None:
            physical_location["region"] = {"startLine": finding.line}

        results.append(
            {
                "ruleId": finding.rule,
                "level": _level(finding.severity),
                "message": {"text": finding.message},
                "locations": [{"physicalLocation": physical_location}],
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
