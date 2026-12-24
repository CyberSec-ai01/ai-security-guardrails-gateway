"""Small, deterministic set of demo formats."""
import re

RULES = {
    "API_KEY": re.compile(r"\b(?:sk-[\w-]{16,}|AKIA[A-Z0-9]{16}\b|ghp_[A-Za-z0-9]{36}\b)"),
    "EMAIL": re.compile(r"[\w.+%-]+@[\w.-]+\.[a-zA-Z]{2,}"),
    "IBAN": re.compile(r"\b(?:DE(?:[ -]?\d){20}|TR(?:[ -]?\d){8}(?:[ -]?[A-Z0-9]){16})\b", re.I),
}


def redact(text):
    hits = []
    for label, pattern in RULES.items():
        text, count = pattern.subn(f"[{label}_REDACTED]", text)
        if count:
            hits.append(label)
    return text, hits
