from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def build_guard():
    from nemoguardrails import Guardrails, RailsConfig
    path = Path(__file__).resolve().parents[1] / "config"
    return Guardrails(RailsConfig.from_path(str(path)), use_iorails=False)


def classify(prompt):
    result = build_guard().check(messages=[{"role": "user", "content": prompt}])
    return result.status.value
