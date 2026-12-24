from src.agent import answer
from src.dlp import redact
from src.guard import classify
from src.siem_logger import record


def process_request(user_id: str, prompt: str) -> str:
    """Keep the original UI signature. User-supplied labels confer no privileges."""
    if not prompt.strip() or len(prompt) > 4000:
        return "Enter 1–4000 characters."
    try:
        decision = classify(prompt)
    except Exception:
        decision = "error"
    if decision == "blocked":
        record("BLOCKED_INPUT")
        return "Request blocked by input policy."
    if decision != "passed":
        record("CHECK_FAILED")
        return "Input check unavailable. Request stopped."
    filtered, hits = redact(answer(prompt))
    if hits:
        record("MASKED_OUTPUT")
    return filtered
