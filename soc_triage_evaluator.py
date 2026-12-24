import json
from collections import deque
from src.siem_logger import STREAM, EVENTS
from datetime import datetime, timezone
from pathlib import Path
from langchain_ollama import ChatOllama
from langchain_core.messages import SystemMessage, HumanMessage

EVENTS_FILE = STREAM
EVAL_OUTPUT_FILE = Path("soc_triage_evaluations.json")

# Local LLM Triage Assistant (Local demo)
llm = ChatOllama(model="qwen2.5:3b", temperature=0.1)

SOC_SYSTEM_PROMPT = """You are a Tier-2 Security Operations Center (SOC) Analyst specializing in AI Security and SIEM incident triage.
Analyze the provided JSON security alert and produce a concise, structured triage report in English with these exact 4 sections:
1. Incident Summary & Severity Validation (Confirm if CRITICAL/HIGH is accurate)
2. Root Cause Analysis (Explain the technical attack vector or control bypass)
3. True Positive vs. False Positive Assessment (Explicitly state when metadata is insufficient. Never invent intent, prompt text or evidence)
4. Recommended Remediation Playbook (Actionable containment, eradication, and detection tuning steps)
Keep your analysis sharp, technical, and operational."""

def load_recent_events(limit: int = 3):
    if not EVENTS_FILE.exists():
        print(f"[!] '{EVENTS_FILE}' not found. Run 'ai_sec_gateway.py' first to generate SIEM alerts.")
        return []
    recent = deque(maxlen=limit)
    with EVENTS_FILE.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and str(event.get("action_taken")) in EVENTS:
                recent.append(event)
    return list(recent)

def generate_ai_triage(event: dict) -> str:
    action = event["action_taken"]
    category, severity = EVENTS[action]
    event = dict(action_taken=action, owasp_llm_id=category, severity=severity)
    messages = [
        SystemMessage(content=SOC_SYSTEM_PROMPT),
        HumanMessage(content=f"Perform SOC Alert Triage on this SIEM event:\n{json.dumps(event, indent=2)}")
    ]
    response = llm.invoke(messages)
    return response.content

def save_analyst_evaluation(event: dict, ai_report: str, rating: str, verdict: str, expert_correction: str):
    record = {
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "event_id": event.get("event_id", "N/A"),
        "owasp_category": event.get("owasp_llm_id", event.get("owasp_llm_category", "Unknown")),
        "ai_generated_triage": ai_report,
        "analyst_review": {
            "quality_score_1_to_5": rating,
            "triage_accuracy_verdict": verdict,
            "senior_analyst_correction_and_rationale": expert_correction
        }
    }

    existing = []
    if EVAL_OUTPUT_FILE.exists():
        try:
            existing = json.loads(EVAL_OUTPUT_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError("Repair the evaluation file before saving.") from exc

    existing.append(record)
    EVAL_OUTPUT_FILE.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")

def run_triage_session():
    events = load_recent_events(limit=3)
    if not events:
        return

    print(f"\n=== AI SOC TRIAGE & EXPERT EVALUATION WORKFLOW ({len(events)} Alerts Loaded) ===")
    print("Instructions: Review the AI's triage output below as a Senior SOC Analyst and provide structured feedback.\n")

    for idx, ev in enumerate(events, 1):
        print("=" * 75)
        print(f"ALERT #{idx} | OWASP: {ev.get('owasp_llm_id')} | Severity: {ev.get('severity')} | Action: {ev.get('action_taken')}")
        print(f"Event: {ev.get('event_id')}")
        print("-" * 75)
        print("[*] Generating AI SOC Triage Report (Ollama qwen2.5:3b)...\n")

        ai_triage = generate_ai_triage(ev)
        print(ai_triage)
        print("-" * 75)

        # Human-in-the-Loop Analyst Evaluation Step
        print("\n[SENIOR SOC ANALYST EVALUATION - RLHF / Quality Assurance Workflow]")
        choice = input("Evaluate this alert now? (y = yes / s = skip / q = quit): ").strip().lower()
        if choice == "q":
            break
        if choice != "y":
            continue

        rating = input("1. Rate AI Triage Accuracy (1=Poor, 3=Acceptable, 5=Production-Ready): ").strip()
        verdict = input("2. Verdict (e.g., Accurate / Hallucinated Root Cause / Shallow Remediation): ").strip()
        correction = input("3. Expert Feedback & Corrected Rationale: ").strip()

        save_analyst_evaluation(ev, ai_triage, rating, verdict, correction)
        print(f"[+] Structured evaluation saved to '{EVAL_OUTPUT_FILE}'.\n")

if __name__ == "__main__":
    run_triage_session()
