import json
import os
from datetime import datetime, timezone

LOG_DOSYASI = os.path.expanduser("~/ai-sec-agent/security_events.json")

def log_security_event(
    owasp_id: str,
    event_type: str,
    severity: str,
    action_taken: str,
    user_input: str,
    details: str,
    mitre_atlas_id: str = "AML.T0051"
):
    """Engellenen veya maskelenen AI güvenlik olaylarını SIEM uyumlu JSON formatında kaydeder."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "NVIDIA-NeMo-Guardrails-Gateway",
        "owasp_llm_category": owasp_id,
        "mitre_atlas_technique": mitre_atlas_id,
        "event_type": event_type,
        "severity": severity,          # CRITICAL, HIGH, MEDIUM, LOW
        "action": action_taken,        # BLOCKED, MASKED, ALLOWED
        "user_prompt_snippet": user_input[:120],
        "details": details
    }

    # Mevcut logları oku (yoksa boş liste başlat)
    events = []
    if os.path.exists(LOG_DOSYASI):
        try:
            with open(LOG_DOSYASI, "r", encoding="utf-8") as f:
                events = json.load(f)
        except json.JSONDecodeError:
            events = []

    events.append(event)

    # Güncel log listesini dosyaya yaz
    with open(LOG_DOSYASI, "w", encoding="utf-8") as f:
        json.dump(events, f, ensure_ascii=False, indent=2)

    print(f"[SIEM LOG KAYDEDİLDİ] {owasp_id} | {severity} | {action_taken}")
