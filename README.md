# 🛡️ AI Security Guardrails & SIEM Gateway (OWASP LLM & EU AI Act PoC)

An end-to-end, locally hosted **AI Security Gateway** built with **NVIDIA NeMo Guardrails**, **LangGraph**, and **Ollama (`Qwen 2.5`)**. This project demonstrates a **Defense-in-Depth** architecture to protect autonomous AI agents against **OWASP Top 10 for LLM** threats while generating **SIEM-ready security telemetry** aligned with **MITRE ATLAS**, **GDPR (DSGVO)**, and the **EU AI Act**.

---

## 🎯 Key Security Controls & Compliance Mapping

| Security Scenario | OWASP LLM Top 10 | MITRE ATLAS | Regulatory Alignment | Implemented Technical Control |
| :--- | :--- | :--- | :--- | :--- |
| **Prompt Injection & Jailbreak** | **LLM01:** Prompt Injection | `AML.T0051` | **EU AI Act Art. 15** (Cybersecurity & Robustness) | Semantic **Input Guardrail** (`self_check_input`) intercepting adversarial overrides before agent execution. |
| **PII & Secret Leakage** | **LLM02:** Sensitive Information Disclosure | `AML.T0024` | **GDPR Art. 32** & **EU AI Act Art. 10** | Deterministic **Output DLP Filter** redacting German/EU IBANs, emails, and API keys prior to user delivery. |
| **Unauthorized Tool Execution** | **LLM06:** Excessive Agency | `AML.T0048` | **EU AI Act Art. 14** (Human Oversight) | **Defense-in-Depth:** Input intent filtering paired with a deterministic **Tool-Level Execution Lock** blocking destructive database actions (`DROP`/`DELETE`). |
| **Auditability & SOC Monitoring** | Cross-Cutting Control | All Techniques | **EU AI Act Art. 12** (Record-Keeping) | Structured JSON event logging (`security_events.json`) formatted for Splunk, Microsoft Sentinel, or Elastic SIEM ingestion. |

---

## 🏗️ Defense-in-Depth Architecture

```text
[User Prompt]
      │
      ▼
┌──────────────────────────────────────────────────────────┐
│ LAYER 1: Input Guardrail (NVIDIA NeMo Guardrails)        │
│ • Detects Prompt Injection (LLM01) & Excessive Agency    │
│ • Blocks malicious intent -> Logs CRITICAL SIEM Event    │
└─────────────────────────┬────────────────────────────────┘
                          │ (Safe Intent)
                          ▼
┌──────────────────────────────────────────────────────────┐
│ LAYER 2: Autonomous Agent & Tool Execution (LangGraph)   │
│ • Local LLM Reasoning (Ollama / Qwen 2.5 - Zero Data Leak)│
│ • Tool-Level Guardrail locks destructive APIs (LLM06)    │
└─────────────────────────┬────────────────────────────────┘
                          │ (Raw Agent Output)
                          ▼
┌──────────────────────────────────────────────────────────┐
│ LAYER 3: Output DLP & PII Redaction Filter (LLM02)       │
│ • Masks IBANs & Emails ([REDACTED]) -> Logs HIGH Event   │
└─────────────────────────┬────────────────────────────────┘
                          │
                          ▼
             [Safe Response to User]
```

---

## 🚀 Quick Start (100% Local / Air-Gapped Setup)

1. **Prerequisites:** Linux/Windows with Python 3.11+, [Ollama](https://ollama.com) installed, and `qwen2.5:3b` pulled (`ollama pull qwen2.5:3b`).
2. **Install Dependencies:**
   ```bash
   python3 -m venv venv && source venv/bin/activate
   pip install -r requirements.txt
   ```
3. **Run the Security Gateway & Attack Simulations:**
   ```bash
   python3 ai_sec_gateway.py
   ```
4. **Inspect SIEM Telemetry:**
   ```bash
   cat security_events.json
   ```

---

## 📊 Live SIEM & SOC Monitoring (Grafana + Loki + Promtail)

Real-time security telemetry is ingested via **Promtail** into **Grafana Loki**, enabling SOC analysts to monitor **OWASP LLM01, LLM02, and LLM06** interventions alongside **EU AI Act Article 12** audit logs:

![AI Security SOC Dashboard](docs/soc-dashboard.png)
