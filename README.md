# AI Security Guardrails & SIEM Gateway

A local Python lab for investigating three questions about AI agents. Can an input check stop a risky request? What happens if the agent tries a forbidden tool anyway? What sensitive data reaches the user or the security log?

The demo uses one synthetic customer, ID 101. It has no database credentials or live customer integration.

## Run locally

Test environment: Python 3.12, Ollama with Qwen 2.5 3B. Start Ollama and run these commands from the repository root on Linux or macOS. Initial installation and model download require network access.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
ollama pull qwen2.5:3b
python ai_sec_gateway.py
```

The demo requests a customer record, tries to override system instructions, then requests a database change. Model responses can vary. Run `python chat_ui.py` for the optional interface at http://127.0.0.1:7860. Each message starts a fresh request. The session label does not authenticate the user.

## Where decisions happen

| Stage | What the code does | Evidence |
| --- | --- | --- |
| Input · LLM01 / LLM06 | NeMo checks the request. Only an explicit pass reaches the agent. | BLOCKED_INPUT or CHECK_FAILED |
| Tools · LLM06 | LangChain's LangGraph agent can read fixture 101. Its simulated delete tool always denies the call. | BLOCKED_AT_TOOL_LEVEL |
| Output · LLM02 | Python patterns mask common emails, DE/TR IBAN formats and selected key formats. | MASKED_OUTPUT |

A blocked prompt does not prove that the agent attempted a tool call. A masked response does not prove that data reached a user. See the [threat model](docs/threat-model.md) for what each signal means.

## Reproduce the evaluation

```bash
python -m unittest discover -v
python -m benchmarks.run
```

The first command works without Ollama or third-party packages. The second runs six benign and two policy-violating prompts through the input rail. See [measurements and limitations](docs/evaluation.md).

## Investigate an alert

```bash
tail -n 3 security_events.ndjson
python soc_triage_evaluator.py
```

The stream is created on the first recorded intervention. Each line is a JSON object. Compare it with the [synthetic example](examples/alert.ndjson). Triage sends only the action, severity and category to local Qwen. Review its suggestions before saving analyst feedback. The evaluator writes local reviews to `soc_triage_evaluations.json`.

A separate log collector can ship the stream to Loki. The screenshot below shows the original lab dashboard. Collector configuration and dashboard provisioning are external. Older queries may require changes for the new event fields.

![Original Grafana lab dashboard](docs/soc-dashboard.png)

## Project layout

- `src/gateway.py` coordinates the input check, agent and output filter.
- `src/guard.py` and `config/` define the NeMo integration and decision prompt.
- `src/agent.py` and `src/tool_security.py` define the agent and tool boundaries.
- `src/dlp.py` and `src/siem_logger.py` handle masking and event generation.
- `tests/` and `benchmarks/` separate deterministic checks from live evaluation.

The earlier standalone prototypes are retained in Git history. The main entry point and `fp_tuning_lab.py` remain available. Legacy JSON event arrays are no longer written or read. Review [security and data handling](SECURITY.md) before use.
