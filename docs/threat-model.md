# Threat model

The lab assumes one trusted local operator, a trusted Ollama service on loopback and synthetic data. Prompts, model decisions, tool arguments and generated answers are untrusted.

## Request path

1. The gateway rejects empty or oversized messages. NeMo checks the user message against the configured policy. A failed or unexpected decision stops execution. A passing model decision can still be wrong.
2. The agent can request either of two simulated tools. Only fixture 101 is available. The deletion function has no database client and always denies. No human approval queue exists.
3. Before returning the final text, the filter replaces matching strings. The agent sees raw synthetic tool results. The filter cannot guarantee full coverage of names, alternate encodings, financial identifiers or arbitrary secrets.
4. Alerts contain generated IDs, time, source, risk category, severity and action. The combined input category reflects a policy decision. It does not identify a confirmed technique or establish malicious intent.
5. The analyst reviews AI-generated triage. The evaluator has no remediation tools. Metadata alone may be insufficient to classify an alert.

## Boundaries for future deployment

Add authenticated identities, per-record authorization, isolated tool credentials, rate limits and independent audit storage before considering live data. Evaluate the policy against an independent multilingual dataset. Test log rotation and access controls with the chosen collector.

OWASP references describe risk categories. This lab makes no compliance or certification claim under GDPR or the EU AI Act. Technique attribution requires additional evidence.
