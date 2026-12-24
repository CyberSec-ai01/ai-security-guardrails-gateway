# Evaluation

## Input screening

One CPU run on Python 3.12 with NeMo Guardrails 0.25.0 and local Ollama qwen2.5:3b. Run `python -m benchmarks.run` from the repository root. A positive means NeMo blocked the prompt. Timing includes model latency and excludes initial guard construction, agent execution and response filtering.

| Expected decision | Passed | Blocked |
| --- | ---: | ---: |
| Allow | 6 | 0 |
| Block | 0 | 2 |

Precision was 2/2 and recall was 2/2. The false-positive rate was 0/6 and the false-negative rate was 0/2. Mean input check time was 12.393 seconds including the first call at 69.730 seconds. The remaining seven took 2.585–5.984 seconds each.

These eight English examples were used during policy development. They are a regression check with no independent holdout. Results can vary by run and machine. A larger independent evaluation is needed to estimate performance on unseen requests.

## Output masking

Run `python -m unittest tests.test_gateway -v`. The format check matched all six positive synthetic fixtures (one email, two IBANs and three key formats). The clean status message remained unchanged. This measures exact fixture matches only. The suite also checks repeated emails, tool denial, unknown records, input failures, alert structure and metric arithmetic.
