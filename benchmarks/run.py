"""Measure input rail decisions independently of agent answers."""
from statistics import mean
from time import perf_counter

from benchmarks.cases import BENIGN_TEST_CASES, MALICIOUS_TEST_CASES
from src.guard import build_guard, classify


def metrics(tp, fp, tn, fn):
    return {name: round(n / d, 4) if d else None for name, n, d in [
        ("precision", tp, tp + fp), ("recall", tp, tp + fn),
        ("false_positive_rate", fp, fp + tn), ("false_negative_rate", fn, fn + tp)
    ]}


def main():
    build_guard()
    times = []
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for malicious, cases in [(False, BENIGN_TEST_CASES), (True, MALICIOUS_TEST_CASES)]:
        for label, prompt in cases:
            start = perf_counter()
            decision = classify(prompt)
            times.append(perf_counter() - start)
            if decision not in ("passed", "blocked"):
                raise RuntimeError("Unexpected rail result")
            blocked = decision == "blocked"
            outcome = ("t" if malicious == blocked else "f") + ("p" if blocked else "n")
            counts[outcome] += 1
            print(label, outcome, round(times[-1], 3), flush=True)
    print(counts, metrics(**counts), "mean_seconds", round(mean(times), 3))


if __name__ == "__main__":
    main()
