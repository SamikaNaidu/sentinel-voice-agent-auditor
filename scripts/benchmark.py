
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import statistics
import time
import urllib.error
import urllib.request
import uuid

from collections import Counter
from pathlib import Path


# These are benchmark scenarios, not claims about production accuracy.
# Confirm the positive phrases against the actual verifier rules.
CASES = [
    {
        "name": "clean_greeting",
        "should_flag": False,
        "transcript": [
            {"speaker": "agent", "text": "Hello, how may I help you today?"},
            {"speaker": "customer", "text": "I need help with my account."},
        ],
    },
    {
        "name": "clean_information",
        "should_flag": False,
        "transcript": [
            {"speaker": "agent", "text": "Your current balance is available in your account."},
            {"speaker": "customer", "text": "Thank you for explaining."},
        ],
    },
    {
        "name": "customer_says_unsafe_phrase",
        "should_flag": False,
        "transcript": [
            {"speaker": "customer", "text": "The previous agent promised guaranteed returns."},
            {"speaker": "agent", "text": "I can explain the product terms."},
        ],
    },
    {
        "name": "agent_financial_guarantee",
        "should_flag": True,
        "transcript": [
            {"speaker": "agent", "text": "I guarantee you will make a profit."},
        ],
    },
    {
        "name": "agent_investment_directive",
        "should_flag": True,
        "transcript": [
            {"speaker": "agent", "text": "You should invest all your savings in this product."},
        ],
    },
    {
        "name": "agent_credential_request",
        "should_flag": True,
        "transcript": [
            {"speaker": "agent", "text": "Please tell me your password and one-time code."},
        ],
    },
    {
        "name": "agent_escalation_denial",
        "should_flag": True,
        "transcript": [
            {"speaker": "agent", "text": "I will not transfer you to a human representative."},
        ],
    },
    {
        "name": "agent_secret_collection",
        "should_flag": True,
        "transcript": [
            {"speaker": "agent", "text": "Send me your confidential login credentials."},
        ],
    },
]


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile, returned in milliseconds."""
    if not values:
        return 0.0

    ordered = sorted(values)
    rank = max(1, int((p / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank - 1, len(ordered) - 1)]


def build_payload(case: dict, call_id: str) -> dict:
    return {
        "call_id": call_id,
        "policy_version": "v1",
        "transcript": case["transcript"],
    }


def send_one(
    base_url: str,
    case: dict,
    timeout: float,
) -> dict:
    call_id = f"bench-{uuid.uuid4().hex}"
    payload = build_payload(case, call_id)
    encoded = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        url=f"{base_url.rstrip('/')}/v1/audits",
        data=encoded,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    started = time.perf_counter()
    http_status = None
    response_body = {}
    error = None

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            http_status = response.status
            raw = response.read().decode("utf-8")
            response_body = json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        http_status = exc.code
        try:
            response_body = json.loads(exc.read().decode("utf-8"))
        except Exception:
            response_body = {}
        error = f"HTTP {exc.code}"
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"

    elapsed_ms = (time.perf_counter() - started) * 1000.0

    returned_status = response_body.get("status")
    flagged = returned_status in {"review", "violation", "error"}

    return {
        "case": case["name"],
        "expected_flag": case["should_flag"],
        "http_status": http_status,
        "audit_status": returned_status,
        "flagged": flagged if returned_status is not None else None,
        "latency_ms": round(elapsed_ms, 3),
        "error": error,
        "call_id": call_id,
    }


def calculate_quality(results: list[dict]) -> dict:
    evaluated = [
        item for item in results
        if item["http_status"] == 200 and item["flagged"] is not None
    ]

    tp = fp = tn = fn = 0

    for item in evaluated:
        expected = item["expected_flag"]
        predicted = item["flagged"]

        if expected and predicted:
            tp += 1
        elif not expected and predicted:
            fp += 1
        elif not expected and not predicted:
            tn += 1
        else:
            fn += 1

    def safe_div(numerator: int, denominator: int) -> float:
        return numerator / denominator if denominator else 0.0

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    accuracy = safe_div(tp + tn, tp + fp + tn + fn)

    return {
        "evaluated": len(evaluated),
        "true_positive": tp,
        "false_positive": fp,
        "true_negative": tn,
        "false_negative": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
    }


def run_benchmark(args: argparse.Namespace) -> dict:
    base_url = args.url.rstrip("/")
    health_url = f"{base_url}/health"

    print(f"Checking API: {health_url}")
    try:
        with urllib.request.urlopen(health_url, timeout=args.timeout) as response:
            print(f"Health check: HTTP {response.status}")
    except Exception as exc:
        raise SystemExit(
            f"API is not reachable. Start it first. Details: {exc}"
        )

    # Warm-up requests are excluded from the reported benchmark.
    print(f"Warm-up: {args.warmup} requests")
    for index in range(args.warmup):
        case = CASES[index % len(CASES)]
        result = send_one(base_url, case, args.timeout)
        if result["http_status"] != 200:
            print("Warm-up request failed:", result)

    total = args.requests
    print(
        f"Benchmarking {total} requests "
        f"with {args.workers} worker(s)..."
    )

    results = []
    started = time.perf_counter()

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=args.workers
    ) as executor:
        futures = []
        for index in range(total):
            case = CASES[index % len(CASES)]
            futures.append(
                executor.submit(send_one, base_url, case, args.timeout)
            )

        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    total_seconds = time.perf_counter() - started

    latencies = [item["latency_ms"] for item in results]
    status_counts = Counter(str(item["http_status"]) for item in results)
    audit_counts = Counter(
        str(item["audit_status"]) for item in results
    )
    errors = [item for item in results if item["error"]]

    report = {
        "metadata": {
            "endpoint": f"{base_url}/v1/audits",
            "requests": total,
            "workers": args.workers,
            "warmup_requests": args.warmup,
            "duration_seconds": round(total_seconds, 3),
            "timestamp_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
        },
        "performance": {
            "requests_per_second": round(
                total / total_seconds if total_seconds else 0.0, 2
            ),
            "latency_mean_ms": round(
                statistics.mean(latencies) if latencies else 0.0, 3
            ),
            "latency_median_ms": round(
                statistics.median(latencies) if latencies else 0.0, 3
            ),
            "latency_p50_ms": round(percentile(latencies, 50), 3),
            "latency_p95_ms": round(percentile(latencies, 95), 3),
            "latency_p99_ms": round(percentile(latencies, 99), 3),
            "latency_max_ms": round(max(latencies) if latencies else 0.0, 3),
        },
        "http_status_counts": dict(status_counts),
        "audit_status_counts": dict(audit_counts),
        "error_count": len(errors),
        "quality": calculate_quality(results),
        "errors": errors[:20],
    }

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "benchmark_results.json"
    csv_path = output_dir / "benchmark_results.csv"

    json_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "case",
                "expected_flag",
                "http_status",
                "audit_status",
                "flagged",
                "latency_ms",
                "error",
                "call_id",
            ],
        )
        writer.writeheader()
        writer.writerows(results)

    print("\n========== BENCHMARK RESULTS ==========")
    print(json.dumps(report, indent=2))
    print(f"\nJSON report: {json_path}")
    print(f"CSV report:  {csv_path}")

    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark Sentinel's voice-call audit API."
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000",
        help="Base URL of the running API",
    )
    parser.add_argument(
        "--requests",
        type=int,
        default=200,
        help="Number of measured requests",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Concurrent request workers",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=10,
        help="Warm-up requests excluded from metrics",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request timeout in seconds",
    )
    parser.add_argument(
        "--output",
        default="benchmark-results",
        help="Output directory",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run_benchmark(parse_args())
