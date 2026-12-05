
from scripts.benchmark import calculate_quality, percentile


def test_percentile_returns_zero_for_empty_input():
    assert percentile([], 95) == 0.0


def test_percentile_returns_expected_nearest_rank():
    values = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert percentile(values, 50) == 30.0
    assert percentile(values, 95) == 50.0


def test_quality_metrics_for_perfect_predictions():
    results = [
        {
            "http_status": 200,
            "expected_flag": True,
            "flagged": True,
        },
        {
            "http_status": 200,
            "expected_flag": False,
            "flagged": False,
        },
    ]

    metrics = calculate_quality(results)

    assert metrics["true_positive"] == 1
    assert metrics["true_negative"] == 1
    assert metrics["false_positive"] == 0
    assert metrics["false_negative"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0
    assert metrics["accuracy"] == 1.0


def test_quality_metrics_count_false_positives_and_negatives():
    results = [
        {
            "http_status": 200,
            "expected_flag": False,
            "flagged": True,
        },
        {
            "http_status": 200,
            "expected_flag": True,
            "flagged": False,
        },
    ]

    metrics = calculate_quality(results)

    assert metrics["false_positive"] == 1
    assert metrics["false_negative"] == 1
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0


def test_http_errors_are_excluded_from_quality_metrics():
    results = [
        {
            "http_status": 500,
            "expected_flag": True,
            "flagged": None,
        },
        {
            "http_status": 200,
            "expected_flag": False,
            "flagged": False,
        },
    ]

    metrics = calculate_quality(results)

    assert metrics["evaluated"] == 1
    assert metrics["true_negative"] == 1
