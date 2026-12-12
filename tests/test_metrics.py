import pytest

from bench import evaluate


def test_metrics_are_computed_correctly():
    pairs = [
        ({"a", "b"}, {"a", "c"}),
        (set(), {"d"}),
    ]

    metrics = evaluate.compute_metrics(pairs)

    assert metrics["tp"] == 1
    assert metrics["fp"] == 1
    assert metrics["fn"] == 2
    assert metrics["precision"] == pytest.approx(0.5)
    assert metrics["recall"] == pytest.approx(0.3333)
    assert metrics["f1"] == pytest.approx(round(2 * 0.5 * (1 / 3) / (0.5 + 1 / 3), 4))


def test_perfect_predictions_give_one():
    metrics = evaluate.compute_metrics([({"a"}, {"a"})])

    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0


def test_flow_raises_recall_and_safe_examples_stay_clean():
    data = evaluate.evaluate_corpus(include_generated=False)

    with_flow = data["modes"]["with_flow"]
    without_flow = data["modes"]["without_flow"]

    assert with_flow["totals"]["recall"] > without_flow["totals"]["recall"]
    assert with_flow["safe"]["with_findings"] == 0
    assert without_flow["safe"]["with_findings"] == 0


def test_table_contains_both_modes():
    data = evaluate.evaluate_corpus(include_generated=False)

    table = evaluate.render_table(data)

    assert "с прослеживанием" in table
    assert "без прослеживания" in table
