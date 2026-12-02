from __future__ import annotations

import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("bench_score", Path(__file__).resolve().parents[1] / "bench" / "score.py")
assert _spec and _spec.loader
score = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(score)


def approx(got: float, want: float, tol: float = 0.005) -> bool:
    return abs(got - want) <= tol


def test_wilson_known_values() -> None:
    lo, hi = score.wilson(50, 100)
    assert approx(lo, 0.404) and approx(hi, 0.596)
    lo, hi = score.wilson(96, 100)
    assert approx(lo, 0.901) and approx(hi, 0.984)
    lo, hi = score.wilson(0, 100)
    assert lo == 0.0 and approx(hi, 0.037)
    lo, hi = score.wilson(100, 100)
    assert approx(lo, 0.963) and approx(hi, 1.0)


def test_wilson_brackets_the_point_estimate() -> None:
    for k, n in [(1, 3), (7, 20), (89, 93), (104, 110)]:
        lo, hi = score.wilson(k, n)
        assert 0.0 <= lo <= k / n <= hi <= 1.0


def test_wilson_empty_is_the_whole_range() -> None:
    assert score.wilson(0, 0) == (0.0, 1.0)


def test_ci_text_is_a_percent_range() -> None:
    assert score.ci(96, 100) == "95% CI 90-98%"
    assert score.ci(0, 0) == "95% CI 0-100%"
