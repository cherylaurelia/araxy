"""Tests for araxy.budget."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from araxy.budget import Budget, BudgetExceeded
from araxy.llm import Completion


def done(prompt: int = 0, completion: int = 0) -> Completion:
    return Completion(text="{}", prompt_tokens=prompt, completion_tokens=completion)


# --- construction ---------------------------------------------------------------------------


def test_defaults_are_unlimited_and_empty() -> None:
    b = Budget()
    assert b.calls == 0 and b.prompt_tokens == 0 and b.completion_tokens == 0
    assert not b.exhausted
    for _ in range(1000):
        b.reserve()
        b.charge(done(1000, 1000))
    assert b.calls == 1000
    assert not b.exhausted


@pytest.mark.parametrize("kwargs", [{"max_calls": -1}, {"max_tokens": -5}])
def test_negative_limits_rejected(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        Budget(**kwargs)


@pytest.mark.parametrize("bad", [1.5, "10", True, [3]])
def test_non_int_limits_rejected(bad: object) -> None:
    with pytest.raises(TypeError):
        Budget(max_calls=bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Budget(max_tokens=bad)  # type: ignore[arg-type]


def test_zero_calls_means_no_calls() -> None:
    b = Budget(max_calls=0)
    assert b.exhausted
    with pytest.raises(BudgetExceeded):
        b.reserve()
    assert b.calls == 0


def test_zero_tokens_means_no_calls() -> None:
    b = Budget(max_tokens=0)
    assert b.exhausted
    with pytest.raises(BudgetExceeded):
        b.reserve()


# --- call limit -----------------------------------------------------------------------------


def test_call_limit_allows_exactly_max_calls() -> None:
    b = Budget(max_calls=3)
    for _ in range(3):
        assert not b.exhausted
        b.reserve()
    assert b.calls == 3
    assert b.exhausted
    with pytest.raises(BudgetExceeded):
        b.reserve()
    assert b.calls == 3  # a refused reserve is not counted


def test_refused_reserve_keeps_refusing() -> None:
    b = Budget(max_calls=1)
    b.reserve()
    for _ in range(5):
        with pytest.raises(BudgetExceeded):
            b.reserve()
    assert b.calls == 1


def test_budget_exceeded_is_an_exception_with_message() -> None:
    b = Budget(max_calls=0)
    with pytest.raises(Exception) as info:
        b.reserve()
    assert isinstance(info.value, BudgetExceeded)
    assert "budget" in str(info.value)


# --- token limit ----------------------------------------------------------------------------


def test_charge_adds_tokens() -> None:
    b = Budget()
    b.reserve()
    b.charge(done(10, 5))
    b.reserve()
    b.charge(done(3, 7))
    assert b.prompt_tokens == 13
    assert b.completion_tokens == 12


def test_token_limit_counts_prompt_plus_completion() -> None:
    b = Budget(max_tokens=100)
    b.reserve()
    b.charge(done(60, 39))
    assert not b.exhausted
    b.reserve()
    b.charge(done(0, 1))
    assert b.exhausted
    with pytest.raises(BudgetExceeded):
        b.reserve()


def test_charge_over_limit_does_not_raise_but_next_reserve_does() -> None:
    b = Budget(max_tokens=10)
    b.reserve()
    b.charge(done(1000, 1000))  # the call already happened; record it truthfully
    assert b.prompt_tokens == 1000 and b.completion_tokens == 1000
    assert b.exhausted
    with pytest.raises(BudgetExceeded):
        b.reserve()
    assert b.calls == 1


def test_either_limit_exhausts() -> None:
    b = Budget(max_calls=100, max_tokens=5)
    b.reserve()
    b.charge(done(5, 0))
    assert b.exhausted
    b2 = Budget(max_calls=1, max_tokens=10_000)
    b2.reserve()
    assert b2.exhausted


def test_charge_without_reserve_still_counts_tokens() -> None:
    b = Budget(max_tokens=5)
    b.charge(done(2, 3))
    assert b.calls == 0
    assert b.exhausted


# --- hostile token counts -------------------------------------------------------------------


@pytest.mark.parametrize(
    "prompt, completion",
    [(-50, -50), (None, None), ("100", "100"), (float("nan"), float("inf")), (True, True)],
)
def test_unusable_token_counts_count_as_zero(prompt: object, completion: object) -> None:
    b = Budget(max_tokens=10)
    b.reserve()
    b.charge(SimpleNamespace(prompt_tokens=prompt, completion_tokens=completion))  # type: ignore[arg-type]
    assert b.prompt_tokens == 0 and b.completion_tokens == 0
    assert not b.exhausted


def test_negative_tokens_cannot_refund_budget() -> None:
    b = Budget(max_tokens=10)
    b.reserve()
    b.charge(done(10, 0))
    assert b.exhausted
    b.charge(done(-10, -10))
    assert b.exhausted
    assert b.prompt_tokens == 10


def test_float_tokens_are_truncated() -> None:
    b = Budget()
    b.charge(SimpleNamespace(prompt_tokens=2.9, completion_tokens=1.2))  # type: ignore[arg-type]
    assert b.prompt_tokens == 2 and b.completion_tokens == 1
    assert isinstance(b.prompt_tokens, int)


def test_object_missing_token_fields_counts_as_zero() -> None:
    b = Budget()
    b.charge(SimpleNamespace(text="x"))  # type: ignore[arg-type]
    assert b.summary() == {"llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0}


def test_huge_token_counts() -> None:
    b = Budget(max_tokens=10**30)
    b.charge(done(10**25, 10**25))
    assert b.prompt_tokens == 10**25
    assert not b.exhausted


# --- cost and summary -----------------------------------------------------------------------


def test_cost() -> None:
    b = Budget()
    b.charge(done(2_000_000, 500_000))
    assert b.cost(0.5, 2.0) == pytest.approx(1.0 + 1.0)
    assert b.cost(0.0, 0.0) == 0.0


def test_cost_of_nothing_is_zero() -> None:
    assert Budget().cost(3.0, 15.0) == 0.0


def test_cost_rejects_negative_prices() -> None:
    with pytest.raises(ValueError):
        Budget().cost(-1.0, 1.0)
    with pytest.raises(ValueError):
        Budget().cost(1.0, -1.0)


def test_summary_shape_and_values() -> None:
    b = Budget()
    b.reserve()
    b.charge(done(7, 8))
    s = b.summary()
    assert s == {"llm_calls": 1, "prompt_tokens": 7, "completion_tokens": 8}
    assert all(isinstance(v, int) for v in s.values())


def test_summary_is_a_copy() -> None:
    b = Budget()
    s = b.summary()
    s["llm_calls"] = 999
    assert b.calls == 0


# --- thread safety --------------------------------------------------------------------------


def _hammer(b: Budget, attempts: int, tokens: tuple[int, int], barrier: threading.Barrier) -> int:
    """Try `attempts` reserve/charge pairs; return how many reserves succeeded."""
    barrier.wait()
    granted = 0
    for _ in range(attempts):
        try:
            b.reserve()
        except BudgetExceeded:
            continue
        granted += 1
        b.charge(done(*tokens))
    return granted


@pytest.mark.parametrize("max_calls", [0, 1, 7, 250, 999])
def test_threads_never_exceed_max_calls(max_calls: int) -> None:
    threads, attempts = 32, 100
    b = Budget(max_calls=max_calls)
    barrier = threading.Barrier(threads)
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(_hammer, b, attempts, (3, 2), barrier) for _ in range(threads)]
        granted = sum(f.result() for f in futures)
    assert granted == max_calls
    assert b.calls == max_calls
    assert b.prompt_tokens == 3 * max_calls
    assert b.completion_tokens == 2 * max_calls
    assert b.exhausted == (max_calls <= threads * attempts)


def test_threads_count_every_call_when_unlimited() -> None:
    threads, attempts = 16, 500
    b = Budget()
    barrier = threading.Barrier(threads)
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(_hammer, b, attempts, (1, 1), barrier) for _ in range(threads)]
        granted = sum(f.result() for f in futures)
    assert granted == threads * attempts
    assert b.summary() == {
        "llm_calls": threads * attempts,
        "prompt_tokens": threads * attempts,
        "completion_tokens": threads * attempts,
    }
    assert not b.exhausted


def test_threads_token_limit_stops_new_calls() -> None:
    # Each call costs 10 tokens against a 1000 token limit. Calls in flight may overshoot the
    # limit by at most one charge each, but once it is reached no new reserve succeeds.
    threads, attempts = 24, 200
    b = Budget(max_tokens=1000)
    barrier = threading.Barrier(threads)
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(_hammer, b, attempts, (6, 4), barrier) for _ in range(threads)]
        granted = sum(f.result() for f in futures)
    assert b.exhausted
    assert granted == b.calls
    assert 100 <= b.calls <= 100 + threads - 1
    assert b.prompt_tokens + b.completion_tokens == 10 * b.calls
    with pytest.raises(BudgetExceeded):
        b.reserve()


def test_threads_reading_while_writing() -> None:
    b = Budget(max_calls=5000)
    stop = threading.Event()
    problems: list[str] = []

    def reader() -> None:
        last = 0
        while not stop.is_set():
            calls = b.summary()["llm_calls"]
            if calls < last or calls > 5000:
                problems.append(f"saw {calls} after {last}")
            last = calls
            if b.cost(1.0, 1.0) < 0:
                problems.append("negative cost")

    readers = [threading.Thread(target=reader) for _ in range(4)]
    for t in readers:
        t.start()
    barrier = threading.Barrier(8)
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(_hammer, b, 1000, (1, 0), barrier) for _ in range(8)]
            granted = sum(f.result() for f in futures)
    finally:
        stop.set()
        for t in readers:
            t.join()
    assert granted == 5000
    assert problems == []
    assert b.calls == 5000 and b.prompt_tokens == 5000
