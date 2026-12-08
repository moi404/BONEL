import pytest

from backend.core.throttle import RateLimitError, check_rate_limit, record_scan


def test_no_state_file_allows_scan(tmp_path):
    check_rate_limit(5, tmp_path / "missing", now=1000.0)


def test_disabled_interval_always_allows(tmp_path):
    state = tmp_path / "state"
    record_scan(state, now=1000.0)

    check_rate_limit(0, state, now=1000.1)


def test_recent_scan_is_blocked(tmp_path):
    state = tmp_path / "state"
    record_scan(state, now=1000.0)

    with pytest.raises(RateLimitError) as exc_info:
        check_rate_limit(5, state, now=1002.0)

    assert 2.9 < exc_info.value.retry_after < 3.1


def test_scan_allowed_after_interval(tmp_path):
    state = tmp_path / "state"
    record_scan(state, now=1000.0)

    check_rate_limit(5, state, now=1005.0)


def test_corrupt_state_file_is_ignored(tmp_path):
    state = tmp_path / "state"
    state.write_text("not-a-number", encoding="utf-8")

    check_rate_limit(5, state, now=1000.0)
