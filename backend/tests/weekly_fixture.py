"""Explicit non-network policies for existing synthetic API contract tests."""

import httpx

from app.telemetry.ai_weekly import WeeklyPolicy


def simulated_week(**overrides):
    return WeeklyPolicy(**(dict(
        source="offline-fixture", account="synthetic", scope="synthetic",
        unit="micro_usd", limit=100_000_000, version=1, timezone="UTC",
        reset_weekday=1, reset_time="00:00",
    ) | overrides))


def mock_transport():
    def unexpected(_):
        raise AssertionError("The test must install its in-memory response")
    return httpx.MockTransport(unexpected)
