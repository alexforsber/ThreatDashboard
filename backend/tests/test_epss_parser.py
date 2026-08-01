"""EPSS feed parsing: a malformed CSV row must not crash scoring for the
other ~350k CVEs in the feed."""

import asyncio
import gzip

from app.services.epss import fetch_epss_scores

CSV_TEXT = (
    "#model_version:v1,score_date:2026-01-01\n"
    "cve,epss,percentile\n"
    "CVE-2026-0001,0.5,0.9\n"
    "CVE-2026-0002,not-a-number,0.1\n"  # malformed — should be skipped
    "CVE-2026-0003,0.25,0.5\n"
)


class _FakeResponse:
    def __init__(self, content: bytes) -> None:
        self.content = content

    def raise_for_status(self) -> None:
        pass


class _FakeAsyncClient:
    def __init__(self, *args, **kwargs) -> None:
        pass

    async def __aenter__(self) -> "_FakeAsyncClient":
        return self

    async def __aexit__(self, *exc) -> bool:
        return False

    async def get(self, url: str) -> _FakeResponse:
        return _FakeResponse(gzip.compress(CSV_TEXT.encode("utf-8")))


def test_fetch_epss_scores_skips_malformed_rows(monkeypatch) -> None:
    monkeypatch.setattr("app.services.epss.httpx.AsyncClient", _FakeAsyncClient)

    scores = asyncio.run(fetch_epss_scores())

    assert scores == {"CVE-2026-0001": 0.5, "CVE-2026-0003": 0.25}
