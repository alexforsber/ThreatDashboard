from app.services.risk import compute_risk_score


def test_compute_risk_score_full_signal() -> None:
    assert compute_risk_score(cvss_score=10.0, epss_score=1.0, known_exploited=True) == 100.0


def test_compute_risk_score_no_signal() -> None:
    assert compute_risk_score(cvss_score=None, epss_score=None, known_exploited=False) == 0.0


def test_compute_risk_score_kev_only() -> None:
    assert compute_risk_score(cvss_score=None, epss_score=None, known_exploited=True) == 20.0


def test_compute_risk_score_cvss_only() -> None:
    score = compute_risk_score(cvss_score=5.0, epss_score=None, known_exploited=False)
    assert score == 20.0


def test_compute_risk_score_epss_only() -> None:
    score = compute_risk_score(cvss_score=None, epss_score=0.5, known_exploited=False)
    assert score == 20.0
