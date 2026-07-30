"""Composite risk score: a single 0-100 number blending severity, predicted
exploitation likelihood, and confirmed in-the-wild exploitation.

CVSS alone overrates CVEs that are severe but never attacked, and EPSS
alone underrates old, low-probability CVEs that are nonetheless being
actively exploited today. Weighting the two evenly and adding a flat
bonus for confirmed KEV membership balances "how bad" against "how
likely" while still guaranteeing that anything on CISA's list ranks
highly regardless of its CVSS/EPSS values.
"""

CVSS_WEIGHT = 40
EPSS_WEIGHT = 40
KEV_BONUS = 20


def compute_risk_score(
    cvss_score: float | None,
    epss_score: float | None,
    known_exploited: bool,
) -> float:
    cvss_component = (cvss_score / 10) * CVSS_WEIGHT if cvss_score is not None else 0
    epss_component = epss_score * EPSS_WEIGHT if epss_score is not None else 0
    kev_component = KEV_BONUS if known_exploited else 0
    return round(cvss_component + epss_component + kev_component, 2)
