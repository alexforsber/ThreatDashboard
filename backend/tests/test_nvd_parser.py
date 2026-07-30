from app.services.nvd import parse_cve

SAMPLE_RAW_CVE = {
    "id": "CVE-2026-12345",
    "published": "2026-01-15T10:00:00.000",
    "lastModified": "2026-01-20T08:30:00.000",
    "descriptions": [
        {"lang": "es", "value": "Descripcion en espanol"},
        {"lang": "en", "value": "A remote attacker could execute arbitrary code."},
    ],
    "metrics": {
        "cvssMetricV31": [
            {
                "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
            }
        ],
    },
    "configurations": [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:microsoft:windows_10:*:*:*:*:*:*:*:*",
                        }
                    ]
                }
            ]
        }
    ],
}


def test_parse_cve_extracts_english_description() -> None:
    result = parse_cve(SAMPLE_RAW_CVE)
    assert result["description"] == "A remote attacker could execute arbitrary code."


def test_parse_cve_extracts_cvss_v31() -> None:
    result = parse_cve(SAMPLE_RAW_CVE)
    assert result["cvss_score"] == 9.8
    assert result["cvss_severity"] == "CRITICAL"


def test_parse_cve_extracts_vendor_product() -> None:
    result = parse_cve(SAMPLE_RAW_CVE)
    assert result["vendor"] == "Microsoft"
    assert result["product"] == "Windows 10"


def test_parse_cve_parses_dates() -> None:
    result = parse_cve(SAMPLE_RAW_CVE)
    assert result["published_at"].year == 2026
    assert result["last_modified_at"].day == 20


def test_parse_cve_handles_missing_metrics_and_config() -> None:
    raw = {
        "id": "CVE-2026-99999",
        "descriptions": [{"lang": "en", "value": "No metrics yet."}],
        "metrics": {},
        "configurations": [],
    }
    result = parse_cve(raw)
    assert result["cvss_score"] is None
    assert result["cvss_severity"] is None
    assert result["vendor"] is None
    assert result["product"] is None
    assert result["published_at"] is None
