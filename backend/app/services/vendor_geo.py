"""Best-effort vendor -> HQ country mapping, for the vendor-origin map view.

This maps a vendor to where the company is headquartered — NOT where an
attack originated or a device was compromised. NVD/CISA KEV/EPSS carry no
geographic or attack-origin data at all, so this is the only honest
geographic signal available: "which countries do the vendors of CVEs we
track call home."

Manually curated, covers the vendors most common in NVD/KEV data. A
vendor string we don't recognize is simply excluded from the map (not
guessed at).
"""

from __future__ import annotations

VENDOR_COUNTRY: dict[str, str] = {
    # United States
    "microsoft": "United States",
    "cisco": "United States",
    "google": "United States",
    "apple": "United States",
    "adobe": "United States",
    "oracle": "United States",
    "ibm": "United States",
    "vmware": "United States",
    "dell": "United States",
    "hp": "United States",
    "hewlett packard enterprise": "United States",
    "intel": "United States",
    "qualcomm": "United States",
    "amazon": "United States",
    "amazon.com": "United States",
    "meta": "United States",
    "facebook": "United States",
    "zoom": "United States",
    "atlassian": "United States",
    "citrix": "United States",
    "f5": "United States",
    "f5 networks": "United States",
    "palo alto networks": "United States",
    "fortinet": "United States",
    "juniper networks": "United States",
    "juniper": "United States",
    "broadcom": "United States",
    "symantec": "United States",
    "mcafee": "United States",
    "solarwinds": "United States",
    "progress software": "United States",
    "progress": "United States",
    "ivanti": "United States",
    "salesforce": "United States",
    "github": "United States",
    "gitlab": "United States",
    "docker": "United States",
    "redhat": "United States",
    "red hat": "United States",
    "netapp": "United States",
    "western digital": "United States",
    "motorola": "United States",
    "moxa": "United States",
    "rockwell automation": "United States",
    "honeywell": "United States",
    "johnson controls": "United States",
    "rapid7": "United States",
    "tenable": "United States",
    "splunk": "United States",
    "autodesk": "United States",
    "wordpress": "United States",
    "automattic": "United States",
    "apache": "United States",
    # Germany
    "sap": "Germany",
    "siemens": "Germany",
    "software ag": "Germany",
    "teamviewer": "Germany",
    "1&1": "Germany",
    # France
    "schneider electric": "France",
    "atos": "France",
    "dassault systemes": "France",
    "thales": "France",
    # Netherlands
    "philips": "Netherlands",
    "nxp": "Netherlands",
    "nxp semiconductors": "Netherlands",
    # China
    "huawei": "China",
    "tp-link": "China",
    "zte": "China",
    "lenovo": "China",
    "xiaomi": "China",
    "hikvision": "China",
    "dahua": "China",
    "tencent": "China",
    "alibaba": "China",
    # South Korea
    "samsung": "South Korea",
    "lg": "South Korea",
    "lg electronics": "South Korea",
    # Japan
    "sony": "Japan",
    "fujitsu": "Japan",
    "hitachi": "Japan",
    "toshiba": "Japan",
    "nec": "Japan",
    "trend micro": "Japan",
    "canon": "Japan",
    "panasonic": "Japan",
    "mitsubishi electric": "Japan",
    # Israel
    "check point": "Israel",
    "check point software technologies": "Israel",
    "checkpoint": "Israel",
    "nice": "Israel",
    "cellebrite": "Israel",
    "cybereason": "Israel",
    "wix": "Israel",
    # Finland
    "nokia": "Finland",
    "f-secure": "Finland",
    # Sweden
    "ericsson": "Sweden",
    "axis communications": "Sweden",
    # Russia
    "kaspersky": "Russia",
    "kaspersky lab": "Russia",
    "1c": "Russia",
    # Taiwan
    "d-link": "Taiwan",
    "asus": "Taiwan",
    "asustek": "Taiwan",
    "acer": "Taiwan",
    "zyxel": "Taiwan",
    "mediatek": "Taiwan",
    "realtek": "Taiwan",
    "synology": "Taiwan",
    "qnap": "Taiwan",
    "htc": "Taiwan",
    # United Kingdom
    "sophos": "United Kingdom",
    "arm": "United Kingdom",
    "sage": "United Kingdom",
    "bt": "United Kingdom",
    # India
    "tcs": "India",
    "infosys": "India",
    "wipro": "India",
    "zoho": "India",
    # Canada
    "opentext": "Canada",
    "blackberry": "Canada",
    "shopify": "Canada",
    "nortel": "Canada",
}

COUNTRY_COORDS: dict[str, tuple[float, float]] = {
    "United States": (39.8, -98.6),
    "Germany": (51.2, 10.4),
    "France": (46.6, 2.2),
    "Netherlands": (52.1, 5.3),
    "China": (35.9, 104.2),
    "South Korea": (35.9, 127.8),
    "Japan": (36.2, 138.3),
    "Israel": (31.0, 34.8),
    "Finland": (61.9, 25.7),
    "Sweden": (60.1, 18.6),
    "Russia": (61.5, 105.3),
    "Taiwan": (23.7, 121.0),
    "United Kingdom": (55.4, -3.4),
    "India": (20.6, 78.9),
    "Canada": (56.1, -106.3),
}


def lookup_country(vendor: str | None) -> str | None:
    if not vendor:
        return None
    return VENDOR_COUNTRY.get(vendor.strip().lower())
