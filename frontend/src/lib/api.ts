// Central API client. All backend calls go through here so the base
// URL and error handling live in exactly one place.

const BASE = "/api/v1";

export interface HealthResponse {
  status: string;
  service: string;
  time: string;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const resp = await fetch(`${BASE}/health`);
  if (!resp.ok) throw new Error(`Health check failed: ${resp.status}`);
  return resp.json();
}

export interface CVE {
  id: string;
  description: string;
  cvss_score: number | null;
  cvss_severity: string | null;
  epss_score: number | null;
  known_exploited: boolean;
  vendor: string | null;
  product: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  risk_score: number | null;
}

export interface CveListResponse {
  items: CVE[];
  total: number;
  page: number;
  page_size: number;
}

export type SortField = "risk_score" | "cvss_score" | "epss_score" | "last_modified_at";

export interface CveListParams {
  page?: number;
  page_size?: number;
  search?: string;
  vendor?: string;
  severity?: string;
  known_exploited?: boolean;
  sort_by?: SortField;
}

export async function fetchCves(params: CveListParams = {}): Promise<CveListResponse> {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") qs.set(key, String(value));
  }
  const resp = await fetch(`${BASE}/cves?${qs.toString()}`);
  if (!resp.ok) throw new Error(`Failed to fetch CVEs: ${resp.status}`);
  return resp.json();
}

export interface StatsSummary {
  total_cves: number;
  known_exploited_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  avg_risk_score: number;
  added_last_7_days: number;
}

export async function fetchStatsSummary(): Promise<StatsSummary> {
  const resp = await fetch(`${BASE}/stats/summary`);
  if (!resp.ok) throw new Error(`Failed to fetch stats summary: ${resp.status}`);
  return resp.json();
}

export interface TimelinePoint {
  date: string;
  count: number;
}

export async function fetchTimeline(days = 90): Promise<TimelinePoint[]> {
  const resp = await fetch(`${BASE}/stats/timeline?days=${days}`);
  if (!resp.ok) throw new Error(`Failed to fetch timeline: ${resp.status}`);
  const data = await resp.json();
  return data.items;
}

export interface VendorCount {
  vendor: string;
  count: number;
  avg_risk_score: number;
}

export async function fetchTopVendors(limit = 10): Promise<VendorCount[]> {
  const resp = await fetch(`${BASE}/stats/top-vendors?limit=${limit}`);
  if (!resp.ok) throw new Error(`Failed to fetch top vendors: ${resp.status}`);
  const data = await resp.json();
  return data.items;
}

export interface VendorGeoPoint {
  country: string;
  lat: number;
  lon: number;
  cve_count: number;
  avg_risk_score: number;
}

export async function fetchVendorGeo(): Promise<VendorGeoPoint[]> {
  const resp = await fetch(`${BASE}/stats/vendor-geo`);
  if (!resp.ok) throw new Error(`Failed to fetch vendor geo: ${resp.status}`);
  const data = await resp.json();
  return data.items;
}
