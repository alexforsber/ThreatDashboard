// Central API client. All backend calls go through here so the base
// URL and error handling live in exactly one place.

const BASE = "/api/v1";

export interface HealthResponse {
  status: string;
  service: string;
  time: string;
  last_ingested_at: string | null;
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

function toQueryString(params: object): string {
  const qs = new URLSearchParams();
  const entries = Object.entries(params) as [string, string | number | boolean | undefined][];
  for (const [key, value] of entries) {
    if (value !== undefined && value !== "") qs.set(key, String(value));
  }
  return qs.toString();
}

export async function fetchCves(params: CveListParams = {}): Promise<CveListResponse> {
  const resp = await fetch(`${BASE}/cves?${toQueryString(params)}`);
  if (!resp.ok) throw new Error(`Failed to fetch CVEs: ${resp.status}`);
  return resp.json();
}

// Same filters as fetchCves, minus pagination — the backend returns every
// matching row (capped) as a CSV download rather than a page at a time.
export type CveExportParams = Omit<CveListParams, "page" | "page_size">;

export function cveExportUrl(params: CveExportParams = {}): string {
  return `${BASE}/cves/export?${toQueryString(params)}`;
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

export interface TopThreatRef {
  id: string;
  vendor: string | null;
  product: string | null;
  risk_score: number | null;
  cvss_severity: string | null;
}

export interface DailyReport {
  report_date: string;
  summary: string;
  generated_at: string;
  is_ai_generated: boolean;
  total_cves: number;
  critical_count: number;
  known_exploited_count: number;
  top_threats: TopThreatRef[];
}

// Returns null (rather than throwing) when no report has been generated
// yet, so the UI can show a "generate now" prompt instead of an error.
export async function fetchLatestReport(): Promise<DailyReport | null> {
  const resp = await fetch(`${BASE}/reports/latest`);
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Failed to fetch latest report: ${resp.status}`);
  return resp.json();
}

export async function generateReport(): Promise<DailyReport> {
  const resp = await fetch(`${BASE}/admin/reports/generate`, { method: "POST" });
  if (!resp.ok) throw new Error(`Failed to generate report: ${resp.status}`);
  return resp.json();
}

export function reportMarkdownUrl(reportDate: string): string {
  return `${BASE}/reports/${reportDate}/markdown`;
}
