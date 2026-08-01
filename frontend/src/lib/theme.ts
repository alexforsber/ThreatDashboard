// Chart/status color tokens, chosen per the data-viz method: sequential
// magnitude gets one hue, status gets a fixed reserved quartet, and status
// colors are never used alone — always paired with an icon or text label
// (they don't clear the full CVD-adjacent gate on our dark surface, which
// is expected of status palettes; label-pairing is the documented mitigation).

export const STATUS_COLORS = {
  good: "#0ca30c",
  warning: "#fab219",
  serious: "#ec835a",
  critical: "#d03b3b",
} as const;

export type StatusTier = keyof typeof STATUS_COLORS;

// Single hue for magnitude (bars, lines) — matches the app's existing accents.
export const SEQUENTIAL_BLUE = "#3987e5";

export function severityColor(severity: string | null): string {
  switch (severity) {
    case "LOW":
      return STATUS_COLORS.good;
    case "MEDIUM":
      return STATUS_COLORS.warning;
    case "HIGH":
      return STATUS_COLORS.serious;
    case "CRITICAL":
      return STATUS_COLORS.critical;
    default:
      return "#6b7280";
  }
}

export function riskTier(score: number | null): StatusTier {
  if (score === null) return "good";
  if (score >= 75) return "critical";
  if (score >= 50) return "serious";
  if (score >= 25) return "warning";
  return "good";
}

export function riskColor(score: number | null): string {
  return STATUS_COLORS[riskTier(score)];
}

// Every timestamp the API sends is UTC by construction (parsed from NVD/
// CISA/EPSS feeds, or set via datetime.now(UTC) on the backend) — but our
// database columns are TIMESTAMP WITHOUT TIME ZONE, so the JSON we receive
// has no "Z" or offset suffix (e.g. "2026-08-01T14:21:52"). `new Date(...)`
// on a bare string like that is parsed as the *browser's local* time, not
// UTC, silently shifting every displayed timestamp by the viewer's UTC
// offset. Force UTC parsing explicitly instead of trusting the (missing)
// timezone marker on the string.
function parseUtc(iso: string): Date {
  const hasTzMarker = /Z$|[+-]\d{2}:\d{2}$/.test(iso);
  return new Date(hasTzMarker ? iso : `${iso}Z`);
}

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  return parseUtc(iso).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function formatDateTime(iso: string | null): string {
  if (!iso) return "—";
  return parseUtc(iso).toLocaleString();
}

// Ingestion runs every 6h; anything older than 2x that interval means a
// cycle was likely missed or the pipeline is stuck, worth flagging.
export function isStale(iso: string | null, thresholdHours = 12): boolean {
  if (!iso) return true;
  const diffMs = Date.now() - parseUtc(iso).getTime();
  return diffMs > thresholdHours * 60 * 60 * 1000;
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return "never";
  const diffMs = Date.now() - parseUtc(iso).getTime();
  const minutes = Math.floor(diffMs / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}
