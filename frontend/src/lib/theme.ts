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

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function formatDateTime(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString();
}
