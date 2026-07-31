import { severityColor } from "../lib/theme";

export default function SeverityBadge({ severity }: { severity: string | null }) {
  if (!severity) return <span className="text-xs text-gray-600">—</span>;
  const color = severityColor(severity);
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap"
      style={{ color, backgroundColor: `${color}1a`, border: `1px solid ${color}4d` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: color }} />
      {severity}
    </span>
  );
}
