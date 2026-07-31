import { riskColor } from "../lib/theme";

export default function RiskMeter({ score }: { score: number | null }) {
  const value = score ?? 0;
  const color = riskColor(score);
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-line">
        <div
          className="h-full rounded-full"
          style={{ width: `${Math.max(0, Math.min(100, value))}%`, backgroundColor: color }}
        />
      </div>
      <span className="w-8 text-right text-xs tabular-nums text-gray-400">
        {score !== null ? score.toFixed(0) : "—"}
      </span>
    </div>
  );
}
