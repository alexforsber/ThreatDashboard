import { useEffect, useState } from "react";
import { fetchStatsSummary, type StatsSummary } from "../lib/api";
import { STATUS_COLORS } from "../lib/theme";
import StatTile from "./StatTile";

export default function KpiRow() {
  const [stats, setStats] = useState<StatsSummary | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    fetchStatsSummary()
      .then(setStats)
      .catch(() => setError(true));
  }, []);

  if (error) {
    return (
      <div className="rounded-xl border border-line/60 bg-panel p-4 text-sm text-gray-500 shadow-lg shadow-black/20">
        Couldn't load summary stats.
      </div>
    );
  }

  if (!stats) {
    return (
      <div className="flex flex-col gap-3">
        {Array.from({ length: 6 }).map((_, i) => (
          <div key={i} className="h-28 animate-pulse rounded-xl border border-line/60 bg-panel" />
        ))}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <StatTile label="Tracked CVEs" value={stats.total_cves} />
      <StatTile
        label="Known Exploited"
        value={stats.known_exploited_count}
        accent={STATUS_COLORS.critical}
        sublabel="CISA KEV"
      />
      <StatTile
        label="Critical"
        value={stats.critical_count}
        accent={STATUS_COLORS.critical}
      />
      <StatTile label="High" value={stats.high_count} accent={STATUS_COLORS.serious} />
      <StatTile
        label="Avg Risk Score"
        value={stats.avg_risk_score}
        format={(n) => n.toFixed(1)}
      />
      <StatTile label="Added (7d)" value={stats.added_last_7_days} />
    </div>
  );
}
