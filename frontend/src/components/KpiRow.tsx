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
      <div className="rounded border border-line bg-panel p-4 text-sm text-gray-500">
        Couldn't load summary stats.
      </div>
    );
  }

  if (!stats) {
    return (
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {Array.from({ length: 6 }).map((_, i) => (
          <div key={i} className="h-24 animate-pulse rounded border border-line bg-panel" />
        ))}
      </div>
    );
  }

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
      <StatTile label="Tracked CVEs" value={stats.total_cves.toLocaleString()} />
      <StatTile
        label="Known Exploited"
        value={stats.known_exploited_count.toLocaleString()}
        accent={STATUS_COLORS.critical}
        sublabel="CISA KEV"
      />
      <StatTile
        label="Critical"
        value={stats.critical_count.toLocaleString()}
        accent={STATUS_COLORS.critical}
      />
      <StatTile
        label="High"
        value={stats.high_count.toLocaleString()}
        accent={STATUS_COLORS.serious}
      />
      <StatTile label="Avg Risk Score" value={stats.avg_risk_score.toFixed(1)} />
      <StatTile label="Added (7d)" value={stats.added_last_7_days.toLocaleString()} />
    </div>
  );
}
