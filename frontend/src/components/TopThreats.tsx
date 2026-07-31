import { useEffect, useState } from "react";
import { fetchCves, type CVE } from "../lib/api";
import KevBadge from "./KevBadge";
import RiskMeter from "./RiskMeter";
import SeverityBadge from "./SeverityBadge";

interface TopThreatsProps {
  onSelect: (cve: CVE) => void;
}

export default function TopThreats({ onSelect }: TopThreatsProps) {
  const [items, setItems] = useState<CVE[] | null>(null);

  useEffect(() => {
    fetchCves({ page_size: 10, sort_by: "risk_score" })
      .then((res) => setItems(res.items))
      .catch(() => setItems([]));
  }, []);

  return (
    <div className="rounded border border-line bg-panel">
      <div className="border-b border-line px-4 py-3">
        <p className="text-xs uppercase tracking-widest text-gray-500">Top Threats Today</p>
        <p className="mt-0.5 text-sm text-gray-400">Ranked by composite risk score</p>
      </div>
      <ul className="divide-y divide-line">
        {items === null &&
          Array.from({ length: 5 }).map((_, i) => (
            <li key={i} className="h-14 animate-pulse px-4 py-3" />
          ))}
        {items?.length === 0 && (
          <li className="px-4 py-6 text-center text-sm text-gray-500">No CVEs tracked yet.</li>
        )}
        {items?.map((cve) => (
          <li key={cve.id}>
            <button
              onClick={() => onSelect(cve)}
              className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-surface/60"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm text-gray-100">{cve.id}</span>
                  <SeverityBadge severity={cve.cvss_severity} />
                  <KevBadge active={cve.known_exploited} />
                </div>
                <p className="mt-1 truncate text-xs text-gray-500">
                  {cve.vendor
                    ? `${cve.vendor}${cve.product ? " · " + cve.product : ""}`
                    : cve.description}
                </p>
              </div>
              <RiskMeter score={cve.risk_score} />
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
