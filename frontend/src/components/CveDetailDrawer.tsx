import type { CVE } from "../lib/api";
import { formatDateTime } from "../lib/theme";
import KevBadge from "./KevBadge";
import RiskMeter from "./RiskMeter";
import SeverityBadge from "./SeverityBadge";

interface CveDetailDrawerProps {
  cve: CVE | null;
  onClose: () => void;
}

export default function CveDetailDrawer({ cve, onClose }: CveDetailDrawerProps) {
  if (!cve) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60" onClick={onClose}>
      <div
        className="h-full w-full max-w-lg overflow-y-auto border-l border-line bg-panel p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between">
          <div>
            <h2 className="font-mono text-lg text-gray-100">{cve.id}</h2>
            <div className="mt-2 flex items-center gap-2">
              <SeverityBadge severity={cve.cvss_severity} />
              <KevBadge active={cve.known_exploited} />
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-gray-300" aria-label="Close">
            ✕
          </button>
        </div>

        <p className="mt-5 text-sm leading-relaxed text-gray-300">
          {cve.description || "No description available."}
        </p>

        <dl className="mt-6 grid grid-cols-2 gap-x-4 gap-y-3 text-sm">
          <div>
            <dt className="text-xs uppercase tracking-widest text-gray-500">Vendor</dt>
            <dd className="mt-0.5 text-gray-200">{cve.vendor ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-widest text-gray-500">Product</dt>
            <dd className="mt-0.5 text-gray-200">{cve.product ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-widest text-gray-500">CVSS score</dt>
            <dd className="mt-0.5 text-gray-200">{cve.cvss_score ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-widest text-gray-500">EPSS score</dt>
            <dd className="mt-0.5 text-gray-200">
              {cve.epss_score !== null ? `${(cve.epss_score * 100).toFixed(1)}%` : "—"}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-widest text-gray-500">Published</dt>
            <dd className="mt-0.5 text-gray-200">{formatDateTime(cve.published_at)}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase tracking-widest text-gray-500">Last modified</dt>
            <dd className="mt-0.5 text-gray-200">{formatDateTime(cve.last_modified_at)}</dd>
          </div>
        </dl>

        <div className="mt-6">
          <p className="text-xs uppercase tracking-widest text-gray-500">Composite risk score</p>
          <div className="mt-2">
            <RiskMeter score={cve.risk_score} />
          </div>
        </div>

        <a
          href={`https://nvd.nist.gov/vuln/detail/${cve.id}`}
          target="_blank"
          rel="noreferrer"
          className="mt-6 inline-block text-xs text-signal hover:underline"
        >
          View on NVD ↗
        </a>
      </div>
    </div>
  );
}
