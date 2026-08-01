import { useEffect, useState } from "react";
import { cveExportUrl, fetchCves, type CVE, type SortField } from "../lib/api";
import { formatDate } from "../lib/theme";
import KevBadge from "./KevBadge";
import RiskMeter from "./RiskMeter";
import SeverityBadge from "./SeverityBadge";

const PAGE_SIZE = 20;
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const SORT_OPTIONS: { value: SortField; label: string }[] = [
  { value: "risk_score", label: "Risk score" },
  { value: "cvss_score", label: "CVSS score" },
  { value: "epss_score", label: "EPSS score" },
  { value: "last_modified_at", label: "Last modified" },
];

interface CveTableProps {
  onSelect: (cve: CVE) => void;
  search: string;
}

export default function CveTable({ onSelect, search }: CveTableProps) {
  const [debouncedSearch, setDebouncedSearch] = useState(search);
  const [vendor, setVendor] = useState("");
  const [severity, setSeverity] = useState("");
  const [knownExploitedOnly, setKnownExploitedOnly] = useState(false);
  const [sortBy, setSortBy] = useState<SortField>("risk_score");
  const [page, setPage] = useState(1);

  const [items, setItems] = useState<CVE[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 350);
    return () => clearTimeout(t);
  }, [search]);

  useEffect(() => {
    setPage(1);
  }, [debouncedSearch, vendor, severity, knownExploitedOnly, sortBy]);

  useEffect(() => {
    // Filters/pagination aren't debounced (only search is), so rapid
    // changes — clicking Next twice, toggling KEV then severity — can have
    // multiple requests in flight at once. Without this guard, a slower
    // earlier response can resolve after a newer one and overwrite the
    // table with stale results.
    let cancelled = false;
    setLoading(true);
    fetchCves({
      page,
      page_size: PAGE_SIZE,
      search: debouncedSearch || undefined,
      vendor: vendor || undefined,
      severity: severity || undefined,
      known_exploited: knownExploitedOnly ? true : undefined,
      sort_by: sortBy,
    })
      .then((res) => {
        if (cancelled) return;
        setItems(res.items);
        setTotal(res.total);
      })
      .catch(() => {
        if (cancelled) return;
        setItems([]);
        setTotal(0);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [page, debouncedSearch, vendor, severity, knownExploitedOnly, sortBy]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="rounded-xl border border-line/60 bg-panel shadow-lg shadow-black/20">
      <div className="border-b border-line/60 px-4 py-3">
        <p className="text-xs uppercase tracking-widest text-gray-500">All Tracked CVEs</p>
        <p className="mt-0.5 text-sm text-gray-400">
          {total.toLocaleString()} in the current filter
          {search && (
            <>
              {" "}
              for <span className="text-gray-200">"{search}"</span>
            </>
          )}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-b border-line/60 px-4 py-3">
        <input
          value={vendor}
          onChange={(e) => setVendor(e.target.value)}
          placeholder="Vendor…"
          className="w-36 rounded-lg border border-line/60 bg-surface px-3 py-1.5 text-sm text-gray-200 placeholder:text-gray-600 transition-colors duration-150 focus:outline-none focus:ring-1 focus:ring-signal"
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-lg border border-line/60 bg-surface px-2 py-1.5 text-sm text-gray-200 transition-colors duration-150 focus:outline-none focus:ring-1 focus:ring-signal"
        >
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-1.5 text-sm text-gray-400">
          <input
            type="checkbox"
            checked={knownExploitedOnly}
            onChange={(e) => setKnownExploitedOnly(e.target.checked)}
            className="rounded border-line/60 bg-surface accent-alert"
          />
          KEV only
        </label>
        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as SortField)}
          className="rounded-lg border border-line/60 bg-surface px-2 py-1.5 text-sm text-gray-200 transition-colors duration-150 focus:outline-none focus:ring-1 focus:ring-signal"
        >
          {SORT_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              Sort: {opt.label}
            </option>
          ))}
        </select>
        <a
          href={cveExportUrl({
            search: debouncedSearch || undefined,
            vendor: vendor || undefined,
            severity: severity || undefined,
            known_exploited: knownExploitedOnly ? true : undefined,
            sort_by: sortBy,
          })}
          download
          className="ml-auto rounded-lg border border-line/60 px-3 py-1.5 text-xs font-medium text-gray-300 transition-colors duration-150 hover:border-signal/50 hover:text-signal"
        >
          Export CSV
        </a>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-line/60 text-xs uppercase tracking-wide text-gray-500">
              <th className="px-4 py-2 font-medium">CVE</th>
              <th className="px-4 py-2 font-medium">Severity</th>
              <th className="px-4 py-2 font-medium">Vendor / Product</th>
              <th className="px-4 py-2 font-medium">KEV</th>
              <th className="px-4 py-2 font-medium">Risk</th>
              <th className="px-4 py-2 font-medium">Published</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {loading &&
              Array.from({ length: 8 }).map((_, i) => (
                <tr key={i}>
                  <td colSpan={6} className="px-4 py-3">
                    <div className="h-4 w-full animate-pulse rounded bg-line/60" />
                  </td>
                </tr>
              ))}
            {!loading && items.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-gray-500">
                  No CVEs match these filters.
                </td>
              </tr>
            )}
            {!loading &&
              items.map((cve) => (
                <tr
                  key={cve.id}
                  onClick={() => onSelect(cve)}
                  className="cursor-pointer border-l-2 border-l-transparent transition-all duration-150 hover:border-l-signal hover:bg-surface/60"
                >
                  <td className="px-4 py-2.5 font-mono text-gray-100">{cve.id}</td>
                  <td className="px-4 py-2.5">
                    <SeverityBadge severity={cve.cvss_severity} />
                  </td>
                  <td className="px-4 py-2.5 text-gray-400">
                    {cve.vendor ?? "—"}
                    {cve.product ? ` · ${cve.product}` : ""}
                  </td>
                  <td className="px-4 py-2.5">
                    <KevBadge active={cve.known_exploited} />
                  </td>
                  <td className="px-4 py-2.5">
                    <RiskMeter score={cve.risk_score} />
                  </td>
                  <td className="px-4 py-2.5 text-gray-500">{formatDate(cve.published_at)}</td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between border-t border-line/60 px-4 py-3 text-sm text-gray-500">
        <span>{total.toLocaleString()} CVEs</span>
        <div className="flex items-center gap-3">
          <button
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            disabled={page <= 1}
            className="rounded-lg border border-line/60 px-2 py-1 text-xs transition-colors duration-150 hover:border-signal/50 hover:text-gray-100 disabled:opacity-30 disabled:hover:border-line/60 disabled:hover:text-gray-500"
          >
            Prev
          </button>
          <span>
            Page {page} of {totalPages}
          </span>
          <button
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            disabled={page >= totalPages}
            className="rounded-lg border border-line/60 px-2 py-1 text-xs transition-colors duration-150 hover:border-signal/50 hover:text-gray-100 disabled:opacity-30 disabled:hover:border-line/60 disabled:hover:text-gray-500"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
