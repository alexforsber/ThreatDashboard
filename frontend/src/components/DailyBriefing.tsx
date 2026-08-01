import { useEffect, useState } from "react";
import {
  fetchLatestReport,
  generateReport,
  reportMarkdownUrl,
  type DailyReport,
} from "../lib/api";
import { formatDateTime } from "../lib/theme";

export default function DailyBriefing() {
  const [report, setReport] = useState<DailyReport | null | undefined>(undefined);
  const [error, setError] = useState(false);
  const [generating, setGenerating] = useState(false);

  useEffect(() => {
    fetchLatestReport()
      .then(setReport)
      .catch(() => setError(true));
  }, []);

  const handleGenerate = () => {
    setGenerating(true);
    generateReport()
      .then((r) => {
        setReport(r);
        setError(false);
      })
      .catch(() => setError(true))
      .finally(() => setGenerating(false));
  };

  if (error) {
    return (
      <div className="rounded-xl border border-line/60 bg-panel p-5 text-sm text-gray-500 shadow-lg shadow-black/20">
        Couldn't load the daily briefing.
      </div>
    );
  }

  if (report === undefined) {
    return <div className="h-40 animate-pulse rounded-xl border border-line/60 bg-panel" />;
  }

  if (report === null) {
    return (
      <div className="rounded-xl border border-line/60 bg-panel p-5 shadow-lg shadow-black/20">
        <p className="text-xs uppercase tracking-widest text-gray-500">Daily Briefing</p>
        <p className="mt-2 text-sm text-gray-400">
          No briefing has been generated yet — the first one is built automatically on the next
          ingestion run, or generate one now.
        </p>
        <button
          onClick={handleGenerate}
          disabled={generating}
          className="mt-4 rounded-lg border border-signal/40 bg-signal/10 px-3 py-1.5 text-xs font-medium text-signal transition-colors duration-150 hover:bg-signal/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {generating ? "Generating…" : "Generate briefing"}
        </button>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-line/60 bg-panel shadow-lg shadow-black/20">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line/60 px-5 py-3">
        <div>
          <p className="text-xs uppercase tracking-widest text-gray-500">Daily Briefing</p>
          <p className="mt-0.5 text-xs text-gray-600">
            {report.report_date} · {formatDateTime(report.generated_at)} ·{" "}
            {report.is_ai_generated ? "AI-generated" : "auto-generated"}
          </p>
        </div>
        <a
          href={reportMarkdownUrl(report.report_date)}
          download
          className="rounded-lg border border-line/60 px-3 py-1.5 text-xs font-medium text-gray-300 transition-colors duration-150 hover:border-signal/50 hover:text-signal"
        >
          Download Markdown
        </a>
      </div>

      <div className="px-5 py-4">
        <p className="text-sm leading-relaxed text-gray-200">{report.summary}</p>

        <div className="mt-4 flex flex-wrap gap-4 text-xs text-gray-500">
          <span>
            <span className="font-semibold text-gray-200">{report.total_cves}</span> tracked
          </span>
          <span>
            <span className="font-semibold text-alert">{report.critical_count}</span> critical
          </span>
          <span>
            <span className="font-semibold text-alert">{report.known_exploited_count}</span>{" "}
            KEV-listed
          </span>
        </div>
      </div>
    </div>
  );
}
