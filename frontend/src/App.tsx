import { useEffect, useRef, useState } from "react";
import { fetchHealth, type CVE, type HealthResponse } from "./lib/api";
import CveDetailDrawer from "./components/CveDetailDrawer";
import CveTable from "./components/CveTable";
import DailyBriefing from "./components/DailyBriefing";
import KpiRow from "./components/KpiRow";
import SectionHeader from "./components/SectionHeader";
import TimelineChart from "./components/TimelineChart";
import TopThreats from "./components/TopThreats";
import TopVendorsChart from "./components/TopVendorsChart";
import VendorMap from "./components/VendorMap";
import { formatRelativeTime, isStale } from "./lib/theme";

type Status = "checking" | "online" | "offline";

export default function App() {
  const [status, setStatus] = useState<Status>("checking");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [selectedCve, setSelectedCve] = useState<CVE | null>(null);
  const [search, setSearch] = useState("");
  const exploreRef = useRef<HTMLElement>(null);

  useEffect(() => {
    let cancelled = false;
    let retryTimer: ReturnType<typeof setInterval> | undefined;

    const checkHealth = () => {
      fetchHealth()
        .then((h) => {
          if (cancelled) return;
          setHealth(h);
          setStatus("online");
          // Recovered — stop polling instead of checking forever.
          if (retryTimer) clearInterval(retryTimer);
        })
        .catch(() => {
          if (!cancelled) setStatus("offline");
        });
    };

    checkHealth();
    // If the backend isn't up yet (or drops mid-session), keep retrying
    // instead of leaving the app permanently stuck on "API unreachable".
    retryTimer = setInterval(checkHealth, 5000);

    return () => {
      cancelled = true;
      if (retryTimer) clearInterval(retryTimer);
    };
  }, []);

  const jumpToResults = () => {
    exploreRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  return (
    <div className="min-h-screen p-6 font-mono lg:p-8">
      <header className="flex flex-wrap items-end justify-between gap-3 border-b border-line/60 pb-4">
        <div>
          <p className="text-xs uppercase tracking-widest text-gray-500">
            National Cyber Threat Intelligence
          </p>
          <h1 className="mt-1 text-2xl font-semibold text-gray-100">Threat Dashboard</h1>
        </div>

        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") jumpToResults();
          }}
          placeholder="Search CVEs by ID or keyword…"
          className="order-last w-full rounded-xl border border-line/60 bg-panel px-3 py-1.5 text-sm text-gray-200 placeholder:text-gray-600 shadow-lg shadow-black/20 transition-all duration-200 focus:border-signal/50 focus:shadow-[0_0_0_3px_rgba(63,182,139,0.15)] focus:outline-none sm:order-none sm:w-72"
        />

        <div className="flex items-center gap-2 text-xs text-gray-500">
          <span
            className={`h-2 w-2 rounded-full ${
              status === "online"
                ? "bg-signal"
                : status === "offline"
                  ? "bg-alert"
                  : "animate-pulse bg-gray-500"
            }`}
          />
          <span>
            {status === "online" && `API online${health ? " · " + health.service : ""}`}
            {status === "offline" && "API unreachable"}
            {status === "checking" && "Checking…"}
          </span>
          {status === "online" && health && (
            <span className={isStale(health.last_ingested_at) ? "text-alert" : "text-gray-500"}>
              ·{" "}
              {health.last_ingested_at
                ? `Data ${formatRelativeTime(health.last_ingested_at)}`
                : "No data ingested yet"}
            </span>
          )}
        </div>
      </header>

      {status === "offline" ? (
        <main className="mt-8 max-w-md">
          <div className="rounded-xl border border-line/60 bg-panel p-5 shadow-lg shadow-black/20">
            <p className="text-sm text-gray-300">The backend isn't reachable.</p>
            <p className="mt-3 text-xs text-gray-500">
              Start it with <code className="text-gray-300">uvicorn app.main:app --reload</code>{" "}
              or <code className="text-gray-300">docker compose up</code>.
            </p>
          </div>
        </main>
      ) : (
        <main className="mt-8 space-y-12">
          <section>
            <DailyBriefing />
          </section>

          <section>
            <SectionHeader
              title="Today"
              description="Highest-risk CVEs right now, and where the vendors behind them are based."
            />
            <div className="grid gap-6 lg:grid-cols-4">
              <div className="lg:col-span-3">
                <TopThreats onSelect={setSelectedCve} />
              </div>
              <div className="lg:col-span-1">
                <KpiRow />
              </div>
            </div>
            <div className="mt-6">
              <VendorMap />
            </div>
          </section>

          <div className="h-px bg-gradient-to-r from-transparent via-line to-transparent" />

          <section>
            <SectionHeader title="Trends" description="How the tracked CVE landscape moves over time." />
            <div className="grid gap-6 lg:grid-cols-2">
              <TimelineChart />
              <TopVendorsChart />
            </div>
          </section>

          <div className="h-px bg-gradient-to-r from-transparent via-line to-transparent" />

          <section ref={exploreRef} className="scroll-mt-6">
            <SectionHeader title="Explore" description="Search, filter, and sort the full tracked dataset." />
            <CveTable onSelect={setSelectedCve} search={search} />
          </section>
        </main>
      )}

      <CveDetailDrawer cve={selectedCve} onClose={() => setSelectedCve(null)} />
    </div>
  );
}
