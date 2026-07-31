import { useEffect, useState } from "react";
import { fetchHealth, type CVE, type HealthResponse } from "./lib/api";
import CveDetailDrawer from "./components/CveDetailDrawer";
import CveTable from "./components/CveTable";
import KpiRow from "./components/KpiRow";
import TimelineChart from "./components/TimelineChart";
import TopThreats from "./components/TopThreats";
import TopVendorsChart from "./components/TopVendorsChart";
import VendorMap from "./components/VendorMap";

type Status = "checking" | "online" | "offline";

export default function App() {
  const [status, setStatus] = useState<Status>("checking");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [selectedCve, setSelectedCve] = useState<CVE | null>(null);

  useEffect(() => {
    fetchHealth()
      .then((h) => {
        setHealth(h);
        setStatus("online");
      })
      .catch(() => setStatus("offline"));
  }, []);

  return (
    <div className="min-h-screen p-6 font-mono lg:p-8">
      <header className="flex flex-wrap items-end justify-between gap-3 border-b border-line pb-4">
        <div>
          <p className="text-xs uppercase tracking-widest text-gray-500">
            National Cyber Threat Intelligence
          </p>
          <h1 className="mt-1 text-2xl font-semibold text-gray-100">Threat Dashboard</h1>
        </div>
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
          {status === "online" && `API online${health ? " · " + health.service : ""}`}
          {status === "offline" && "API unreachable"}
          {status === "checking" && "Checking…"}
        </div>
      </header>

      {status === "offline" ? (
        <main className="mt-8 max-w-md">
          <div className="rounded border border-line bg-panel p-5">
            <p className="text-sm text-gray-300">The backend isn't reachable.</p>
            <p className="mt-3 text-xs text-gray-500">
              Start it with <code className="text-gray-300">uvicorn app.main:app --reload</code>{" "}
              or <code className="text-gray-300">docker compose up</code>.
            </p>
          </div>
        </main>
      ) : (
        <main className="mt-6 space-y-6">
          <KpiRow />

          <div className="grid gap-6 lg:grid-cols-5">
            <div className="lg:col-span-2">
              <TopThreats onSelect={setSelectedCve} />
            </div>
            <div className="lg:col-span-3">
              <VendorMap />
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <TimelineChart />
            <TopVendorsChart />
          </div>

          <CveTable onSelect={setSelectedCve} />
        </main>
      )}

      <CveDetailDrawer cve={selectedCve} onClose={() => setSelectedCve(null)} />
    </div>
  );
}
