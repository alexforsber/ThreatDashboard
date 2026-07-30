import { useEffect, useState } from "react";
import { fetchHealth, HealthResponse } from "./lib/api";

type Status = "checking" | "online" | "offline";

export default function App() {
  const [status, setStatus] = useState<Status>("checking");
  const [health, setHealth] = useState<HealthResponse | null>(null);

  useEffect(() => {
    fetchHealth()
      .then((h) => {
        setHealth(h);
        setStatus("online");
      })
      .catch(() => setStatus("offline"));
  }, []);

  return (
    <div className="min-h-screen p-8 font-mono">
      <header className="border-b border-line pb-4">
        <p className="text-xs uppercase tracking-widest text-gray-500">
          National Cyber Threat Intelligence
        </p>
        <h1 className="mt-1 text-2xl font-semibold text-gray-100">
          Threat Dashboard
        </h1>
      </header>

      <main className="mt-8 max-w-md">
        <div className="rounded border border-line bg-panel p-5">
          <p className="text-xs uppercase tracking-widest text-gray-500">
            System status
          </p>
          <div className="mt-3 flex items-center gap-3">
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                status === "online"
                  ? "bg-signal"
                  : status === "offline"
                    ? "bg-alert"
                    : "bg-gray-500 animate-pulse"
              }`}
            />
            <span className="text-lg">
              {status === "online" && "API online"}
              {status === "offline" && "API unreachable"}
              {status === "checking" && "Checking…"}
            </span>
          </div>
          {health && (
            <p className="mt-3 text-xs text-gray-500">
              {health.service} · {new Date(health.time).toLocaleString()}
            </p>
          )}
          {status === "offline" && (
            <p className="mt-3 text-xs text-gray-500">
              Start the backend with{" "}
              <code className="text-gray-300">uvicorn app.main:app --reload</code>{" "}
              or <code className="text-gray-300">docker compose up</code>.
            </p>
          )}
        </div>
      </main>
    </div>
  );
}
