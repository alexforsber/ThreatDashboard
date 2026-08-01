import { useEffect, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fetchTimeline, type TimelinePoint } from "../lib/api";
import { SEQUENTIAL_BLUE } from "../lib/theme";

const RANGE_OPTIONS = [30, 90, 180];

interface ChartTooltipProps {
  active?: boolean;
  payload?: Array<{ value: number }>;
  label?: string;
}

function ChartTooltip({ active, payload, label }: ChartTooltipProps) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-line/60 bg-panel px-3 py-2 text-xs shadow-xl shadow-black/40">
      <p className="text-gray-500">{label}</p>
      <p className="mt-1 font-medium text-gray-100">{payload[0].value} CVEs published</p>
    </div>
  );
}

export default function TimelineChart() {
  const [days, setDays] = useState(90);
  const [data, setData] = useState<TimelinePoint[] | null>(null);

  useEffect(() => {
    // Guard against rapidly switching ranges resolving out of order.
    let cancelled = false;
    setData(null);
    fetchTimeline(days)
      .then((points) => {
        if (!cancelled) setData(points);
      })
      .catch(() => {
        if (!cancelled) setData([]);
      });
    return () => {
      cancelled = true;
    };
  }, [days]);

  return (
    <div className="rounded-xl border border-line/60 bg-panel p-4 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between">
        <p className="text-xs uppercase tracking-widest text-gray-500">CVEs Published Over Time</p>
        <select
          value={days}
          onChange={(e) => setDays(Number(e.target.value))}
          className="rounded-lg border border-line/60 bg-surface px-2 py-1 text-xs text-gray-300 transition-colors duration-150 focus:outline-none focus:ring-1 focus:ring-signal"
        >
          {RANGE_OPTIONS.map((d) => (
            <option key={d} value={d}>
              Last {d}d
            </option>
          ))}
        </select>
      </div>

      <div className="mt-3 h-56">
        {!data ? (
          <div className="h-full w-full animate-pulse rounded bg-line/30" />
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
              <CartesianGrid stroke="#232a33" vertical={false} />
              <XAxis
                dataKey="date"
                tick={{ fill: "#6b7280", fontSize: 11 }}
                axisLine={{ stroke: "#232a33" }}
                tickLine={false}
                minTickGap={40}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fill: "#6b7280", fontSize: 11 }}
                axisLine={false}
                tickLine={false}
                width={32}
              />
              <Tooltip content={<ChartTooltip />} cursor={{ stroke: "#232a33" }} />
              <Area
                type="monotone"
                dataKey="count"
                stroke={SEQUENTIAL_BLUE}
                strokeWidth={2}
                fill={SEQUENTIAL_BLUE}
                fillOpacity={0.1}
                dot={false}
                activeDot={{ r: 4, fill: SEQUENTIAL_BLUE, stroke: "#161b22", strokeWidth: 2 }}
              />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}
