import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fetchTopVendors, type VendorCount } from "../lib/api";
import { SEQUENTIAL_BLUE } from "../lib/theme";

interface ChartTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: VendorCount }>;
}

function ChartTooltip({ active, payload }: ChartTooltipProps) {
  if (!active || !payload?.length) return null;
  const item = payload[0].payload;
  return (
    <div className="rounded-lg border border-line/60 bg-panel px-3 py-2 text-xs shadow-xl shadow-black/40">
      <p className="font-medium text-gray-100">{item.vendor}</p>
      <p className="mt-1 text-gray-400">
        {item.count} CVEs · avg risk {item.avg_risk_score.toFixed(0)}
      </p>
    </div>
  );
}

export default function TopVendorsChart() {
  const [data, setData] = useState<VendorCount[] | null>(null);

  useEffect(() => {
    fetchTopVendors(8)
      .then(setData)
      .catch(() => setData([]));
  }, []);

  return (
    <div className="rounded-xl border border-line/60 bg-panel p-4 shadow-lg shadow-black/20">
      <p className="text-xs uppercase tracking-widest text-gray-500">Top Vendors by Tracked CVEs</p>
      <div className="mt-3 h-56">
        {!data ? (
          <div className="h-full w-full animate-pulse rounded bg-line/30" />
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={data}
              layout="vertical"
              margin={{ top: 4, right: 16, left: 0, bottom: 0 }}
              barCategoryGap={8}
            >
              <CartesianGrid stroke="#232a33" horizontal={false} />
              <XAxis
                type="number"
                allowDecimals={false}
                tick={{ fill: "#6b7280", fontSize: 11 }}
                axisLine={{ stroke: "#232a33" }}
                tickLine={false}
              />
              <YAxis
                type="category"
                dataKey="vendor"
                tick={{ fill: "#9ca3af", fontSize: 11 }}
                axisLine={false}
                tickLine={false}
                width={90}
              />
              <Tooltip content={<ChartTooltip />} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
              <Bar dataKey="count" fill={SEQUENTIAL_BLUE} radius={[0, 4, 4, 0]} maxBarSize={18} />
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}
