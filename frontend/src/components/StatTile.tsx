interface StatTileProps {
  label: string;
  value: string | number;
  accent?: string;
  sublabel?: string;
}

export default function StatTile({ label, value, accent, sublabel }: StatTileProps) {
  return (
    <div className="rounded border border-line bg-panel p-4">
      <p className="text-xs uppercase tracking-widest text-gray-500">{label}</p>
      <p className="mt-2 text-3xl font-semibold tabular-nums" style={{ color: accent ?? "#f3f4f6" }}>
        {value}
      </p>
      {sublabel && <p className="mt-1 text-xs text-gray-500">{sublabel}</p>}
    </div>
  );
}
