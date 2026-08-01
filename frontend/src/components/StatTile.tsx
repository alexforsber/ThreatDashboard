import { useEffect, useRef, useState } from "react";

interface StatTileProps {
  label: string;
  value: number;
  accent?: string;
  sublabel?: string;
  format?: (n: number) => string;
}

export default function StatTile({ label, value, accent, sublabel, format }: StatTileProps) {
  const [display, setDisplay] = useState(0);
  const prevValue = useRef(0);

  useEffect(() => {
    const from = prevValue.current;
    const to = value;
    const duration = 600;
    const start = performance.now();
    let frame: number;

    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplay(from + (to - from) * eased);
      if (t < 1) {
        frame = requestAnimationFrame(tick);
      } else {
        prevValue.current = to;
      }
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [value]);

  const formatted = format ? format(display) : Math.round(display).toLocaleString();

  return (
    <div className="group rounded-xl border border-line/60 bg-panel p-5 shadow-lg shadow-black/20 transition-all duration-300 hover:-translate-y-0.5 hover:border-signal/40 hover:shadow-[0_0_28px_-10px_rgba(63,182,139,0.45)]">
      <p className="text-sm uppercase tracking-widest text-gray-500">{label}</p>
      <p className="mt-2 text-4xl font-semibold tabular-nums" style={{ color: accent ?? "#f3f4f6" }}>
        {formatted}
      </p>
      {sublabel && <p className="mt-1 text-xs text-gray-500">{sublabel}</p>}
    </div>
  );
}
