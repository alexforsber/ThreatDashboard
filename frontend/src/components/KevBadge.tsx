export default function KevBadge({ active }: { active: boolean }) {
  if (!active) return <span className="text-xs text-gray-600">—</span>;
  return (
    <span className="inline-flex items-center gap-1 rounded border border-alert/40 bg-alert/10 px-2 py-0.5 text-xs font-medium whitespace-nowrap text-alert">
      ⚠ KEV
    </span>
  );
}
