import { useId } from "react";
import * as d3 from "d3";
import { motion } from "framer-motion";

export function scoreColor(score: number): string {
  if (score >= 85) return "#00FF9C";
  if (score >= 70) return "#FFC93C";
  if (score >= 50) return "#FF8A3D";
  return "#FF3B4E";
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#FF3B4E",
  high: "#FF8A3D",
  medium: "#FFC93C",
  low: "#00D68F",
  info: "#38BDF8",
  unknown: "#64748B",
};

export function severityColor(name: string): string {
  return SEVERITY_COLORS[name] ?? SEVERITY_COLORS.unknown;
}

export function DonutChart({
  data,
  size = 168,
  thickness = 22,
  centerLabel,
  centerValue,
}: {
  data: Array<{ label: string; value: number; color?: string }>;
  size?: number;
  thickness?: number;
  centerLabel?: string;
  centerValue?: string | number;
}) {
  const total = data.reduce((sum, d) => sum + d.value, 0);
  const radius = (size - thickness) / 2;
  const inner = radius - thickness / 2;
  const outer = radius + thickness / 2;
  const arcs = d3.pie<{ label: string; value: number; color?: string }>().value((d) => d.value).sort(null)(total > 0 ? data : [{ label: "none", value: 1 }]);
  const arc = d3.arc<d3.PieArcDatum<{ label: string; value: number; color?: string }>>().innerRadius(inner).outerRadius(outer);

  return (
    <div className="relative inline-flex items-center justify-center" role="img" aria-label={data.map((d) => `${d.label}: ${d.value}`).join(", ") || "No data"}>
      <svg width={size} height={size}>
        <g transform={`translate(${size / 2},${size / 2})`}>
          {arcs.map((a, index) => (
            <motion.path
              key={a.data.label}
              d={arc(a) ?? ""}
              fill={total > 0 ? a.data.color ?? severityColor(a.data.label) : "#1A1D21"}
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: index * 0.05 }}
            />
          ))}
        </g>
      </svg>
      {(centerValue !== undefined || centerLabel) && (
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          {centerValue !== undefined && <span className="font-mono text-2xl font-bold tabular-nums text-slate-100">{centerValue}</span>}
          {centerLabel && <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">{centerLabel}</span>}
        </div>
      )}
    </div>
  );
}

export function Sparkline({ points, height = 56, color = "#00FF9C" }: { points: number[]; height?: number; color?: string }) {
  const gradientId = useId();
  if (points.length < 2) {
    return <div className="flex h-14 items-center font-mono text-[11px] text-slate-600">Not enough history yet</div>;
  }
  const width = 320;
  const x = d3.scaleLinear().domain([0, points.length - 1]).range([0, width]);
  const min = Math.min(...points);
  const max = Math.max(...points);
  const y = d3.scaleLinear().domain(min === max ? [Math.max(0, min - 5), Math.min(100, max + 5)] : [min, max]).range([height - 4, 4]);
  const line = d3.line<number>().x((_, i) => x(i)).y((v) => y(v)).curve(d3.curveMonotoneX);
  const linePath = line(points) ?? "";
  const areaPath = `${linePath} L ${x(points.length - 1)},${height} L ${x(0)},${height} Z`;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-14 w-full" preserveAspectRatio="none" role="img" aria-label="Score trend">
      <defs>
        <linearGradient id={gradientId} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity={0.3} />
          <stop offset="100%" stopColor={color} stopOpacity={0} />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradientId})`} />
      <path d={linePath} fill="none" stroke={color} strokeWidth={1.8} />
    </svg>
  );
}

export function HorizontalBars({
  items,
  valueFormatter,
}: {
  items: Array<{ label: string; value: number; color?: string; hint?: string }>;
  valueFormatter?: (value: number) => string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  if (items.length === 0) {
    return <p className="font-mono text-xs text-slate-600">No recorded data for this range.</p>;
  }
  return (
    <ul className="space-y-2.5">
      {items.map((item) => (
        <li key={item.label}>
          <div className="mb-1 flex items-center justify-between gap-2 text-xs">
            <span className="truncate font-mono text-slate-300" title={item.label}>
              {item.label}
              {item.hint && <span className="ml-2 text-[10px] text-slate-600">{item.hint}</span>}
            </span>
            <span className="font-mono tabular-nums text-slate-400">{valueFormatter ? valueFormatter(item.value) : item.value}</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded bg-surface-overlay">
            <div
              className="h-full rounded transition-all"
              style={{ width: `${(item.value / max) * 100}%`, backgroundColor: item.color ?? "#00FF9C" }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function severityData(counters: { critical: number; high: number; medium: number; low: number; info: number }) {
  const record = counters as unknown as Record<string, number>;
  return (["critical", "high", "medium", "low", "info"] as const).map((label) => ({
    label,
    value: record[label] ?? 0,
    color: severityColor(label),
  }));
}
