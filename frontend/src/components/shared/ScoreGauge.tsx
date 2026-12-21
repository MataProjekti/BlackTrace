import { motion } from "framer-motion";
import { scoreColor } from "@/components/shared/charts";

export function ScoreGauge({ score, band, size = 168, label = "SECURITY SCORE" }: { score: number; band?: string; size?: number; label?: string }) {
  const clamped = Math.max(0, Math.min(100, score));
  const stroke = 12;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - clamped / 100);
  const color = scoreColor(clamped);

  return (
    <div className="relative inline-flex flex-col items-center" role="img" aria-label={`${label}: ${clamped.toFixed(1)} out of 100${band ? `, band ${band}` : ""}`}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="#1A1D21" strokeWidth={stroke} />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: offset }}
          transition={{ duration: 0.9, ease: "easeOut" }}
          style={{ filter: `drop-shadow(0 0 6px ${color}66)` }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-4xl font-bold tabular-nums" style={{ color }}>
          {clamped.toFixed(1)}
        </span>
        {band && <span className="mt-0.5 font-mono text-[10px] uppercase tracking-[0.2em] text-slate-400">{band}</span>}
      </div>
      <span className="mt-1 font-mono text-[10px] uppercase tracking-[0.22em] text-slate-500">{label}</span>
    </div>
  );
}
