import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export const RISK_COLORS: Record<string, string> = {
  critical: "#FF3B4E",
  high: "#FF8A3D",
  medium: "#FFC93C",
  low: "#00D68F",
  unknown: "#64748B",
};

export const CATEGORY_COLORS: Record<string, string> = {
  phishing: "#FF3B4E",
  malware_distribution: "#FF8A3D",
  scam_fraud: "#FFC93C",
  fake_online_store: "#E879F9",
  crypto_scam: "#F59E0B",
  financial_fraud: "#FB7185",
  credential_harvesting: "#38BDF8",
  fake_login_pages: "#22D3EE",
  pirated_movies_tv: "#A78BFA",
  pirated_software: "#818CF8",
  pirated_games_apps: "#60A5FA",
  copyright_infringement: "#94A3B8",
  suspicious_redirects: "#F472B6",
  malicious_downloads: "#F97316",
  brand_impersonation: "#00FF9C",
};

export const CATEGORY_SHORT: Record<string, string> = {
  phishing: "Phishing",
  malware_distribution: "Malware",
  scam_fraud: "Scam",
  fake_online_store: "Fake store",
  crypto_scam: "Crypto scam",
  financial_fraud: "Financial fraud",
  credential_harvesting: "Credential theft",
  fake_login_pages: "Fake login",
  pirated_movies_tv: "Pirated movies/TV",
  pirated_software: "Pirated software",
  pirated_games_apps: "Pirated games/apps",
  copyright_infringement: "Copyright",
  suspicious_redirects: "Suspicious redirects",
  malicious_downloads: "Malicious downloads",
  brand_impersonation: "Brand impersonation",
};

export const MAP_CATEGORY_COLORS: Record<string, string> = {
  phishing: "#FF3B4E",
  malware_distribution: "#FF8A3D",
  scam_fraud: "#FFC93C",
  fake_online_store: "#E879F9",
  suspicious_redirects: "#38BDF8",
  copyright_piracy: "#A78BFA",
};

export function mapCategoryColor(category: string | null): string {
  if (!category) return "#FFC93C";
  if (category.startsWith("pirated_") || category === "copyright_infringement") return "#A78BFA";
  return MAP_CATEGORY_COLORS[category] ?? "#94A3B8";
}

export function riskColor(level: string): string {
  return RISK_COLORS[String(level || "unknown").toLowerCase()] ?? RISK_COLORS.unknown;
}

export function statusLabel(status: string): string {
  return status.replace(/_/g, " ").toUpperCase();
}

export function statusTone(status: string): string {
  switch (status) {
    case "confirmed_malicious":
      return "border-severity-critical/60 bg-severity-critical/10 text-severity-critical";
    case "strong_indicators":
      return "border-severity-high/60 bg-severity-high/10 text-severity-high";
    case "weak_indicators":
      return "border-severity-medium/60 bg-severity-medium/10 text-severity-medium";
    case "no_indicators":
      return "border-accent/50 bg-accent/10 text-accent";
    case "insufficient_evidence":
      return "border-border bg-surface-overlay text-slate-400";
    case "ok":
      return "border-accent/60 bg-accent/10 text-accent";
    case "no_match":
    case "clean":
      return "border-severity-info/50 bg-severity-info/10 text-severity-info";
    case "not_configured":
    case "skipped_no_consent":
    case "disabled":
    case "skipped":
      return "border-border bg-surface-overlay text-slate-400";
    case "unavailable":
    case "rate_limited":
      return "border-severity-high/50 bg-severity-high/10 text-severity-high";
    default:
      return "border-border bg-surface-overlay text-slate-300";
  }
}

export function StatusTag({ status, className }: { status: string; className?: string }) {
  return (
    <span className={cn("inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[9px] tracking-wider", statusTone(status), className)}>
      {statusLabel(status)}
    </span>
  );
}

export function RiskTag({ level, className }: { level: string; className?: string }) {
  const color = riskColor(level);
  return (
    <span className={cn("inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider", className)} style={{ color, borderColor: `${color}66`, backgroundColor: `${color}12` }}>
      {level || "unknown"}
    </span>
  );
}

export function StrengthTag({ strength }: { strength: string }) {
  const tones: Record<string, string> = {
    confirmed: "border-severity-critical/60 bg-severity-critical/10 text-severity-critical",
    strong: "border-severity-high/60 bg-severity-high/10 text-severity-high",
    weak: "border-severity-medium/60 bg-severity-medium/10 text-severity-medium",
    observation: "border-severity-info/50 bg-severity-info/10 text-severity-info",
    user_provided: "border-accent/50 bg-accent/10 text-accent",
  };
  return (
    <span className={cn("inline-flex rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider", tones[strength] ?? "border-border text-slate-400")}>
      {strength.replace(/_/g, " ")}
    </span>
  );
}

export function ScoreRing({ score, level, size = 112 }: { score: number; level: string; size?: number }) {
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - Math.max(0, Math.min(100, score)) / 100);
  const color = riskColor(level);
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="#1A1D21" strokeWidth={stroke} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ filter: `drop-shadow(0 0 6px ${color}88)`, transition: "stroke-dashoffset 700ms ease" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-2xl font-bold tabular-nums" style={{ color }}>{score}</span>
        <span className="font-mono text-[9px] uppercase tracking-wider text-slate-500">/ 100</span>
      </div>
    </div>
  );
}

export function Meter({ value, color, className }: { value: number; color?: string; className?: string }): ReactNode {
  return (
    <div className={cn("h-1.5 w-full overflow-hidden rounded bg-surface-overlay", className)}>
      <div className="h-full rounded transition-all" style={{ width: `${Math.max(0, Math.min(100, value))}%`, backgroundColor: color ?? "#00FF9C" }} />
    </div>
  );
}
