import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Globe, Info } from "lucide-react";
import { apiClient } from "@/lib/api/client";
import type { IntelMapPoint, IntelMapResponse } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { EmptyState, ErrorNote, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { CATEGORY_SHORT, RiskTag, mapCategoryColor } from "@/features/website-intel/shared";

const WIDTH = 960;
const HEIGHT = 480;
const RISK_OPTIONS = ["all", "critical", "high", "medium", "low", "unknown"];

function project(lat: number, lon: number) {
  const x = ((lon + 180) / 360) * WIDTH;
  const y = ((90 - lat) / 180) * HEIGHT;
  return { x: Math.max(0, Math.min(WIDTH, x)), y: Math.max(0, Math.min(HEIGHT, y)) };
}

export function WebsiteIntelMapPage() {
  const navigate = useNavigate();
  const [category, setCategory] = useState("all");
  const [risk, setRisk] = useState("all");
  const [hovered, setHovered] = useState<IntelMapPoint | null>(null);

  const mapQuery = useQuery({
    queryKey: ["website-intel-map", category, risk],
    queryFn: async () => (await apiClient.get<IntelMapResponse>("/website-intel/map", { params: { category: category === "all" ? undefined : category, risk_level: risk === "all" ? undefined : risk } })).data,
  });
  const data = mapQuery.data;
  const points = useMemo(() => data?.points ?? [], [data]);
  const categories = Object.keys(data?.by_category ?? {}).sort();
  const riskRiskOptions = RISK_OPTIONS;

  const grouped = useMemo(() => {
    const map = new Map<string, IntelMapPoint[]>();
    for (const point of points) {
      const key = `${point.lat.toFixed(1)},${point.lon.toFixed(1)}`;
      const existing = map.get(key);
      if (existing) existing.push(point);
      else map.set(key, [point]);
    }
    return Array.from(map.values());
  }, [points]);

  const countries = Object.entries(data?.by_country ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 10);

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Website intel · Global map</p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100"><Globe className="size-6 text-accent" /> Investigated Domains &amp; Hosting Map</h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">{data?.note ?? "Map points show the approximate hosting geolocation of investigated domains. This is not the physical location of the operator."}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={category} onChange={(e) => setCategory(e.target.value)} className="h-8 w-44 text-[11px]" aria-label="Filter by category">
            <option value="all">All categories</option>
            {categories.map((c) => <option key={c} value={c}>{CATEGORY_SHORT[c] ?? c}</option>)}
          </Select>
          <Select value={risk} onChange={(e) => setRisk(e.target.value)} className="h-8 w-36 text-[11px]" aria-label="Filter by risk">
            {riskRiskOptions.map((r) => <option key={r} value={r}>{r === "all" ? "All risk levels" : r}</option>)}
          </Select>
        </div>
      </header>

      <div className="grid gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-border bg-surface-raised p-4"><p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Investigations</p><p className="mt-1 font-mono text-2xl font-bold text-slate-100">{data?.total_investigations ?? 0}</p></div>
        <div className="rounded-lg border border-border bg-surface-raised p-4"><p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Mapped points</p><p className="mt-1 font-mono text-2xl font-bold text-accent">{points.length}</p></div>
        <div className="rounded-lg border border-border bg-surface-raised p-4"><p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Without geolocation</p><p className="mt-1 font-mono text-2xl font-bold text-severity-medium">{data?.points_without_geolocation ?? 0}</p></div>
        <div className="rounded-lg border border-border bg-surface-raised p-4"><p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Countries</p><p className="mt-1 font-mono text-2xl font-bold text-slate-100">{countries.length}</p></div>
      </div>

      <div className="flex items-start gap-2 rounded-md border border-severity-info/40 bg-severity-info/10 px-3 py-2 text-[11px] text-severity-info">
        <Info className="mt-0.5 size-3.5 shrink-0" />
        <span>Hosting geolocation only. An IP geolocation shows where a server is hosted (approximately). It does not identify the operator, owner or attacker. Investigations without external lookup consent carry no hosting coordinates.</span>
      </div>

      <Panel title="Hosting geolocation map" subtitle="Equirectangular projection · click a point to open the investigation">
        {mapQuery.isPending && <LoadingBlock label="Loading map points..." />}
        {mapQuery.isError && <ErrorNote message="Could not load the investigation map." />}
        {!mapQuery.isPending && !mapQuery.isError && (
          <div className="relative overflow-hidden rounded-md border border-border bg-[#07090B]">
            <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="block h-auto w-full" role="img" aria-label="World map with investigated domain hosting locations">
              <defs>
                <radialGradient id="intel-point-glow" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#ffffff" stopOpacity="0.55" />
                  <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
                </radialGradient>
              </defs>
              <rect width={WIDTH} height={HEIGHT} fill="#07090B" />
              {Array.from({ length: 11 }).map((_, i) => (
                <line key={`v-${i}`} x1={(i * WIDTH) / 10} y1={0} x2={(i * WIDTH) / 10} y2={HEIGHT} stroke="#151A20" strokeWidth="1" />
              ))}
              {Array.from({ length: 5 }).map((_, i) => (
                <line key={`h-${i}`} x1={0} y1={(i * HEIGHT) / 4} x2={WIDTH} y2={(i * HEIGHT) / 4} stroke="#151A20" strokeWidth="1" />
              ))}
              <line x1={0} y1={HEIGHT / 2} x2={WIDTH} y2={HEIGHT / 2} stroke="#243240" strokeDasharray="4 4" strokeWidth="1" />
              {/* Simplified continent outlines */}
              {[
                "M 95 120 L 150 80 L 230 70 L 290 95 L 275 140 L 240 165 L 225 205 L 200 250 L 175 225 L 155 180 L 110 165 Z",
                "M 215 260 L 250 250 L 285 285 L 290 330 L 270 375 L 245 400 L 230 360 L 220 310 Z",
                "M 440 95 L 500 80 L 560 85 L 600 110 L 585 145 L 545 160 L 520 190 L 485 175 L 460 140 Z",
                "M 445 175 L 500 165 L 540 195 L 530 245 L 505 290 L 480 300 L 460 260 L 445 215 Z",
                "M 570 70 L 690 55 L 800 75 L 845 120 L 820 165 L 760 190 L 700 180 L 640 165 L 600 130 Z",
                "M 720 300 L 790 290 L 840 320 L 830 370 L 780 395 L 735 365 Z",
                "M 830 355 L 865 345 L 885 375 L 860 400 L 835 385 Z",
              ].map((d, i) => (
                <path key={i} d={d} fill="#0E1318" stroke="#1E2A35" strokeWidth="1.2" />
              ))}
              {grouped.map((group) => {
                const first = group[0];
                const { x, y } = project(first.lat, first.lon);
                const color = mapCategoryColor(first.top_category);
                const active = hovered && group.some((p) => p.id === hovered.id);
                return (
                  <g key={`${group.map((p) => p.id).join("-")}`} transform={`translate(${x} ${y})`} className="cursor-pointer" onMouseEnter={() => setHovered(first)} onMouseLeave={() => setHovered(null)} onClick={() => navigate(`/website-intel/investigations/${first.id}`)}>
                    <circle r={active ? 18 : 13} fill="url(#intel-point-glow)" />
                    <circle r={active ? 8 : 6} fill={`${color}33`} stroke={color} strokeWidth="1.5">
                      <animate attributeName="r" values="5;8;5" dur="2.4s" repeatCount="indefinite" />
                      <animate attributeName="opacity" values="1;0.55;1" dur="2.4s" repeatCount="indefinite" />
                    </circle>
                    <circle r="3" fill={color} />
                    {group.length > 1 && (
                      <>
                        <circle cx="7" cy="-7" r="6" fill="#07090B" stroke={color} strokeWidth="1" />
                        <text x="7" y="-4.5" textAnchor="middle" fontSize="7" fontFamily="monospace" fill={color}>{group.length}</text>
                      </>
                    )}
                  </g>
                );
              })}
            </svg>
            {hovered && (
              <div className="pointer-events-none absolute left-3 top-3 max-w-xs rounded-md border border-border bg-surface-raised/95 px-3 py-2 shadow-xl">
                <p className="font-mono text-[11px] text-slate-100">{hovered.hostname}</p>
                <div className="mt-1 flex items-center gap-1.5"><RiskTag level={hovered.risk_level} /><span className="font-mono text-[10px] text-slate-500">{hovered.risk_score}/100 · {hovered.confidence}%</span></div>
                <p className="mt-1 text-[10.5px] text-slate-400">{hovered.top_category_label ?? "No positive category"} · {hovered.top_category ?? "none"}</p>
                <p className="mt-1 font-mono text-[9.5px] text-slate-500">{hovered.hosting_ip ?? "IP unknown"} · {hovered.asn ?? "ASN unknown"} · {hovered.org ?? "org unknown"}</p>
                <p className="mt-0.5 font-mono text-[9.5px] text-slate-500">{[hovered.city, hovered.country].filter(Boolean).join(", ") || "Location unknown"} (hosting, approx)</p>
                <p className="mt-0.5 font-mono text-[9px] text-slate-600">{formatDateTime(hovered.created_at)} · click to open</p>
              </div>
            )}
            {points.length === 0 && !mapQuery.isPending && (
              <div className="absolute inset-0 flex items-center justify-center"><div className="rounded-md border border-border bg-surface-raised/90 px-4 py-3"><EmptyState title="No mapped points" body="Run an investigation with external intelligence consent, or change the filters." /></div></div>
            )}
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
          <span className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Category</span>
          {["phishing", "malware_distribution", "scam_fraud", "fake_online_store", "suspicious_redirects", "pirated_movies_tv"].map((c) => (
            <span key={c} className="inline-flex items-center gap-1.5 text-[10.5px] text-slate-400"><span className="size-2.5 rounded-full" style={{ backgroundColor: mapCategoryColor(c) }} /> {CATEGORY_SHORT[c] ?? c}</span>
          ))}
          <span className="font-mono text-[9px] text-slate-600">Badge number = points grouped at a nearby location</span>
        </div>
      </Panel>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Mapped investigations" subtitle={`${points.length} point(s)`}>
          {points.length === 0 ? <p className="text-[11px] text-slate-500">No points to list.</p> : (
            <ul className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
              {points.map((point) => (
                <li key={point.id}>
                  <button type="button" onClick={() => navigate(`/website-intel/investigations/${point.id}`)} className="flex w-full items-center justify-between gap-2 rounded border border-border px-2.5 py-1.5 text-left hover:bg-surface-overlay">
                    <span className="min-w-0">
                      <span className="block truncate font-mono text-[11px] text-slate-200">{point.hostname}</span>
                      <span className="block truncate font-mono text-[9px] text-slate-500">{point.hosting_ip ?? "IP unknown"} · {[point.city, point.country].filter(Boolean).join(", ")}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5"><span className="size-2 rounded-full" style={{ backgroundColor: mapCategoryColor(point.top_category) }} /><RiskTag level={point.risk_level} /></span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Top hosting countries" subtitle="Count of investigations, approximate hosting location">
          {countries.length === 0 ? <p className="text-[11px] text-slate-500">No geolocated hosting data yet.</p> : (
            <div className="space-y-2">
              {countries.map(([country, count]) => (
                <div key={country} className="flex items-center gap-3">
                  <span className="w-10 font-mono text-[11px] text-slate-300">{country}</span>
                  <div className="h-2 flex-1 overflow-hidden rounded bg-surface-overlay"><div className="h-full rounded bg-accent" style={{ width: `${Math.max(4, (count / (countries[0]?.[1] || 1)) * 100)}%` }} /></div>
                  <span className="w-6 text-right font-mono text-[10px] text-slate-500">{count}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
