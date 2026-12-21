import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Globe,
  Lock,
  Pause,
  Play,
  Radar,
  Server,
  Shield,
  ShieldAlert,
  SkipForward,
  Terminal,
  UserSearch,
  XCircle,
} from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import type { AttackStage, WebsiteAnalysis, WebsiteSimulationResponse } from "@/types/api";
import { Panel, SeverityBadge } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Input } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

type Tab = "analysis" | "simulation";
type Perspective = "attacker" | "analyst" | "soc";

const STAGE_INTERVAL_MS = 3600;

function riskColor(level: string): string {
  const key = level.toLowerCase();
  if (key === "critical" || key === "high") return "#FF3B4E";
  if (key === "medium") return "#FFC93C";
  if (key === "low") return "#00D68F";
  return "#00FF9C";
}

export function WebsiteAttackPage() {
  const [url, setUrl] = useState("https://example.com");
  const [tab, setTab] = useState<Tab>("analysis");
  const [analysis, setAnalysis] = useState<WebsiteAnalysis | null>(null);
  const [analysisId, setAnalysisId] = useState<string | null>(null);
  const [simulation, setSimulation] = useState<WebsiteSimulationResponse | null>(null);
  const [busy, setBusy] = useState<"analyze" | "simulate" | "sandbox" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [stageIndex, setStageIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [perspective, setPerspective] = useState<Perspective>("attacker");

  const stages: AttackStage[] = simulation?.stages ?? [];

  useEffect(() => {
    if (!playing || stages.length === 0) return;
    if (stageIndex >= stages.length - 1) {
      setPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => setStageIndex((prev) => Math.min(prev + 1, stages.length - 1)), STAGE_INTERVAL_MS);
    return () => window.clearTimeout(timer);
  }, [playing, stageIndex, stages.length]);

  const runAnalysis = async (sandbox: boolean) => {
    setError(null);
    setNotice(null);
    setBusy(sandbox ? "sandbox" : "analyze");
    try {
      if (sandbox) {
        const { data } = await apiClient.post<{ analysis_id: string | null; analysis: WebsiteAnalysis }>("/website/sandbox");
        setAnalysis(data.analysis);
        setAnalysisId(null);
        setNotice("Loaded the isolated local sandbox profile. No network request was sent.");
      } else {
        const { data } = await apiClient.post<{ analysis_id: string; analysis: WebsiteAnalysis }>("/website/analyze", { url });
        setAnalysis(data.analysis);
        setAnalysisId(data.analysis_id);
        setNotice("Passive analysis complete: one HTTP GET, headers and TLS metadata only. No exploitation was attempted.");
      }
      setSimulation(null);
      setStageIndex(0);
      setPlaying(false);
      setTab("analysis");
    } catch (err) {
      setError(apiErrorMessage(err, "Website analysis failed."));
    } finally {
      setBusy(null);
    }
  };

  const runSimulation = async (sandbox = false) => {
    setError(null);
    setNotice(null);
    setBusy("simulate");
    try {
      const payload = sandbox ? { sandbox: true } : analysisId ? { analysis_id: analysisId } : { url };
      const { data } = await apiClient.post<WebsiteSimulationResponse>("/website/simulate", payload);
      setSimulation(data);
      setAnalysis(data.analysis);
      setAnalysisId(data.analysis_id ?? analysisId);
      setStageIndex(0);
      setPlaying(true);
      setTab("simulation");
      setNotice("Hypothetical attack timeline generated and saved to simulation history. Labeled SIMULATED; no exploit was executed.");
    } catch (err) {
      setError(apiErrorMessage(err, "Could not generate the attack simulation."));
    } finally {
      setBusy(null);
    }
  };

  const currentStage = stages[stageIndex];

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Simulation range 02</p>
          <h1 className="mt-1 flex flex-wrap items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100">
            Website Attack Simulator
            <span className="rounded border border-severity-medium/50 bg-severity-medium/10 px-1.5 py-0.5 font-mono text-[9px] tracking-[0.16em] text-severity-medium">PASSIVE + SIMULATED</span>
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Enter a public URL for safe passive checks (security headers, TLS, visible technologies) and view a hypothetical 9-stage attack simulation.
            No exploit, injection, bypass or modification is ever executed. For the actual simulation target, use the isolated local sandbox.
          </p>
        </div>
        <Link to="/simulation-history" className="font-mono text-[10px] uppercase tracking-wider text-accent hover:underline">Simulation history →</Link>
      </header>

      <Panel title="Target" subtitle="Safe passive analysis accepts public http/https websites only; private and local addresses are blocked">
        <div className="flex flex-col gap-2 sm:flex-row">
          <div className="relative flex-1">
            <Globe className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
            <Input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="h-10 pl-9 font-mono"
              aria-label="Website URL"
              onKeyDown={(e) => { if (e.key === "Enter") void runAnalysis(false); }}
            />
          </div>
          <ActionButton variant="primary" className="h-10 px-4" disabled={busy !== null} onClick={() => void runAnalysis(false)}>
            <Radar className="size-4" /> {busy === "analyze" ? "Analyzing..." : "Passive analysis"}
          </ActionButton>
          <ActionButton className="h-10 px-4" disabled={busy !== null} onClick={() => void runSimulation(false)}>
            <ShieldAlert className="size-4" /> {busy === "simulate" ? "Building scenario..." : "Simulate attack"}
          </ActionButton>
          <ActionButton className="h-10 px-4" disabled={busy !== null} onClick={() => void runAnalysis(true)}>
            <Server className="size-4" /> {busy === "sandbox" ? "Loading..." : "Local sandbox"}
          </ActionButton>
        </div>
        <p className="mt-2 font-mono text-[10px] text-slate-600">
          Sandbox target: https://sandbox.blacktrace.invalid/demo-shop (isolated mock profile) · External URLs: passive analysis + fictional attack storyline only.
        </p>
      </Panel>

      <ErrorNote message={error} />
      {notice && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{notice}</div>}

      <div className="flex gap-1 border-b border-border">
        {(["analysis", "simulation"] as Tab[]).map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => setTab(item)}
            className={cn(
              "relative px-4 py-2 font-mono text-[11px] uppercase tracking-[0.16em] transition-colors",
              tab === item ? "text-accent" : "text-slate-500 hover:text-slate-200",
            )}
          >
            {item === "analysis" ? "A · Safe website analysis" : "B · Attack simulation"}
            {tab === item && <motion.span layoutId="website-tab" className="absolute inset-x-2 -bottom-px h-0.5 bg-accent" />}
          </button>
        ))}
      </div>

      {tab === "analysis" && (
        <>
          {!analysis && <EmptyState title="No analysis yet" body="Enter a public URL and run a passive analysis, or load the local sandbox profile." />}
          {analysis && <AnalysisView analysis={analysis} onSimulate={() => void runSimulation(analysis.sandbox)} busy={busy === "simulate"} />}
        </>
      )}

      {tab === "simulation" && (
        <>
          {!simulation && (
            <div className="space-y-3">
              <EmptyState title="No attack simulation yet" body="Run a passive analysis first, or press Simulate attack. The timeline is generated from the passive findings and clearly labeled SIMULATED." />
              <div className="flex justify-center">
                <ActionButton variant="primary" disabled={busy !== null} onClick={() => void runSimulation(analysis?.sandbox ?? false)}>
                  <Play className="size-3.5" /> {busy === "simulate" ? "Building scenario..." : "Generate attack simulation"}
                </ActionButton>
              </div>
            </div>
          )}
          {simulation && currentStage && (
            <div className="space-y-4">
              <Panel
                title="Hypothetical attack timeline"
                subtitle={`${simulation.analysis.hostname} · 9 stages · SIMULATED. No exploitation was performed.`}
                actions={
                  <div className="flex flex-wrap items-center gap-2">
                    <ActionButton onClick={() => setPlaying((p) => !p)}>{playing ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}{playing ? "Pause" : "Play"}</ActionButton>
                    <ActionButton onClick={() => setStageIndex((i) => Math.min(stages.length - 1, i + 1))}><SkipForward className="size-3.5" /> Next</ActionButton>
                    <ActionButton onClick={() => void downloadAuthenticatedFile(`/lab/sessions/${simulation.session.id}/report.pdf`, `blacktrace-website-${simulation.analysis.hostname}.pdf`)}>
                      <Download className="size-3.5" /> PDF report
                    </ActionButton>
                  </div>
                }
              >
                <ol className="grid gap-1.5 sm:grid-cols-3 xl:grid-cols-9">
                  {stages.map((stage, idx) => {
                    const active = idx === stageIndex;
                    const passed = idx < stageIndex;
                    return (
                      <li key={stage.id}>
                        <button
                          type="button"
                          onClick={() => { setStageIndex(idx); setPlaying(false); }}
                          className={cn(
                            "flex w-full items-center gap-1.5 rounded border px-2 py-1.5 text-left font-mono text-[9px] uppercase tracking-wider transition-colors",
                            active ? "border-transparent text-slate-100" : passed ? "border-accent/30 text-accent/80" : "border-border text-slate-500 hover:text-slate-200",
                          )}
                          style={active ? { borderColor: riskColor(stage.risk_level), backgroundColor: `${riskColor(stage.risk_level)}18` } : undefined}
                        >
                          <span>{String(idx + 1).padStart(2, "0")}</span>
                          <span className="truncate">{stage.name}</span>
                        </button>
                      </li>
                    );
                  })}
                </ol>
              </Panel>

              <div className="grid gap-4 lg:grid-cols-5">
                <div className="space-y-4 lg:col-span-3">
                  <AnimatePresence mode="wait">
                    <motion.div key={currentStage.id} initial={{ opacity: 0, x: 16 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -12 }} transition={{ duration: 0.28 }}>
                      <Panel
                        title={`Stage ${currentStage.order}: ${currentStage.name}`}
                        subtitle={currentStage.description}
                        actions={<span className="rounded border px-2 py-0.5 font-mono text-[10px] uppercase" style={{ borderColor: `${riskColor(currentStage.risk_level)}66`, color: riskColor(currentStage.risk_level) }}>risk {currentStage.risk_level}</span>}
                      >
                        <div className="mb-3 flex flex-wrap gap-1.5">
                          {currentStage.mitre.map((m) => (
                            <span key={`${m.tactic}-${m.technique}`} className="rounded border border-border bg-surface-base px-2 py-1 font-mono text-[9.5px] text-slate-400">
                              <span className="text-accent">{m.technique}</span> {m.name} <span className="text-slate-600">· {m.tactic}</span>
                            </span>
                          ))}
                        </div>

                        <div className="grid gap-2 sm:grid-cols-3">
                          {([
                            { id: "attacker", label: "Attacker view", icon: Terminal, value: currentStage.attacker_view },
                            { id: "analyst", label: "Security analyst", icon: UserSearch, value: currentStage.analyst_view },
                            { id: "soc", label: "SOC dashboard", icon: Activity, value: currentStage.soc_view },
                          ] as const).map((item) => (
                            <div key={item.id} className={cn("rounded-md border p-2.5", perspective === item.id ? "border-accent/50 bg-accent/5" : "border-border")}>
                              <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-wider text-slate-500">
                                <item.icon className="size-3 text-accent" /> {item.label}
                              </p>
                              <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">{item.value}</p>
                            </div>
                          ))}
                        </div>

                        <div className="mt-3 flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[9px] uppercase tracking-wider text-slate-600">Focus perspective:</span>
                          {(["attacker", "analyst", "soc"] as Perspective[]).map((p) => (
                            <button key={p} type="button" onClick={() => setPerspective(p)} className={cn("rounded border px-2 py-1 font-mono text-[9px] uppercase tracking-wider", perspective === p ? "border-accent/60 bg-accent/10 text-accent" : "border-border text-slate-500 hover:text-slate-200")}>
                              {p}
                            </button>
                          ))}
                        </div>

                        <div className="mt-3 rounded-md border border-border bg-black/60 p-3">
                          <p className="mb-2 flex items-center gap-2 font-mono text-[9px] uppercase tracking-wider text-slate-500"><Terminal className="size-3 text-accent" /> simulated network activity</p>
                          <div className="space-y-1 font-mono text-[10.5px]">
                            {currentStage.events.map((event, idx) => (
                              <motion.div key={event} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: idx * 0.15 }} className="flex gap-2">
                                <span className="text-slate-600">$</span>
                                <span className={perspective === "attacker" ? "text-severity-high" : perspective === "analyst" ? "text-severity-info" : "text-accent"}>{event}</span>
                              </motion.div>
                            ))}
                          </div>
                        </div>

                        <div className="mt-3 rounded-md border border-accent/25 bg-accent/5 p-3">
                          <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-wider text-accent"><Shield className="size-3" /> Defensive recommendations for this stage</p>
                          <ul className="mt-1.5 list-inside list-disc space-y-1 text-[11px] text-slate-400">
                            {currentStage.defenses.map((d) => <li key={d}>{d}</li>)}
                          </ul>
                        </div>
                      </Panel>
                    </motion.div>
                  </AnimatePresence>
                </div>

                <div className="space-y-4 lg:col-span-2">
                  <Panel title="SOC monitor" subtitle={simulation.analysis.sandbox ? "Sandbox target profile" : "Passive target profile"}>
                    <div className="space-y-2 font-mono text-[10px]">
                      <div className="flex justify-between gap-2"><span className="text-slate-500">target</span><span className="truncate text-slate-200">{simulation.analysis.hostname}</span></div>
                      <div className="flex justify-between gap-2"><span className="text-slate-500">passive risk</span><span style={{ color: riskColor(simulation.analysis.risk_level) }}>{simulation.analysis.risk_level} ({simulation.analysis.risk_score}/100)</span></div>
                      <div className="flex justify-between gap-2"><span className="text-slate-500">scenario</span><span className="text-severity-medium">SIMULATED</span></div>
                      <div className="flex justify-between gap-2"><span className="text-slate-500">stage</span><span className="text-slate-200">{stageIndex + 1}/9 · {currentStage.name}</span></div>
                      <div className="flex justify-between gap-2"><span className="text-slate-500">saved session</span><span className="text-slate-300">{simulation.session.id.slice(0, 8)}</span></div>
                    </div>
                    <div className="mt-3">
                      <div className="h-1.5 overflow-hidden rounded bg-surface-overlay">
                        <motion.div className="h-full bg-accent" animate={{ width: `${((stageIndex + 1) / 9) * 100}%` }} transition={{ duration: 0.4 }} />
                      </div>
                    </div>
                  </Panel>

                  <Panel title="Observed weaknesses driving this scenario" subtitle="From the passive analysis only">
                    {simulation.analysis.findings.length === 0 ? (
                      <p className="flex items-center gap-1.5 text-xs text-accent"><CheckCircle2 className="size-3.5" /> No header weaknesses found in the passive profile.</p>
                    ) : (
                      <ul className="space-y-2">
                        {simulation.analysis.findings.slice(0, 6).map((finding) => (
                          <li key={finding.id} className="rounded border border-border px-2.5 py-2">
                            <div className="flex items-start justify-between gap-2">
                              <span className="text-[11px] text-slate-200">{finding.title}</span>
                              <SeverityBadge severity={finding.severity} />
                            </div>
                            <p className="mt-1 text-[10px] text-slate-500">{finding.category}</p>
                          </li>
                        ))}
                      </ul>
                    )}
                  </Panel>

                  <Panel title="Timeline summary" subtitle="All 9 stages">
                    <ol className="space-y-1 font-mono text-[10px]">
                      {stages.map((s, i) => (
                        <li key={s.id}>
                          <button type="button" onClick={() => { setStageIndex(i); setPlaying(false); }} className={cn("flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left", i === stageIndex ? "bg-accent/10 text-accent" : "text-slate-500 hover:text-slate-200")}>
                            <span>{String(i + 1).padStart(2, "0")} {s.name}</span>
                            <span style={{ color: riskColor(s.risk_level) }}>{s.risk_level}</span>
                          </button>
                        </li>
                      ))}
                    </ol>
                  </Panel>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function AnalysisView({ analysis, onSimulate, busy }: { analysis: WebsiteAnalysis; onSimulate: () => void; busy: boolean }) {
  const color = riskColor(analysis.risk_level);
  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-4">
        <div className="rounded-lg border p-4" style={{ borderColor: `${color}55`, backgroundColor: `${color}0A` }}>
          <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-slate-500">Passive risk</p>
          <p className="mt-2 font-mono text-4xl font-bold uppercase" style={{ color }}>{analysis.risk_level}</p>
          <p className="mt-1 font-mono text-xs text-slate-400">{analysis.risk_score}/100 · {analysis.findings_count} finding(s)</p>
          <p className="mt-2 break-all font-mono text-[10px] text-slate-500">{analysis.final_url}</p>
          <div className="mt-3 flex flex-wrap gap-1.5">
            <span className="rounded border border-slate-600 px-1.5 py-0.5 font-mono text-[9px] text-slate-400">HTTP {analysis.status_code ?? "—"}</span>
            <span className="rounded border border-slate-600 px-1.5 py-0.5 font-mono text-[9px] text-slate-400">{analysis.scheme.toUpperCase()}</span>
            {analysis.sandbox && <span className="rounded border border-accent/50 bg-accent/10 px-1.5 py-0.5 font-mono text-[9px] text-accent">SANDBOX</span>}
            <span className="rounded border border-severity-info/40 bg-severity-info/10 px-1.5 py-0.5 font-mono text-[9px] text-severity-info">PASSIVE ONLY</span>
          </div>
          <p className="mt-2 font-mono text-[9px] text-slate-600">checked {formatDateTime(analysis.analyzed_at)}</p>
        </div>

        <Panel title="Transport & TLS" className="lg:col-span-1">
          <div className="space-y-2 text-[11px]">
            <div className="flex items-center gap-2 text-slate-300"><Lock className="size-3.5 text-accent" /> {analysis.tls.available ? `TLS ${analysis.tls.version ?? "unknown"}` : "TLS not available"}</div>
            {analysis.tls.available ? (
              <>
                <p className="font-mono text-[10px] text-slate-500">cipher: {analysis.tls.cipher ?? "—"}</p>
                <p className="font-mono text-[10px] text-slate-500">issuer: {analysis.tls.issuer ?? "—"}</p>
                <p className="font-mono text-[10px] text-slate-500">subject: {analysis.tls.subject ?? "—"}</p>
                <p className="font-mono text-[10px]" style={{ color: typeof analysis.tls.days_until_expiry === "number" && analysis.tls.days_until_expiry < 30 ? "#FF8A3D" : "#94A3B8" }}>
                  expires: {analysis.tls.days_until_expiry !== null && analysis.tls.days_until_expiry !== undefined ? `${analysis.tls.days_until_expiry} day(s)` : "—"}
                </p>
              </>
            ) : (
              <p className="font-mono text-[10px] text-severity-high">{analysis.tls.error ?? "HTTPS not used"}</p>
            )}
          </div>
        </Panel>

        <Panel title="Visible technologies" subtitle="From headers and HTML markers" className="lg:col-span-2">
          {analysis.technologies.length === 0 ? (
            <p className="font-mono text-[11px] text-slate-600">No clear technology fingerprint observed.</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {analysis.technologies.map((tech) => (
                <span key={tech} className="rounded border border-border bg-surface-base px-2 py-1 font-mono text-[10px] text-slate-300">{tech}</span>
              ))}
            </div>
          )}
          <div className="mt-3 rounded border border-border bg-black/40 p-2 font-mono text-[9px] text-slate-500">
            <p className="break-all">{analysis.scope}</p>
            <p className="mt-1 text-slate-600">{analysis.note}</p>
          </div>
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Security headers check" subtitle="Observed response headers; missing controls are highlighted">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead>
                <tr className="border-b border-border font-mono text-[9px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-2">Header</th>
                  <th className="py-2 pr-2">Status</th>
                  <th className="py-2">Observed value</th>
                </tr>
              </thead>
              <tbody>
                {analysis.security_headers.map((header) => (
                  <tr key={header.header} className="border-b border-border/60 align-top">
                    <td className="py-2 pr-2">
                      <p className="text-slate-200">{header.label}</p>
                      <p className="font-mono text-[9px] text-slate-600">{header.header}</p>
                    </td>
                    <td className="py-2 pr-2">
                      {header.present ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] text-accent"><CheckCircle2 className="size-3" /> present</span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] text-severity-high"><XCircle className="size-3" /> missing</span>
                      )}
                    </td>
                    <td className="max-w-56 break-all py-2 font-mono text-[9.5px] text-slate-500">{header.value ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 font-mono text-[9px] text-slate-600">{analysis.cookies_count} cookie header(s) observed; {analysis.findings_count} finding(s) in total.</p>
        </Panel>

        <Panel
          title="Potential weaknesses & recommendations"
          subtitle="Safe passive findings only"
          actions={<ActionButton variant="primary" disabled={busy} onClick={onSimulate}><ShieldAlert className="size-3.5" /> {busy ? "Building..." : "Simulate attack on this profile"}</ActionButton>}
        >
          {analysis.findings.length === 0 ? (
            <div className="flex items-center gap-2 rounded border border-accent/30 bg-accent/5 px-3 py-3 text-xs text-accent"><CheckCircle2 className="size-4" /> No weaknesses found in the checked passive controls.</div>
          ) : (
            <ul className="space-y-2">
              {analysis.findings.map((finding) => (
                <li key={finding.id} className="rounded border border-border bg-surface-base p-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-medium text-slate-200">{finding.title}</p>
                    <SeverityBadge severity={finding.severity} />
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400">{finding.detail}</p>
                  <p className="mt-1.5 flex items-start gap-1.5 text-[11px] text-slate-500"><Shield className="mt-0.5 size-3 shrink-0 text-accent" /> {finding.recommendation}</p>
                </li>
              ))}
            </ul>
          )}
          {analysis.recommendations.length > 0 && (
            <div className="mt-3 border-t border-border pt-3">
              <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Prioritized recommendations</p>
              <ol className="mt-1.5 list-inside list-decimal space-y-1 text-[11px] text-slate-400">
                {analysis.recommendations.map((rec) => <li key={rec}>{rec}</li>)}
              </ol>
            </div>
          )}
        </Panel>
      </div>

      {analysis.findings.length > 0 && (
        <p className="flex items-center gap-1.5 font-mono text-[10px] text-slate-600">
          <AlertTriangle className="size-3 text-severity-medium" /> Risk score is derived from passive findings only and does not represent a penetration test.
        </p>
      )}
    </div>
  );
}
