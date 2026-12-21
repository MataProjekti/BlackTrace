import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, Bug, Clock, Crosshair, Globe, Radio, Server, ShieldAlert, Target } from "lucide-react";
import { apiClient } from "@/lib/api/client";
import type { AlertItem, Overview } from "@/types/api";
import { DonutChart, HorizontalBars, Sparkline, scoreColor, severityColor, severityData } from "@/components/shared/charts";
import { ScoreGauge } from "@/components/shared/ScoreGauge";
import { Panel, SeverityBadge, SimulatedBadge } from "@/components/shared/badges";
import { EmptyState, ErrorNote, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime, formatHours } from "@/lib/format";

const RANGES = ["24h", "7d", "30d", "90d"] as const;

function Kpi({
  label,
  value,
  hint,
  icon: Icon,
  tone = "default",
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon: typeof Bug;
  tone?: "default" | "danger" | "warn";
}) {
  const toneClass = tone === "danger" ? "text-severity-critical" : tone === "warn" ? "text-severity-high" : "text-accent";
  return (
    <div className="rounded-lg border border-border bg-surface-raised p-4">
      <div className="flex items-center justify-between">
        <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">{label}</span>
        <Icon className={`size-4 ${toneClass}`} aria-hidden="true" />
      </div>
      <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-100">{value}</p>
      {hint && <p className="mt-1 text-[11px] text-slate-500">{hint}</p>}
    </div>
  );
}

export function DashboardPage() {
  const [range, setRange] = useState<string>("30d");

  const overviewQuery = useQuery({
    queryKey: ["overview", range],
    queryFn: async () => (await apiClient.get<Overview>("/dashboard/overview", { params: { range } })).data,
    refetchInterval: 60_000,
  });

  const alertsQuery = useQuery({
    queryKey: ["alerts"],
    queryFn: async () => (await apiClient.get<AlertItem[]>("/dashboard/alerts", { params: { limit: 12 } })).data,
    refetchInterval: 30_000,
  });

  const data = overviewQuery.data;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Command Center</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Security posture overview</h1>
          <p className="mt-1 text-xs text-slate-500">
            Real recorded data only. Score formula is documented in <span className="font-mono">docs/SCORING.md</span>.
            {data?.generated_at && <span className="ml-2 font-mono text-slate-600">updated {formatDateTime(data.generated_at)}</span>}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label htmlFor="range" className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
            Range
          </label>
          <Select id="range" value={range} onChange={(e) => setRange(e.target.value)} className="w-28">
            {RANGES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </Select>
        </div>
      </header>

      {overviewQuery.isError && <ErrorNote message="Could not load the overview." />}
      {overviewQuery.isPending && <LoadingBlock />}

      {data && (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Security Score" subtitle="Deterministic score from real findings, incidents and config findings">
              <div className="flex flex-col items-center gap-4">
                <ScoreGauge score={data.score} band={data.score_band} />
                <div className="w-full">
                  <HorizontalBars
                    items={Object.entries(data.score_breakdown).map(([key, item]) => ({
                      label: key.replace(/_/g, " "),
                      value: typeof item.capped_penalty === "number" ? item.capped_penalty : typeof item.raw === "number" ? item.raw : 0,
                      color: scoreColor(data.score),
                      hint: typeof item.cap === "number" ? `cap ${item.cap}` : undefined,
                    }))}
                  />
                </div>
              </div>
            </Panel>

            <Panel title="Findings by severity" subtitle="Correlated asset vulnerabilities">
              <div className="flex flex-col items-center gap-4">
                <DonutChart data={severityData(data.severity_counters)} centerValue={data.open_vulnerabilities} centerLabel="open" />
                <ul className="grid w-full grid-cols-2 gap-1.5 font-mono text-[11px] text-slate-400">
                  {severityData(data.severity_counters).map((item) => (
                    <li key={item.label} className="flex items-center justify-between rounded border border-border px-2 py-1">
                      <span className="flex items-center gap-1.5">
                        <span className="size-2 rounded-full" style={{ backgroundColor: item.color }} />
                        {item.label}
                      </span>
                      <span className="tabular-nums text-slate-200">{item.value}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </Panel>

            <div className="grid content-start gap-3 sm:grid-cols-2">
              <Kpi label="Open vulnerabilities" value={data.open_vulnerabilities} hint={`${data.total_vulnerabilities} total findings`} icon={Bug} />
              <Kpi label="KEV open" value={data.kev_open} hint="CISA KEV deadlines apply" icon={AlertTriangle} tone={data.kev_open > 0 ? "danger" : "default"} />
              <Kpi label="Active incidents" value={data.active_incidents} hint={`${data.incidents_in_range} in range`} icon={ShieldAlert} tone={data.active_incidents > 0 ? "warn" : "default"} />
              <Kpi label="Monitored assets" value={data.asset_count} icon={Server} />
              <Kpi label="SLA compliance" value={`${data.sla_compliance.percent.toFixed(1)}%`} hint={`${data.sla_compliance.overdue} overdue of ${data.sla_compliance.tracked}`} icon={Target} tone={data.sla_compliance.overdue > 0 ? "warn" : "default"} />
              <Kpi label="MTTR" value={formatHours(data.mttr.overall_hours)} hint={`${data.mttr.sample_size} resolved samples`} icon={Clock} />
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Score trend" subtitle="Daily snapshots in range">
              <Sparkline points={data.vulnerability_trend.map((p) => p.score)} color={scoreColor(data.score)} />
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-slate-500">
                {data.vulnerability_trend.length === 0 ? (
                  <span>Run the daily snapshot task or POST /dashboard/snapshots to build history.</span>
                ) : (
                  <>
                    <span>{data.vulnerability_trend.length} snapshots</span>
                    <span>latest {data.vulnerability_trend[data.vulnerability_trend.length - 1]?.score.toFixed(1)}</span>
                  </>
                )}
              </div>
            </Panel>

            <Panel title="Alert funnel" subtitle="Raw events → alerts → correlated cases → incidents">
              <HorizontalBars
                items={data.alert_funnel.map((stage) => ({
                  label: stage.label,
                  value: stage.count,
                  color: stage.stage === "incidents" ? "#FF3B4E" : stage.stage === "raw_events" ? "#38BDF8" : "#00FF9C",
                }))}
              />
            </Panel>

            <Panel title="MITRE ATT&CK tactics" subtitle="Observed in recorded events and incidents">
              {data.top_tactics.length === 0 ? (
                <EmptyState title="No tactics recorded" body="Tactics appear when incidents or simulated events carry MITRE mappings." />
              ) : (
                <ul className="space-y-2">
                  {data.top_tactics.map((tactic) => (
                    <li key={`${tactic.tactic}-${tactic.is_simulated ? "sim" : "real"}`} className="flex items-center justify-between gap-2 rounded border border-border px-2.5 py-1.5 text-xs">
                      <span className="flex items-center gap-2 font-mono text-slate-300">
                        {tactic.tactic}
                        {tactic.is_simulated && <SimulatedBadge />}
                      </span>
                      <span className="font-mono tabular-nums text-slate-400">{tactic.count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Top risky assets" subtitle="Derived from open findings, KEV and asset criticality" className="lg:col-span-1">
              {data.top_risky_assets.length === 0 ? (
                <EmptyState title="No assets with risk findings" body="Add assets and import/sync vulnerability data to see risk." />
              ) : (
                <ol className="space-y-2">
                  {data.top_risky_assets.map((asset, index) => (
                    <li key={asset.asset_id} className="rounded border border-border px-3 py-2">
                      <div className="flex items-center justify-between gap-2">
                        <Link to={`/assets/${asset.asset_id}`} className="truncate font-mono text-xs text-slate-200 hover:text-accent">
                          {index + 1}. {asset.hostname}
                        </Link>
                        <span className="rounded border px-1.5 py-0.5 font-mono text-[10px]" style={{ color: severityColor(asset.criticality), borderColor: `${severityColor(asset.criticality)}55` }}>
                          {asset.criticality}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-[10px] text-slate-500">
                        risk {asset.risk_score.toFixed(1)} · open {asset.open_findings} · KEV {asset.kev_findings}
                      </p>
                    </li>
                  ))}
                </ol>
              )}
            </Panel>

            <Panel title="Response metrics" subtitle="MTTA / MTTC / MTTR by severity (hours)">
              <div className="grid gap-4 sm:grid-cols-3">
                {(["mtta", "mttc", "mttr"] as const).map((key) => {
                  const metric = data[key];
                  return (
                    <div key={key}>
                      <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">{key}</p>
                      <p className="mt-1 font-mono text-xl font-bold text-slate-100">{formatHours(metric.overall_hours)}</p>
                      <ul className="mt-2 space-y-1 font-mono text-[10px] text-slate-500">
                        {Object.entries(metric.by_severity).map(([sev, value]) => (
                          <li key={sev} className="flex justify-between gap-2">
                            <span style={{ color: severityColor(sev) }}>{sev}</span>
                            <span>
                              {formatHours(value.avg_hours)} ({value.count})
                            </span>
                          </li>
                        ))}
                        {Object.keys(metric.by_severity).length === 0 && <li>No samples yet</li>}
                      </ul>
                    </div>
                  );
                })}
              </div>
              <p className="mt-4 border-t border-border pt-3 font-mono text-[10px] text-slate-600">
                MTTA = detection → investigating · MTTC = detection → contained · MTTR = detection → resolved
              </p>
            </Panel>

            <Panel
              title="Recent alerts"
              subtitle="Live detections, including SIMULATED simulator alerts"
              actions={<Link to="/simulator" className="font-mono text-[10px] text-accent hover:underline">SIMULATOR →</Link>}
            >
              {alertsQuery.isPending && <LoadingBlock label="Loading alerts..." />}
              {alertsQuery.data && alertsQuery.data.length === 0 && (
                <EmptyState title="No alerts recorded" body="Alerts appear when detection rules fire or the simulator runs." />
              )}
              <ul className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {(alertsQuery.data ?? []).map((alert) => (
                  <li key={alert.id} className="rounded border border-border px-3 py-2">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-xs font-medium text-slate-200">{alert.title}</p>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {alert.is_simulated && <SimulatedBadge />}
                        <SeverityBadge severity={alert.severity} />
                      </div>
                    </div>
                    <p className="mt-1 font-mono text-[10px] text-slate-500">
                      {formatDateTime(alert.triggered_at)} · rule {alert.rule}
                      {alert.incident_id && (
                        <>
                          {" · "}
                          <Link to={`/incidents/${alert.incident_id}`} className="text-accent hover:underline">
                            view incident
                          </Link>
                        </>
                      )}
                    </p>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Security recommendations" subtitle="Prioritized actions from real findings and training state">
              {!data.recommendations || data.recommendations.length === 0 ? (
                <EmptyState title="No recommendations" body="The posture is clean for the current data." />
              ) : (
                <ul className="space-y-2">
                  {data.recommendations.map((rec) => (
                    <li key={rec.id} className="rounded border border-border px-3 py-2">
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-xs font-medium text-slate-200">{rec.title}</p>
                        <div className="flex shrink-0 items-center gap-1.5">
                          {rec.basis === "simulation" && <SimulatedBadge />}
                          <SeverityBadge severity={rec.priority} />
                        </div>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-500">{rec.detail}</p>
                      <Link to={rec.link} className="mt-1 inline-block font-mono text-[10px] text-accent hover:underline">Open →</Link>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel
              title="Simulation activity"
              subtitle="Malware Lab, exercises and website attack runs"
              actions={<SimulatedBadge />}
            >
              {data.simulation_activity ? (
                <div className="space-y-3">
                  <div className="grid grid-cols-3 gap-2 text-center">
                    <div className="rounded border border-border py-2">
                      <p className="font-mono text-lg font-bold text-slate-100">{data.simulation_activity.total}</p>
                      <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">runs</p>
                    </div>
                    <div className="rounded border border-border py-2">
                      <p className="font-mono text-lg font-bold text-accent">{data.simulation_activity.completed}</p>
                      <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">completed</p>
                    </div>
                    <div className="rounded border border-border py-2">
                      <p className="font-mono text-lg font-bold text-slate-100">{data.simulation_activity.average_percent ?? "—"}{data.simulation_activity.average_percent !== null ? "%" : ""}</p>
                      <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">avg score</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5 font-mono text-[10px] text-slate-400">
                    <span className="inline-flex items-center gap-1 rounded border border-border px-2 py-0.5"><Bug className="size-3 text-accent" /> malware {data.simulation_activity.by_module.malware ?? 0}</span>
                    <span className="inline-flex items-center gap-1 rounded border border-border px-2 py-0.5"><Crosshair className="size-3 text-accent" /> exercises {data.simulation_activity.by_module.exercise ?? 0}</span>
                    <span className="inline-flex items-center gap-1 rounded border border-border px-2 py-0.5"><Globe className="size-3 text-accent" /> website {data.simulation_activity.by_module.website_attack ?? 0}</span>
                  </div>
                  {data.simulation_activity.recent.length === 0 ? (
                    <EmptyState title="No simulations yet" body="Start a malware scenario, exercise or website attack simulation." />
                  ) : (
                    <ul className="space-y-1.5">
                      {data.simulation_activity.recent.map((item) => (
                        <li key={item.id} className="flex items-center justify-between gap-2 rounded border border-border px-2.5 py-1.5 text-[11px]">
                          <span className="truncate text-slate-300">{item.title}</span>
                          <span className="shrink-0 font-mono text-[10px] text-slate-500">{item.status === "completed" ? `${item.percent ?? 0}%` : item.status}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <Link to="/simulation-history" className="inline-block font-mono text-[10px] text-accent hover:underline">SIMULATION HISTORY →</Link>
                </div>
              ) : null}
            </Panel>

            <Panel title="Threat intelligence" subtitle="Real NVD CVE and CISA KEV data in the local catalog">
              {data.threat_intel ? (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-2">
                    <div className="rounded border border-border p-3">
                      <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-wider text-slate-500"><Bug className="size-3 text-accent" /> CVEs</p>
                      <p className="mt-1 font-mono text-2xl font-bold text-slate-100">{data.threat_intel.total_cves.toLocaleString()}</p>
                    </div>
                    <div className="rounded border border-border p-3">
                      <p className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-wider text-slate-500"><AlertTriangle className="size-3 text-severity-high" /> CISA KEV</p>
                      <p className="mt-1 font-mono text-2xl font-bold text-severity-high">{data.threat_intel.kev_count.toLocaleString()}</p>
                    </div>
                  </div>
                  <p className="font-mono text-[10px] text-slate-500">last successful sync: {data.threat_intel.last_sync_at ? formatDateTime(data.threat_intel.last_sync_at) : "not recorded"}</p>
                  <ul className="space-y-1 font-mono text-[10px] text-slate-500">
                    {data.threat_intel.recent_syncs.map((sync, index) => (
                      <li key={`${sync.source}-${index}`} className="flex items-center justify-between gap-2">
                        <span className="truncate">{sync.source}</span>
                        <span className={sync.status === "success" ? "text-accent" : sync.status === "failed" ? "text-severity-high" : "text-slate-400"}>{sync.status}</span>
                      </li>
                    ))}
                  </ul>
                  <p className="font-mono text-[9px] text-slate-600">{data.threat_intel.source}</p>
                </div>
              ) : null}
            </Panel>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="MITRE ATT&CK coverage" subtitle={data.mitre_coverage?.note ?? "Recorded events in range"}>
              {data.mitre_coverage && (
                <>
                  <p className="mb-2 font-mono text-[10px] text-slate-500">
                    <span className="text-accent">{data.mitre_coverage.covered_tactics}</span> / {data.mitre_coverage.total_tactics} enterprise tactics observed
                  </p>
                  <div className="grid grid-cols-2 gap-1.5">
                    {data.mitre_coverage.tactics.map((tactic) => (
                      <div
                        key={tactic.tactic}
                        className="rounded border px-2 py-1.5"
                        style={{
                          borderColor: tactic.covered ? "rgba(0,255,156,0.35)" : undefined,
                          backgroundColor: tactic.covered ? "rgba(0,255,156,0.06)" : undefined,
                        }}
                        title={`real events: ${tactic.real_events}, simulated events: ${tactic.simulated_events}`}
                      >
                        <p className={`truncate text-[11px] ${tactic.covered ? "text-slate-200" : "text-slate-600"}`}>{tactic.tactic}</p>
                        <p className="font-mono text-[9px] text-slate-500">
                          {tactic.real_events > 0 && <span className="text-severity-info">real {tactic.real_events} </span>}
                          {tactic.simulated_events > 0 && <span className="text-severity-medium">sim {tactic.simulated_events}</span>}
                          {!tactic.covered && <span>not observed</span>}
                        </p>
                      </div>
                    ))}
                  </div>
                  {data.mitre_coverage.techniques.length > 0 && (
                    <div className="mt-3 border-t border-border pt-2">
                      <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Top techniques</p>
                      <ul className="mt-1 space-y-0.5 font-mono text-[10px] text-slate-400">
                        {data.mitre_coverage.techniques.slice(0, 6).map((tech) => (
                          <li key={`${tech.technique}-${tech.is_simulated ? "sim" : "real"}`} className="flex justify-between gap-2">
                            <span className="truncate">{tech.technique} {tech.is_simulated && <span className="text-severity-medium">SIM</span>}</span>
                            <span>{tech.count}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </>
              )}
            </Panel>

            <Panel
              title="Security event timeline"
              subtitle="Latest recorded events in the organization (real and SIMULATED kept distinct)"
              className="lg:col-span-2"
              actions={<Link to="/simulator" className="font-mono text-[10px] text-accent hover:underline">SIMULATOR →</Link>}
            >
              {!data.recent_events || data.recent_events.length === 0 ? (
                <EmptyState title="No events recorded" body="Events appear from the simulator and real telemetry." />
              ) : (
                <ol className="relative max-h-80 space-y-2 overflow-y-auto border-l border-border pl-4 pr-1">
                  {data.recent_events.map((event) => (
                    <li key={event.id} className="relative rounded border border-border px-3 py-2">
                      <span className="absolute -left-[21px] top-3 size-2 rounded-full" style={{ backgroundColor: event.is_simulated ? "#FFC93C" : "#38BDF8" }} />
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-xs text-slate-200">{event.message ?? event.event_type ?? "event"}</p>
                        <div className="flex shrink-0 items-center gap-1.5">
                          {event.is_simulated && <SimulatedBadge />}
                          <SeverityBadge severity={event.severity} />
                        </div>
                      </div>
                      <p className="mt-1 flex flex-wrap items-center gap-x-2 font-mono text-[10px] text-slate-500">
                        <span className="inline-flex items-center gap-1"><Radio className="size-3" /> {formatDateTime(event.occurred_at)}</span>
                        {event.asset_hostname && <span>asset {event.asset_hostname}</span>}
                        {event.mitre_technique && <span>{event.mitre_technique}</span>}
                        {event.scenario_id && <span>scenario {event.scenario_id}</span>}
                        {event.is_simulated && <span className="text-severity-medium">source {event.source}</span>}
                      </p>
                    </li>
                  ))}
                </ol>
              )}
              <p className="mt-3 flex items-center gap-1.5 font-mono text-[10px] text-slate-600">
                <Activity className="size-3" /> Real telemetry and simulated activity are labeled separately and never merged into real risk metrics.
              </p>
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
