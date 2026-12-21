import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Eye, GitCompare, History, Trash2, Trophy } from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { CompareResult, SimulationSessionSummary } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, LoadingBlock, Modal, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

const MODULE_LABELS: Record<string, string> = {
  malware: "Malware Lab",
  exercise: "Exercise",
  website_attack: "Website Attack",
};

const MODULE_LINKS: Record<string, string> = {
  malware: "/malware-lab",
  exercise: "/exercises",
  website_attack: "/website-attack",
};

function scoreColor(percent: number): string {
  if (percent >= 80) return "#00FF9C";
  if (percent >= 50) return "#FFC93C";
  return "#FF3B4E";
}

export function SimulationHistoryPage() {
  const queryClient = useQueryClient();
  const hasPermission = useAuth((state) => state.hasPermission);
  const [moduleFilter, setModuleFilter] = useState("all");
  const [selected, setSelected] = useState<string[]>([]);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const sessionsQuery = useQuery({
    queryKey: ["lab-sessions"],
    queryFn: async () => (await apiClient.get<SimulationSessionSummary[]>("/lab/sessions", { params: { limit: 200 } })).data,
  });

  const detailQuery = useQuery({
    queryKey: ["lab-session", detailId],
    queryFn: async () => (await apiClient.get<SimulationSessionSummary>(`/lab/sessions/${detailId}`)).data,
    enabled: Boolean(detailId),
  });

  const compareQuery = useQuery({
    queryKey: ["lab-compare", selected],
    queryFn: async () => (await apiClient.get<CompareResult>("/lab/sessions/compare", { params: { ids: selected.join(",") } })).data,
    enabled: selected.length >= 2,
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["lab-sessions"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => { await apiClient.delete(`/lab/sessions/${id}`); },
    onSuccess: () => { setError(null); setMessage("Simulation deleted from history."); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not delete the simulation.")),
  });

  const clearMutation = useMutation({
    mutationFn: async () => (await apiClient.delete<{ deleted: number }>("/lab/sessions")).data,
    onSuccess: (data) => {
      setError(null);
      setMessage(`Deleted ${data.deleted} simulation record(s).`);
      setSelected([]);
      setDetailId(null);
      refresh();
    },
    onError: (err) => setError(apiErrorMessage(err, "Could not clear history.")),
  });

  const sessions = sessionsQuery.data ?? [];
  const filtered = sessions.filter((s) => moduleFilter === "all" || s.module === moduleFilter);
  const completed = sessions.filter((s) => s.status === "completed");
  const percents = completed.map((s) => s.percent ?? 0);
  const average = percents.length ? Math.round((percents.reduce((a, b) => a + b, 0) / percents.length) * 10) / 10 : null;
  const best = percents.length ? Math.max(...percents) : null;

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id);
      if (prev.length >= 4) return prev;
      return [...prev, id];
    });
  };

  const detail = detailQuery.data;
  const result = detail?.result;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Operations</p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100">
            Simulation History <SimulatedBadge />
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            All completed simulations and exercises for your organization only. Open details, compare up to four runs, download PDF reports and delete history. Website simulations are always labeled SIMULATED; passive analyses are observations, not attacks.
          </p>
        </div>
        {hasPermission("simulator:reset") && (
          <ActionButton
            variant="danger"
            disabled={clearMutation.isPending || sessions.length === 0}
            onClick={() => {
              if (window.confirm("Delete ALL simulation history for your organization? This cannot be undone. Real vulnerability data is not affected.")) clearMutation.mutate();
            }}
          >
            <Trash2 className="size-3.5" /> Clear all history
          </ActionButton>
        )}
      </header>

      <ErrorNote message={error} />
      {message && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{message}</div>}

      <div className="grid gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-border bg-surface-raised p-4">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Total runs</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-100">{sessions.length}</p>
        </div>
        <div className="rounded-lg border border-border bg-surface-raised p-4">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Completed</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-100">{completed.length}</p>
        </div>
        <div className="rounded-lg border border-border bg-surface-raised p-4">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Average score</p>
          <p className="mt-1 font-mono text-2xl font-bold text-accent">{average ?? "—"}%</p>
        </div>
        <div className="rounded-lg border border-border bg-surface-raised p-4">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Best score</p>
          <p className="mt-1 font-mono text-2xl font-bold text-accent">{best ?? "—"}%</p>
        </div>
      </div>

      <Panel
        title="Recorded simulations"
        subtitle="Select 2-4 runs to compare performance"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select value={moduleFilter} onChange={(e) => setModuleFilter(e.target.value)} className="h-8 w-40 text-[11px]" aria-label="Filter by module">
              <option value="all">All modules</option>
              <option value="malware">Malware Lab</option>
              <option value="exercise">Exercises</option>
              <option value="website_attack">Website Attack</option>
            </Select>
            {selected.length >= 2 && (
              <ActionButton variant="primary" onClick={() => compareQuery.refetch()}>
                <GitCompare className="size-3.5" /> Compare ({selected.length})
              </ActionButton>
            )}
          </div>
        }
      >
        {sessionsQuery.isPending && <LoadingBlock />}
        {sessionsQuery.isError && <ErrorNote message="Could not load simulation history." />}
        {!sessionsQuery.isPending && filtered.length === 0 && (
          <div className="space-y-3">
            <EmptyState title="No simulations recorded yet" body="Run a malware scenario, an exercise or a website attack simulation." />
            <div className="flex flex-wrap justify-center gap-2">
              <Link to="/malware-lab" className="rounded border border-border px-3 py-1.5 font-mono text-[10px] uppercase text-accent hover:bg-surface-overlay">Malware Lab</Link>
              <Link to="/exercises" className="rounded border border-border px-3 py-1.5 font-mono text-[10px] uppercase text-accent hover:bg-surface-overlay">Exercises</Link>
              <Link to="/website-attack" className="rounded border border-border px-3 py-1.5 font-mono text-[10px] uppercase text-accent hover:bg-surface-overlay">Website Attack</Link>
            </div>
          </div>
        )}
        {filtered.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[9px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-2">Compare</th>
                  <th className="py-2 pr-2">Simulation</th>
                  <th className="py-2 pr-2">Module</th>
                  <th className="py-2 pr-2">Difficulty</th>
                  <th className="py-2 pr-2">Status</th>
                  <th className="py-2 pr-2">Score</th>
                  <th className="py-2 pr-2">Result</th>
                  <th className="py-2 pr-2">Completed</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((session) => {
                  const percent = session.percent ?? (session.max_score ? Math.round((session.score / session.max_score) * 100) : 0);
                  const isWebsite = session.module === "website_attack";
                  return (
                    <tr key={session.id} className={cn("border-b border-border/60 align-top", selected.includes(session.id) && "bg-accent/5")}>
                      <td className="py-2.5 pr-2">
                        <input
                          type="checkbox"
                          checked={selected.includes(session.id)}
                          onChange={() => toggleSelect(session.id)}
                          disabled={session.status !== "completed"}
                          aria-label={`Select ${session.title} for comparison`}
                          className="accent-emerald-400"
                        />
                      </td>
                      <td className="py-2.5 pr-2">
                        <p className="font-medium text-slate-200">{session.title}</p>
                        <p className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[9px] text-slate-600">
                          <SimulatedBadge /> <span>{session.scenario_id}</span>
                        </p>
                      </td>
                      <td className="py-2.5 pr-2 font-mono text-[10px] text-slate-400">{MODULE_LABELS[session.module] ?? session.module}</td>
                      <td className="py-2.5 pr-2 font-mono text-[10px] capitalize text-slate-400">{session.difficulty}</td>
                      <td className="py-2.5 pr-2"><StatusPill status={session.status} /></td>
                      <td className="py-2.5 pr-2 font-mono text-[11px] tabular-nums" style={{ color: scoreColor(percent) }}>
                        {isWebsite ? `${session.score}/${session.max_score}` : `${session.score}/${session.max_score}`}
                      </td>
                      <td className="py-2.5 pr-2 font-mono text-[11px] tabular-nums" style={{ color: scoreColor(percent) }}>
                        {percent}% {session.grade ? `· ${session.grade}` : ""}
                      </td>
                      <td className="py-2.5 pr-2 font-mono text-[10px] text-slate-500">{formatDateTime(session.completed_at ?? session.started_at)}</td>
                      <td className="py-2.5 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1">
                          <ActionButton className="h-7 px-2" onClick={() => setDetailId(session.id)} disabled={session.status !== "completed"}>
                            <Eye className="size-3" /> Open
                          </ActionButton>
                          {session.status === "completed" && (
                            <ActionButton className="h-7 px-2" onClick={() => void downloadAuthenticatedFile(`/lab/sessions/${session.id}/report.pdf`, `blacktrace-simulation-${session.scenario_id}.pdf`)}>
                              <Download className="size-3" /> PDF
                            </ActionButton>
                          )}
                          {hasPermission("simulator:write") && (
                            <ActionButton
                              variant="ghost"
                              className="h-7 px-2 text-severity-critical"
                              onClick={() => { if (window.confirm("Delete this simulation from history?")) deleteMutation.mutate(session.id); }}
                            >
                              <Trash2 className="size-3" />
                            </ActionButton>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selected.length >= 2 && compareQuery.data && (
        <Panel title="Comparison" subtitle={`${compareQuery.data.note} Best ${compareQuery.data.best_percent}% · average ${compareQuery.data.average_percent}%`} actions={<ActionButton onClick={() => setSelected([])}>Clear selection</ActionButton>}>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {compareQuery.data.sessions.map((item) => (
              <div key={item.id} className="rounded-md border border-border bg-surface-base p-3">
                <div className="flex items-start justify-between gap-2">
                  <p className="text-xs font-medium text-slate-200">{item.title}</p>
                  <Trophy className="size-3.5 text-accent" />
                </div>
                <p className="mt-1 font-mono text-[9px] uppercase text-slate-500">{MODULE_LABELS[item.module] ?? item.module} · {item.difficulty}</p>
                <p className="mt-2 font-mono text-2xl font-bold" style={{ color: scoreColor(item.percent) }}>{item.percent}%</p>
                <div className="mt-1.5 h-1.5 overflow-hidden rounded bg-surface-overlay">
                  <div className="h-full" style={{ width: `${item.percent}%`, backgroundColor: scoreColor(item.percent) }} />
                </div>
                <p className="mt-2 font-mono text-[10px] text-slate-500">{item.score}/{item.max_score} pts · grade {item.grade ?? "—"}</p>
                {item.elapsed_seconds !== null && <p className="font-mono text-[10px] text-slate-600">time {item.elapsed_seconds}s</p>}
                {item.achievements.length > 0 && <p className="mt-1 text-[10px] text-accent">{item.achievements.join(", ")}</p>}
              </div>
            ))}
          </div>
        </Panel>
      )}
      {selected.length >= 2 && compareQuery.isLoading && <LoadingBlock label="Comparing simulations..." />}
      {selected.length >= 2 && compareQuery.isError && <ErrorNote message={apiErrorMessage(compareQuery.error, "Could not compare selected simulations.")} />}

      <Modal open={Boolean(detailId)} onClose={() => setDetailId(null)} title="Simulation details" width="max-w-4xl">
        {detailQuery.isPending && <LoadingBlock />}
        {detail && detail.status !== "completed" && (
          <EmptyState title={`Status: ${detail.status}`} body="This simulation was not completed. Start a new run to get a graded report." />
        )}
        {detail && result && detail.status === "completed" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="flex flex-wrap items-center gap-2 text-lg font-semibold text-slate-100">{detail.title} <SimulatedBadge /></h3>
                <p className="mt-1 font-mono text-[10px] text-slate-500">
                  {MODULE_LABELS[detail.module] ?? detail.module} · {detail.difficulty} · completed {formatDateTime(detail.completed_at)}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <ActionButton variant="primary" onClick={() => void downloadAuthenticatedFile(`/lab/sessions/${detail.id}/report.pdf`, `blacktrace-simulation-${detail.scenario_id}.pdf`)}>
                  <Download className="size-3.5" /> Download PDF
                </ActionButton>
                {detail.module !== "website_attack" && MODULE_LINKS[detail.module] && (
                  <Link to={MODULE_LINKS[detail.module]} className="inline-flex h-8 items-center rounded-md border border-border px-3 text-xs text-slate-200 hover:bg-surface-overlay">Open module</Link>
                )}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-4">
              <div className="rounded border border-border bg-surface-base p-3">
                <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Score</p>
                <p className="mt-1 font-mono text-2xl font-bold" style={{ color: scoreColor(result.percent ?? 0) }}>{result.percent ?? 0}%</p>
                <p className="font-mono text-[10px] text-slate-500">{detail.score}/{detail.max_score} · grade {result.grade ?? "—"}</p>
              </div>
              <div className="rounded border border-border bg-surface-base p-3 sm:col-span-3">
                <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Summary</p>
                <p className="mt-1 text-xs text-slate-300">{result.summary}</p>
                <p className="mt-1.5 font-mono text-[9px] text-slate-600">{result.note}</p>
                {result.achievements && result.achievements.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {result.achievements.map((a) => <span key={a.id} title={a.description} className="rounded-full border border-accent/40 bg-accent/10 px-2 py-0.5 font-mono text-[9px] text-accent">{a.title}</span>)}
                  </div>
                )}
              </div>
            </div>

            {detail.target_url && (
              <div className="rounded border border-border bg-surface-base p-3 text-xs">
                <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Target</p>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-300">{detail.target_url}</p>
                {result.analysis && (
                  <p className="mt-1 font-mono text-[10px] text-slate-500">Passive risk: {result.analysis.risk_level} ({result.analysis.risk_score}/100) · {result.analysis.findings_count} finding(s)</p>
                )}
              </div>
            )}

            {result.analysis && result.analysis.findings.length > 0 && (
              <div>
                <p className="mb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Passive findings</p>
                <ul className="space-y-1.5">
                  {result.analysis.findings.map((f) => (
                    <li key={f.id} className="flex items-start justify-between gap-2 rounded border border-border px-2.5 py-2 text-[11px]">
                      <span className="text-slate-300">{f.title} <span className="text-slate-600">· {f.category}</span></span>
                      <SeverityBadge severity={f.severity} />
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {Array.isArray(result.tasks) && result.tasks.length > 0 && (
              <div>
                <p className="mb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Detected threats & answers</p>
                <div className="space-y-2">
                  {result.tasks.map((task, idx) => (
                    <div key={task.task_id} className="rounded border border-border p-2.5 text-[11px]">
                      <div className="flex items-start justify-between gap-2">
                        <p className="font-medium text-slate-200">Q{idx + 1}. {task.prompt}</p>
                        <span className="shrink-0 font-mono text-[10px]" style={{ color: task.is_correct ? "#00FF9C" : "#FF8A3D" }}>{task.is_correct ? "correct" : "missed"} · {task.points_awarded}/{task.points}</span>
                      </div>
                      <p className="mt-1 text-slate-500">Correct: {task.correct_labels.join("; ")}</p>
                      <p className="mt-1 text-slate-600">{task.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {Array.isArray(result.containment) && result.containment.length > 0 && (
              <div>
                <p className="mb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Containment actions taken</p>
                <ul className="space-y-1.5">
                  {result.containment.filter((c) => c.selected).map((c) => (
                    <li key={c.id} className="rounded border border-border px-2.5 py-2 text-[11px]">
                      <span className="font-medium text-slate-200">{c.label}</span>
                      <span className="ml-2 font-mono text-[9px] uppercase" style={{ color: c.correct ? "#00FF9C" : "#FF8A3D" }}>{c.correct ? "recommended" : "not recommended"}</span>
                      <p className="mt-1 text-slate-500">{c.explanation}</p>
                    </li>
                  ))}
                  {result.containment.every((c) => !c.selected) && <li className="font-mono text-[10px] text-slate-600">No containment actions selected.</li>}
                </ul>
              </div>
            )}

            {detail.module === "website_attack" && Array.isArray(result.stages) && (
              <div>
                <p className="mb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Hypothetical attack timeline (SIMULATED)</p>
                <ol className="space-y-1.5 text-[11px]">
                  {(result.stages as Array<{ order?: number; name?: string; description?: string; risk_level?: string }>).map((s, i) => (
                    <li key={i} className="rounded border border-border px-2.5 py-2">
                      <span className="font-mono text-[9px] text-slate-600">{String(s.order ?? i + 1).padStart(2, "0")}</span>{" "}
                      <span className="font-medium text-slate-200">{s.name}</span>{" "}
                      <span className="text-slate-500">· {s.description}</span>
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>
        )}
      </Modal>

      <p className="flex items-center gap-1.5 font-mono text-[10px] text-slate-600">
        <History className="size-3.5" /> History is isolated per organization. Reports are generated from saved session results.
      </p>
    </div>
  );
}
