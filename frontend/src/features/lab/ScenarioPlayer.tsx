import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle, ArrowLeft, CheckCircle2, ChevronRight, Download, FileText, Flag, Play, RotateCcw, ShieldCheck, SkipForward, Terminal, Trophy, XCircle } from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import type { ScenarioContent, SimulationReport, SimulationSessionSummary } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge } from "@/components/shared/badges";
import { ActionButton, ErrorNote } from "@/components/shared/ui";
import { ScenarioVisual } from "@/features/lab/ScenarioVisual";
import { cn } from "@/lib/utils";

const STAGE_INTERVAL_MS = 4200;

type Phase = "briefing" | "play" | "investigate" | "report";

export function ScenarioPlayer({
  content,
  module,
  backTo,
  backLabel,
}: {
  content: ScenarioContent;
  module: "malware" | "exercise";
  backTo: string;
  backLabel: string;
}) {
  const [phase, setPhase] = useState<Phase>("briefing");
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [stageIndex, setStageIndex] = useState(0);
  const [visited, setVisited] = useState<number[]>([0]);
  const [playing, setPlaying] = useState(false);
  const [answers, setAnswers] = useState<Record<string, number[]>>({});
  const [containment, setContainment] = useState<string[]>([]);
  const [report, setReport] = useState<SimulationSessionSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const startedAt = useRef<number>(Date.now());

  const stages = content.stages;
  const color = content.color;
  const accent = content.accent;

  useEffect(() => {
    if (!playing || phase !== "play") return;
    if (stageIndex >= stages.length - 1) {
      setPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => {
      setStageIndex((prev) => {
        const next = Math.min(prev + 1, stages.length - 1);
        setVisited((v) => (v.includes(next) ? v : [...v, next]));
        return next;
      });
    }, STAGE_INTERVAL_MS);
    return () => window.clearTimeout(timer);
  }, [playing, phase, stageIndex, stages.length]);

  const currentStage = stages[stageIndex];
  const stageAlerts = useMemo(() => {
    const rows: Array<{ stage: string; rule: string; title: string; severity: string; description: string }> = [];
    visited.forEach((idx) => {
      const st = stages[idx];
      if (!st) return;
      st.alerts.forEach((alert) => rows.push({ stage: st.name, ...alert }));
    });
    return rows;
  }, [stages, visited]);

  const transcript = useMemo(
    () => visited.flatMap((idx) => (stages[idx]?.telemetry ?? []).map((line) => ({ stage: idx + 1, line }))),
    [stages, visited],
  );

  const startSimulation = async () => {
    setError(null);
    setBusy(true);
    try {
      const endpoint = module === "malware" ? `/lab/malware/${content.id}/sessions` : `/lab/exercises/${content.id}/sessions`;
      const { data } = await apiClient.post<{ session: SimulationSessionSummary }>(endpoint, { difficulty: content.difficulty });
      setSessionId(data.session.id);
      startedAt.current = Date.now();
      setPhase("play");
      setStageIndex(0);
      setVisited([0]);
      setPlaying(true);
    } catch (err) {
      setError(apiErrorMessage(err, "Could not start the simulation."));
    } finally {
      setBusy(false);
    }
  };

  const toggleAnswer = (taskId: string, optionIndex: number, type: string) => {
    setAnswers((prev) => {
      const selected = prev[taskId] ?? [];
      if (type === "multi") {
        return { ...prev, [taskId]: selected.includes(optionIndex) ? selected.filter((v) => v !== optionIndex) : [...selected, optionIndex] };
      }
      return { ...prev, [taskId]: [optionIndex] };
    });
  };

  const toggleContainment = (id: string) => {
    setContainment((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const submit = async () => {
    if (!sessionId) return;
    setError(null);
    setBusy(true);
    try {
      const payload = {
        answers: content.tasks.map((task) => ({ task_id: task.id, selected: answers[task.id] ?? [] })),
        containment,
        elapsed_seconds: Math.round((Date.now() - startedAt.current) / 1000),
      };
      const { data } = await apiClient.post<SimulationSessionSummary>(`/lab/sessions/${sessionId}/submit`, payload);
      setReport(data);
      setPhase("report");
    } catch (err) {
      setError(apiErrorMessage(err, "Could not submit the simulation."));
    } finally {
      setBusy(false);
    }
  };

  const reset = () => {
    setPhase("briefing");
    setSessionId(null);
    setReport(null);
    setAnswers({});
    setContainment([]);
    setStageIndex(0);
    setVisited([0]);
    setPlaying(false);
    setError(null);
  };

  const answeredCount = Object.values(answers).filter((v) => v.length > 0).length;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link to={backTo} className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-[0.2em] text-slate-500 hover:text-accent">
            <ArrowLeft className="size-3" /> {backLabel}
          </Link>
          <h1 className="mt-2 flex flex-wrap items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100">
            {content.title}
            <SimulatedBadge />
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">{content.tagline}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded border px-2 py-1 font-mono text-[10px] uppercase tracking-wider" style={{ borderColor: `${color}66`, color }}>
            {content.category}
          </span>
          <SeverityBadge severity={content.severity} />
          <span className="rounded border border-border px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
            {content.difficulty}
          </span>
          {content.difficulty_multiplier && content.difficulty_multiplier > 1 && (
            <span className="rounded border border-accent/40 bg-accent/10 px-2 py-1 font-mono text-[10px] text-accent">
              {content.difficulty_multiplier}x score
            </span>
          )}
        </div>
      </header>

      <ErrorNote message={error} />

      {phase === "briefing" && (
        <div className="grid gap-4 lg:grid-cols-3">
          <Panel title="Scenario briefing" className="lg:col-span-2">
            <ScenarioVisual visual={content.visual} color={color} accent={accent} />
            <p className="mt-4 text-sm leading-relaxed text-slate-300">{content.description}</p>
            <div className="mt-4 flex flex-wrap gap-2">
              {content.mitre.map((m) => (
                <span key={`${m.tactic}-${m.technique}`} className="rounded border border-border bg-surface-base px-2 py-1 font-mono text-[10px] text-slate-400" title={`${m.tactic} / ${m.technique} - ${m.name}`}>
                  <span className="text-accent">{m.technique}</span> {m.name}
                </span>
              ))}
            </div>
            <div className="mt-5 grid gap-4 sm:grid-cols-2">
              <div>
                <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">Learning objectives</p>
                <ul className="mt-2 list-inside list-disc space-y-1 text-xs text-slate-400">
                  {content.learning_objectives.map((obj) => <li key={obj}>{obj}</li>)}
                </ul>
              </div>
              <div>
                <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">What you will do</p>
                <ol className="mt-2 list-inside list-decimal space-y-1 text-xs text-slate-400">
                  <li>Watch {stages.length} simulated attack stages and collect telemetry.</li>
                  <li>Investigate {content.tasks.length} questions about indicators and response.</li>
                  <li>Choose the right containment actions from {content.containment.length} options.</li>
                  <li>Get a graded incident report and achievements.</li>
                </ol>
              </div>
            </div>
            <div className="mt-5 flex flex-wrap items-center gap-3">
              <ActionButton variant="primary" disabled={busy} onClick={() => void startSimulation()} className="h-10 px-4">
                <Play className="size-4" /> {busy ? "Preparing..." : "Start simulation"}
              </ActionButton>
              <p className="font-mono text-[10px] text-slate-600">
                Max score {content.max_score ?? "—"} · Safe scripted exercise · No real system is touched
              </p>
            </div>
          </Panel>
          <div className="space-y-4">
            {content.evidence.length > 0 && (
              <Panel title={module === "exercise" ? "Evidence" : "Scenario artifacts"}>
                <dl className="space-y-2 text-xs">
                  {content.evidence.map((item) => (
                    <div key={`${item.label}-${item.value}`} className="rounded border border-border bg-surface-base px-2.5 py-2">
                      <dt className="font-mono text-[9px] uppercase tracking-wider text-slate-500">{item.label}</dt>
                      <dd className="mt-0.5 break-words font-mono text-[10.5px] text-slate-300">{item.value}</dd>
                    </div>
                  ))}
                </dl>
              </Panel>
            )}
            {module === "malware" && (
              <Panel title="Simulated artifacts">
                <div className="space-y-2 text-[10.5px]">
                  {content.artifacts.files && content.artifacts.files.length > 0 && (
                    <div><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Files</p><ul className="mt-1 space-y-0.5 font-mono text-slate-400">{content.artifacts.files.map((f) => <li key={f} className="break-all">{f}</li>)}</ul></div>
                  )}
                  {content.artifacts.processes && content.artifacts.processes.length > 0 && (
                    <div><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Processes</p><ul className="mt-1 space-y-0.5 font-mono text-slate-400">{content.artifacts.processes.map((f) => <li key={f} className="break-all">{f}</li>)}</ul></div>
                  )}
                  {content.artifacts.connections && content.artifacts.connections.length > 0 && (
                    <div><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Connections</p><ul className="mt-1 space-y-0.5 font-mono text-slate-400">{content.artifacts.connections.map((f) => <li key={f} className="break-all">{f}</li>)}</ul></div>
                  )}
                </div>
              </Panel>
            )}
            <Panel title="Threat severity & detection">
              <p className="text-xs text-slate-400">Severity: <SeverityBadge severity={content.severity} /></p>
              <ul className="mt-3 space-y-1.5 text-[11px] text-slate-400">
                {content.detections.slice(0, 3).map((d) => <li key={d} className="flex gap-1.5"><ShieldCheck className="mt-0.5 size-3 shrink-0 text-accent" />{d}</li>)}
              </ul>
            </Panel>
          </div>
        </div>
      )}

      {phase === "play" && currentStage && (
        <div className="space-y-4">
          <Panel
            title="Live simulation"
            subtitle={`${module === "malware" ? "Malware lab" : "Exercise"} · stage ${stageIndex + 1} of ${stages.length} · all events are SIMULATED`}
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <ActionButton onClick={() => setPlaying((p) => !p)} disabled={stageIndex >= stages.length - 1 && !playing}>
                  {playing ? "Pause" : "Play"}
                </ActionButton>
                <ActionButton onClick={() => { setVisited(stages.map((_, i) => i)); setStageIndex(stages.length - 1); setPlaying(false); }}>
                  Skip <SkipForward className="size-3" />
                </ActionButton>
                <ActionButton variant="primary" onClick={() => { setPlaying(false); setPhase("investigate"); }}>
                  Investigate <ChevronRight className="size-3.5" />
                </ActionButton>
              </div>
            }
          >
            <div className="grid gap-4 lg:grid-cols-5">
              <div className="space-y-3 lg:col-span-2">
                <ScenarioVisual visual={content.visual} color={color} accent={accent} />
                <ol className="space-y-1.5">
                  {stages.map((st, idx) => {
                    const isVisited = visited.includes(idx);
                    const active = idx === stageIndex;
                    return (
                      <li key={st.id}>
                        <button
                          type="button"
                          onClick={() => { setStageIndex(idx); setVisited((v) => (v.includes(idx) ? v : [...v, idx])); setPlaying(false); }}
                          className={cn(
                            "flex w-full items-center gap-2 rounded border px-2.5 py-1.5 text-left text-[11px] transition-colors",
                            active ? "border-transparent text-slate-100" : "border-border text-slate-400 hover:bg-surface-overlay",
                          )}
                          style={active ? { borderColor: color, backgroundColor: `${color}14` } : undefined}
                        >
                          <span className="font-mono text-[9px]" style={{ color: isVisited ? color : "#475569" }}>{String(idx + 1).padStart(2, "0")}</span>
                          <span className="flex-1 truncate">{st.name}</span>
                          {isVisited && <CheckCircle2 className="size-3" style={{ color }} />}
                        </button>
                      </li>
                    );
                  })}
                </ol>
              </div>
              <div className="space-y-3 lg:col-span-3">
                <AnimatePresence mode="wait">
                  <motion.div
                    key={currentStage.id}
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -6 }}
                    transition={{ duration: 0.25 }}
                    className="rounded-md border p-3"
                    style={{ borderColor: `${color}44`, backgroundColor: "#0A0B0D" }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="font-mono text-xs uppercase tracking-[0.16em]" style={{ color }}>{currentStage.name}</h3>
                      <span className="font-mono text-[9px] text-slate-600">{stageIndex + 1}/{stages.length}</span>
                    </div>
                    <p className="mt-1.5 text-xs text-slate-400">{currentStage.description}</p>
                    <div className="mt-2 h-1 overflow-hidden rounded bg-slate-800">
                      <motion.div key={`${stageIndex}-${playing}`} className="h-full" style={{ backgroundColor: color }} initial={{ width: "0%" }} animate={{ width: "100%" }} transition={{ duration: STAGE_INTERVAL_MS / 1000, ease: "linear" }} />
                    </div>
                  </motion.div>
                </AnimatePresence>
                <div className="rounded-md border border-border bg-black/60 p-3">
                  <div className="mb-2 flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-slate-500">
                    <Terminal className="size-3" style={{ color }} /> simulated telemetry stream
                    <span className="ml-auto flex items-center gap-1 text-slate-600">{playing ? "streaming" : "paused"}<span className="inline-block h-3 w-1.5 animate-pulse bg-slate-400" /></span>
                  </div>
                  <div className="max-h-56 space-y-1 overflow-y-auto font-mono text-[10.5px] leading-relaxed">
                    {transcript.map((entry, idx) => (
                      <motion.div key={`${entry.line}-${idx}`} initial={{ opacity: 0, x: -6 }} animate={{ opacity: 1, x: 0 }} className="flex gap-2">
                        <span className="shrink-0 text-slate-600">[{String(entry.stage).padStart(2, "0")}]</span>
                        <span className="break-all" style={{ color: entry.stage === stageIndex + 1 ? "#CBD5E1" : "#64748B" }}>{entry.line}</span>
                      </motion.div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </Panel>
          <Panel title="Security alerts" subtitle="Detection rules firing during the simulation (SIMULATED)" actions={<span className="font-mono text-[10px] text-slate-500">{stageAlerts.length} alert(s)</span>}>
            {stageAlerts.length === 0 ? (
              <p className="font-mono text-xs text-slate-600">No alerts fired yet. Advance the simulation.</p>
            ) : (
              <ul className="space-y-2">
                {stageAlerts.map((alert, idx) => (
                  <motion.li key={`${alert.rule}-${idx}`} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="flex flex-wrap items-start gap-2 rounded border px-3 py-2" style={{ borderColor: `${color}44`, backgroundColor: `${color}0A` }}>
                    <AlertTriangle className="mt-0.5 size-3.5 shrink-0" style={{ color }} />
                    <div className="min-w-0 flex-1">
                      <p className="text-xs font-medium text-slate-200">{alert.title}</p>
                      <p className="mt-0.5 text-[11px] text-slate-500">{alert.description}</p>
                      <p className="mt-1 font-mono text-[9px] text-slate-600">rule {alert.rule} · {alert.stage}</p>
                    </div>
                    <SeverityBadge severity={alert.severity} />
                  </motion.li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}

      {phase === "investigate" && (
        <div className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Workspace snapshot" className="lg:col-span-1">
              <ScenarioVisual visual={content.visual} color={color} accent={accent} />
              {content.evidence.length > 0 && (
                <dl className="mt-3 space-y-1.5 text-[10.5px]">
                  {content.evidence.map((item) => (
                    <div key={`${item.label}-${item.value}`} className="flex gap-2"><dt className="shrink-0 font-mono uppercase text-slate-500">{item.label}:</dt><dd className="break-all font-mono text-slate-300">{item.value}</dd></div>
                  ))}
                </dl>
              )}
            </Panel>
            <Panel
              title="Investigation questions"
              subtitle={`Answer the questions, then choose containment actions. ${answeredCount}/${content.tasks.length} answered.`}
              className="lg:col-span-2"
            >
              <div className="space-y-4">
                {content.tasks.map((task, index) => (
                  <div key={task.id} className="rounded-md border border-border bg-surface-base p-3">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-xs font-medium text-slate-200"><span className="mr-1.5 font-mono" style={{ color }}>Q{index + 1}.</span>{task.prompt}</p>
                      <span className="shrink-0 font-mono text-[9px] uppercase tracking-wider text-slate-500">{task.type === "multi" ? "select all" : "select one"} · {task.points}pt</span>
                    </div>
                    <div className="mt-2 grid gap-1.5">
                      {task.options.map((option, optIdx) => {
                        const checked = (answers[task.id] ?? []).includes(optIdx);
                        return (
                          <label key={option} className={cn("flex cursor-pointer items-start gap-2 rounded border px-2.5 py-2 text-[11.5px] transition-colors", checked ? "text-slate-100" : "border-border text-slate-400 hover:bg-surface-overlay")} style={checked ? { borderColor: color, backgroundColor: `${color}12` } : undefined}>
                            <input
                              type={task.type === "multi" ? "checkbox" : "radio"}
                              name={task.id}
                              checked={checked}
                              onChange={() => toggleAnswer(task.id, optIdx, task.type)}
                              className="mt-0.5 accent-emerald-400"
                            />
                            <span>{option}</span>
                          </label>
                        );
                      })}
                    </div>
                    {content.hints_visible && task.hint && (
                      <p className="mt-2 font-mono text-[10px] text-slate-500">hint: {task.hint}</p>
                    )}
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          <Panel title="Containment & response" subtitle="Select the actions you would take. Extra wrong actions reduce your score.">
            <div className="grid gap-2 sm:grid-cols-2">
              {content.containment.map((action) => {
                const selected = containment.includes(action.id);
                return (
                  <button
                    key={action.id}
                    type="button"
                    onClick={() => toggleContainment(action.id)}
                    className={cn("rounded-md border px-3 py-2 text-left transition-colors", selected ? "text-slate-100" : "border-border hover:border-slate-500")}
                    style={selected ? { borderColor: accent, backgroundColor: `${accent}12` } : undefined}
                  >
                    <div className="flex items-start gap-2">
                      <span className={cn("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded border", selected ? "text-slate-950" : "border-slate-600")} style={selected ? { backgroundColor: accent, borderColor: accent } : undefined}>
                        {selected && <Flag className="size-2.5" />}
                      </span>
                      <div>
                        <p className="text-xs font-medium">{action.label}</p>
                        <p className="mt-0.5 text-[11px] text-slate-500">{action.detail}</p>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <ActionButton variant="primary" disabled={busy} onClick={() => void submit()} className="h-10 px-4">
                <FileText className="size-4" /> {busy ? "Grading..." : "Submit incident report"}
              </ActionButton>
              <ActionButton onClick={() => setPhase("play")}>Back to simulation</ActionButton>
              <p className="font-mono text-[10px] text-slate-600">
                {answeredCount < content.tasks.length ? `${content.tasks.length - answeredCount} question(s) unanswered` : "All questions answered"}
              </p>
            </div>
          </Panel>
        </div>
      )}

      {phase === "report" && report?.result && (
        <ReportView report={report} content={content} onRetry={reset} onDownload={() => sessionId && void downloadAuthenticatedFile(`/lab/sessions/${sessionId}/report.pdf`, `blacktrace-simulation-${content.id}.pdf`)} backTo={backTo} backLabel={backLabel} />
      )}
    </div>
  );
}

export function ReportView({
  report,
  content,
  onRetry,
  onDownload,
  backTo,
  backLabel,
}: {
  report: SimulationSessionSummary;
  content?: ScenarioContent;
  onRetry?: () => void;
  onDownload: () => void;
  backTo: string;
  backLabel: string;
}) {
  const result: SimulationReport = report.result ?? { is_simulated: true };
  const percent = typeof result.percent === "number" ? result.percent : Math.round((report.score / Math.max(1, report.max_score)) * 100);
  const color = content?.color ?? (percent >= 80 ? "#00FF9C" : percent >= 50 ? "#FFC93C" : "#FF3B4E");
  const grade = result.grade ?? "—";

  return (
    <div className="space-y-4">
      <Panel title="Simulation report" subtitle="SIMULATED exercise result — saved to your organization's simulation history" actions={<SimulatedBadge />}>
        <div className="grid gap-5 lg:grid-cols-4">
          <div className="flex flex-col items-center justify-center rounded-md border p-4" style={{ borderColor: `${color}55`, backgroundColor: `${color}0A` }}>
            <motion.span initial={{ scale: 0.7, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} className="font-mono text-5xl font-bold tabular-nums" style={{ color }}>
              {percent}%
            </motion.span>
            <span className="mt-1 font-mono text-[10px] uppercase tracking-[0.2em] text-slate-400">grade {grade}</span>
            <span className="mt-2 font-mono text-xs text-slate-300">{report.score} / {report.max_score} points</span>
            <span className="mt-1 text-[11px] capitalize text-slate-500">{result.band ?? result.difficulty ?? report.difficulty}</span>
          </div>
          <div className="space-y-3 lg:col-span-3">
            <p className="text-sm text-slate-300">{result.summary}</p>
            <div className="flex flex-wrap gap-2">
              {(result.achievements ?? []).map((a) => (
                <span key={a.id} title={a.description} className="inline-flex items-center gap-1.5 rounded-full border border-accent/40 bg-accent/10 px-2.5 py-1 font-mono text-[10px] text-accent">
                  <Trophy className="size-3" /> {a.title}
                </span>
              ))}
              {(result.achievements ?? []).length === 0 && <span className="font-mono text-[10px] text-slate-600">No achievements this run — try for a higher score.</span>}
            </div>
            <div className="flex flex-wrap gap-2">
              <ActionButton variant="primary" onClick={onDownload}><Download className="size-3.5" /> Download PDF report</ActionButton>
              {onRetry && <ActionButton onClick={onRetry}><RotateCcw className="size-3.5" /> Run again</ActionButton>}
              <Link to={backTo} className="inline-flex h-8 items-center rounded-md border border-border px-3 text-xs text-slate-200 hover:bg-surface-overlay">{backLabel}</Link>
              <Link to="/simulation-history" className="inline-flex h-8 items-center rounded-md border border-border px-3 text-xs text-slate-200 hover:bg-surface-overlay">Simulation history</Link>
            </div>
            <p className="font-mono text-[10px] text-slate-600">{result.note}</p>
          </div>
        </div>
      </Panel>

      {Array.isArray(result.tasks) && result.tasks.length > 0 && (
        <Panel title="Question review" subtitle="Correct answers and explanations are shown after grading">
          <div className="space-y-2.5">
            {result.tasks.map((task, idx) => (
              <div key={task.task_id} className={cn("rounded-md border p-3", task.is_correct ? "border-accent/30" : "border-severity-high/40")}>
                <div className="flex items-start justify-between gap-2">
                  <p className="text-xs font-medium text-slate-200">Q{idx + 1}. {task.prompt}</p>
                  <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[10px]" style={{ color: task.is_correct ? "#00FF9C" : "#FF8A3D" }}>
                    {task.is_correct ? <CheckCircle2 className="size-3.5" /> : <XCircle className="size-3.5" />}
                    {task.points_awarded}/{task.points}
                  </span>
                </div>
                <div className="mt-2 grid gap-1 text-[11px] sm:grid-cols-2">
                  <p className="text-slate-400">Your answer: <span className={task.is_correct ? "text-accent" : "text-severity-high"}>{task.selected_labels.join("; ") || "(none)"}</span></p>
                  <p className="text-slate-400">Correct answer: <span className="text-slate-200">{task.correct_labels.join("; ")}</span></p>
                </div>
                <p className="mt-1.5 text-[11px] text-slate-500">{task.explanation}</p>
                {task.mitre && <p className="mt-1 font-mono text-[9px] text-slate-600">MITRE {task.mitre}</p>}
              </div>
            ))}
          </div>
        </Panel>
      )}

      {Array.isArray(result.containment) && result.containment.length > 0 && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel title="Containment review">
            <ul className="space-y-2">
              {result.containment.map((action) => (
                <li key={action.id} className="rounded border border-border px-3 py-2 text-[11px]">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-medium text-slate-200">{action.label}</span>
                    <span className="shrink-0 font-mono text-[9px] uppercase" style={{ color: action.is_good_choice ? "#00FF9C" : "#FF8A3D" }}>
                      {action.selected ? "selected" : "not selected"} · {action.correct ? "recommended" : "avoid"}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-500">{action.explanation}</p>
                </li>
              ))}
            </ul>
          </Panel>
          <div className="space-y-4">
            {Array.isArray(result.detections) && result.detections.length > 0 && (
              <Panel title="Detection mechanisms">
                <ul className="list-inside list-disc space-y-1 text-[11px] text-slate-400">{result.detections.map((d) => <li key={d}>{d}</li>)}</ul>
              </Panel>
            )}
            {Array.isArray(result.defenses) && result.defenses.length > 0 && (
              <Panel title="Recommended defensive measures">
                <ul className="list-inside list-disc space-y-1 text-[11px] text-slate-400">{result.defenses.map((d) => <li key={d}>{d}</li>)}</ul>
              </Panel>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
