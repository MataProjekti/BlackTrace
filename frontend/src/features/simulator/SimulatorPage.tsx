import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Play, Square, Trash2 } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { SimulatorRun, SimulatorScenario } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";

export function SimulatorPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const queryClient = useQueryClient();
  const [scenarioId, setScenarioId] = useState("ransomware_outbreak");
  const [speed, setSpeed] = useState("10");
  const [duration, setDuration] = useState("20");
  const [seed, setSeed] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const scenariosQuery = useQuery({
    queryKey: ["simulator-scenarios"],
    queryFn: async () => (await apiClient.get<SimulatorScenario[]>("/simulator/scenarios")).data,
  });
  const runsQuery = useQuery({
    queryKey: ["simulator-runs"],
    queryFn: async () => (await apiClient.get<SimulatorRun[]>("/simulator/runs")).data,
    refetchInterval: 5_000,
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["simulator-runs"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
    void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    void queryClient.invalidateQueries({ queryKey: ["incidents"] });
    void queryClient.invalidateQueries({ queryKey: ["assets"] });
    void queryClient.invalidateQueries({ queryKey: ["threat-map"] });
  };

  const startMutation = useMutation({
    mutationFn: async () =>
      (
        await apiClient.post<SimulatorRun>("/simulator/runs", {
          scenario: scenarioId,
          speed_multiplier: Number(speed),
          duration_seconds: duration ? Number(duration) : undefined,
          seed: seed ? Number(seed) : undefined,
        })
      ).data,
    onSuccess: (run) => {
      setError(null);
      setMessage(`Run ${run.id.slice(0, 8)} ${run.status}: ${run.events_emitted} simulated events, ${run.created_incidents} auto-incident(s).`);
      refresh();
    },
    onError: (err) => { setMessage(null); setError(apiErrorMessage(err, "Could not start simulation.")); },
  });

  const stopMutation = useMutation({
    mutationFn: async (runId: string) => (await apiClient.post<SimulatorRun>(`/simulator/runs/${runId}/stop`)).data,
    onSuccess: (run) => { setError(null); setMessage(`Run ${run.id.slice(0, 8)} stopped.`); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not stop run.")),
  });

  const resetMutation = useMutation({
    mutationFn: async () => (await apiClient.delete<Record<string, unknown>>("/simulator/data")).data,
    onSuccess: (result) => {
      setError(null);
      setMessage(
        `Removed simulated data: ${String(result.deleted_incidents ?? 0)} incident(s), ${String(result.restored_assets ?? 0)} asset(s) restored. Real records are untouched.`,
      );
      refresh();
    },
    onError: (err) => setError(apiErrorMessage(err, "Reset failed.")),
  });

  const scenarios = scenariosQuery.data ?? [];
  const selected = scenarios.find((s) => s.id === scenarioId);
  const runs = runsQuery.data ?? [];

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Attack simulation lab</p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100">
            Simulator <SimulatedBadge />
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            The simulator generates labeled events only for assets recorded in your organization. It never contacts external hosts.
            All generated rows carry <span className="font-mono">is_simulated=true</span> and <span className="font-mono">source=simulator</span>.
          </p>
        </div>
        {hasPermission("simulator:reset") && (
          <ActionButton
            variant="danger"
            disabled={resetMutation.isPending}
            onClick={() => {
              if (window.confirm("Remove all SIMULATED incidents, alerts, events and runs for your organization? Real data is kept.")) resetMutation.mutate();
            }}
          >
            <Trash2 className="size-3.5" /> Reset simulated data
          </ActionButton>
        )}
      </header>

      <ErrorNote message={error} />
      {message && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{message}</div>}

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Start a run" subtitle="You need at least one non-retired recorded asset for events" className="lg:col-span-1">
          {!hasPermission("simulator:write") ? (
            <p className="font-mono text-xs text-slate-500">Your role can view scenarios and runs, but cannot start simulations.</p>
          ) : (
            <div className="space-y-3">
              <Field label="Scenario">
                <Select value={scenarioId} onChange={(e) => setScenarioId(e.target.value)}>
                  {scenarios.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.id})</option>)}
                </Select>
              </Field>
              {selected && (
                <p className="rounded border border-border px-2.5 py-2 text-[11px] text-slate-400">
                  {selected.description}
                  <br />
                  <span className="font-mono text-slate-500">default duration {selected.duration_seconds}s · stages {selected.stages?.length ?? 0}</span>
                </p>
              )}
              <div className="grid grid-cols-3 gap-2">
                <Field label="Speed">
                  <Select value={speed} onChange={(e) => setSpeed(e.target.value)}>
                    {["1", "10", "50"].map((v) => <option key={v} value={v}>{v}x</option>)}
                  </Select>
                </Field>
                <Field label="Duration (s)">
                  <Input type="number" min={5} max={1800} value={duration} onChange={(e) => setDuration(e.target.value)} />
                </Field>
                <Field label="Seed">
                  <Input type="number" min={0} value={seed} onChange={(e) => setSeed(e.target.value)} placeholder="random" />
                </Field>
              </div>
              <ActionButton variant="primary" className="w-full" disabled={startMutation.isPending} onClick={() => startMutation.mutate()}>
                <Play className="size-3.5" /> {startMutation.isPending ? "Running..." : "Start simulation"}
              </ActionButton>
              <p className="text-[10px] text-slate-600">Same seed + same assets gives the same event plan. Speed shortens real-time waits only.</p>
            </div>
          )}
        </Panel>

        <Panel title="Scenarios" subtitle="Ten built-in scenarios with MITRE ATT&CK mappings" className="lg:col-span-2">
          {scenariosQuery.isPending && <LoadingBlock />}
          {scenariosQuery.isError && <ErrorNote message="Could not load scenarios." />}
          <div className="grid gap-2 sm:grid-cols-2">
            {scenarios.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setScenarioId(s.id)}
                className={`rounded-md border px-3 py-2 text-left transition-colors ${s.id === scenarioId ? "border-accent/60 bg-accent/5" : "border-border hover:border-accent/30"}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-100">{s.name}</span>
                  {s.auto_incident ? <SeverityBadge severity={s.auto_incident === "critical" ? "critical" : "high"} /> : <span className="font-mono text-[9px] text-slate-600">no auto incident</span>}
                </div>
                <p className="mt-1 font-mono text-[10px] text-slate-500">{s.id}</p>
                <p className="mt-1 line-clamp-2 text-[11px] text-slate-500">{s.description}</p>
              </button>
            ))}
          </div>
        </Panel>
      </div>

      <Panel title="Runs" subtitle="Recent simulation runs for your organization (all SIMULATED)">
        {runsQuery.isPending && <LoadingBlock />}
        {runs.length === 0 && <EmptyState title="No simulator runs yet" body="Start a scenario above to generate labeled events, alerts and an optional auto-incident." />}
        {runs.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Scenario</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Speed</th>
                  <th className="py-2 pr-3">Seed</th>
                  <th className="py-2 pr-3">Events</th>
                  <th className="py-2 pr-3">Incidents</th>
                  <th className="py-2 pr-3">Started</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.id} className="border-b border-border/60 align-top">
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-slate-200">{run.scenario}</span>
                        <SimulatedBadge />
                      </div>
                      {run.attack_path.length > 0 && (
                        <p className="mt-1 font-mono text-[10px] text-slate-500">attack path: {run.attack_path.length} asset(s) · {run.attack_path.map((id) => id.slice(0, 6)).join(" → ")}</p>
                      )}
                    </td>
                    <td className="py-2.5 pr-3"><StatusPill status={run.status} /></td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{run.speed_multiplier}x</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{run.seed ?? "random"}</td>
                    <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-300">{run.events_emitted}</td>
                    <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-300">{run.created_incidents}</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-500">{formatDateTime(run.started_at)}</td>
                    <td className="py-2.5 text-right">
                      {run.status === "running" && hasPermission("simulator:write") && (
                        <ActionButton onClick={() => stopMutation.mutate(run.id)} disabled={stopMutation.isPending}>
                          <Square className="size-3" /> Stop
                        </ActionButton>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-4 flex items-center gap-2 font-mono text-[10px] text-slate-600">
          <FlaskConical className="size-3.5" /> Simulated records are deleted by "Reset simulated data". Real incidents and real events are kept.
        </p>
      </Panel>
    </div>
  );
}
