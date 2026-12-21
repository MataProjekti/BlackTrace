import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Crosshair, Search } from "lucide-react";
import { apiClient } from "@/lib/api/client";
import type { Difficulty, ScenarioSummary } from "@/types/api";
import { SeverityBadge, SimulatedBadge } from "@/components/shared/badges";
import { EmptyState, ErrorNote, Input, LoadingBlock, Select } from "@/components/shared/ui";
import { ScenarioVisual } from "@/features/lab/ScenarioVisual";

const DIFFICULTIES: Difficulty[] = ["beginner", "intermediate", "advanced", "expert"];

export function ExercisesPage() {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [difficulty, setDifficulty] = useState<Difficulty>("beginner");

  const catalogQuery = useQuery({
    queryKey: ["exercise-catalog"],
    queryFn: async () => (await apiClient.get<ScenarioSummary[]>("/lab/exercises")).data,
  });
  const items = catalogQuery.data ?? [];
  const filtered = useMemo(
    () => items.filter((item) => !query || `${item.title ?? item.name} ${item.category} ${item.tagline}`.toLowerCase().includes(query.toLowerCase())),
    [items, query],
  );

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Simulation range 03</p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100">
            Interactive Cybersecurity Exercises <SimulatedBadge />
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Twelve tabletop SOC investigations with distinct interfaces, fictional telemetry, decision points and graded reports. Each exercise has a different evidence layout and visual identity.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label htmlFor="exercise-difficulty" className="font-mono text-[10px] uppercase tracking-wider text-slate-500">Difficulty</label>
          <Select id="exercise-difficulty" value={difficulty} onChange={(e) => setDifficulty(e.target.value as Difficulty)} className="w-36">
            {DIFFICULTIES.map((d) => <option key={d} value={d}>{d}</option>)}
          </Select>
        </div>
      </header>

      <div className="relative max-w-md">
        <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
        <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search exercises..." className="pl-8" aria-label="Search exercises" />
      </div>

      {catalogQuery.isError && <ErrorNote message="Could not load exercises." />}
      {catalogQuery.isPending && <LoadingBlock label="Loading exercises..." />}
      {!catalogQuery.isPending && filtered.length === 0 && <EmptyState title="No exercises match" body="Try another search." />}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {filtered.map((item, index) => (
          <button
            key={item.id}
            type="button"
            onClick={() => navigate(`/exercises/${item.id}?difficulty=${difficulty}`)}
            className="group flex flex-col overflow-hidden rounded-lg border border-border bg-surface-raised p-3 text-left transition-all hover:-translate-y-0.5"
            onMouseEnter={(e) => { e.currentTarget.style.borderColor = `${item.color}88`; e.currentTarget.style.boxShadow = `0 0 24px ${item.color}18`; }}
            onMouseLeave={(e) => { e.currentTarget.style.borderColor = ""; e.currentTarget.style.boxShadow = "none"; }}
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-slate-600">EX-{String(index + 1).padStart(2, "0")}</span>
                <h2 className="mt-0.5 text-sm font-semibold text-slate-100">{item.title ?? item.name}</h2>
              </div>
              <SeverityBadge severity={item.severity} />
            </div>
            <p className="mt-1 line-clamp-2 min-h-8 text-[11px] text-slate-500">{item.tagline}</p>
            <div className="mt-2">
              <ScenarioVisual visual={item.ui_style ?? item.visual} color={item.color} accent={item.accent} />
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-1.5 font-mono text-[9px] text-slate-500">
              <span className="rounded border px-1.5 py-0.5" style={{ borderColor: `${item.color}55`, color: item.color }}>{item.category}</span>
              <span>{item.task_count} decisions</span>
              <span>·</span>
              <span>{item.mitre_techniques.length} techniques</span>
            </div>
            <div className="mt-3 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-accent opacity-80 group-hover:opacity-100">
              <Crosshair className="size-3" /> Start {difficulty} exercise
            </div>
          </button>
        ))}
      </div>

      <p className="text-center font-mono text-[10px] text-slate-600">
        <Link to="/simulation-history" className="text-accent hover:underline">View simulation history</Link> · All exercise data is fictional.
      </p>
    </div>
  );
}
