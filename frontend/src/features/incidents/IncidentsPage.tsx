import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { Plus, Search } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { Incident, Paged } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Modal, Pagination, Select, Textarea } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";

const CATEGORIES = [
  "malware",
  "phishing",
  "unauthorized_access",
  "data_exposure",
  "vulnerability_exploitation",
  "dos",
  "policy_violation",
  "other",
];

interface IncidentForm {
  title: string;
  description: string;
  severity: string;
  category: string;
}

export function IncidentsPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const queryClient = useQueryClient();
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const form = useForm<IncidentForm>({
    defaultValues: { title: "", description: "", severity: "medium", category: "other" },
  });

  const params: Record<string, string | number> = { page, page_size: 25 };
  if (search) params.q = search;
  if (status) params.status = status;
  if (severity) params.severity = severity;

  const query = useQuery({
    queryKey: ["incidents", params],
    queryFn: async () => (await apiClient.get<Paged<Incident>>("/incidents", { params })).data,
  });

  const createMutation = useMutation({
    mutationFn: async (values: IncidentForm) =>
      (await apiClient.post<Incident>("/incidents", { ...values, description: values.description || null })).data,
    onSuccess: () => {
      setOpen(false);
      setError(null);
      form.reset();
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setError(apiErrorMessage(err, "Could not create incident.")),
  });

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Incident response</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Incidents</h1>
          <p className="mt-1 text-xs text-slate-500">Workflow: open → investigating → contained → resolved. Every change is written to the timeline and audit log.</p>
        </div>
        {hasPermission("incidents:write") && (
          <ActionButton
            variant="primary"
            onClick={() => {
              form.reset();
              setError(null);
              setOpen(true);
            }}
          >
            <Plus className="size-3.5" /> New incident
          </ActionButton>
        )}
      </header>

      <Panel>
        <form
          onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(q.trim()); }}
          className="mb-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4"
        >
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-slate-600" aria-hidden="true" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title or description" className="pl-8" aria-label="Search incidents" />
          </div>
          <Select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} aria-label="Filter status">
            <option value="">All statuses</option>
            {["open", "investigating", "contained", "resolved"].map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
          <Select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} aria-label="Filter severity">
            <option value="">All severities</option>
            {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </form>

        {query.isError && <ErrorNote message="Could not load incidents." />}
        {query.isPending && <LoadingBlock />}
        {query.data && query.data.items.length === 0 && (
          <EmptyState title="No incidents match" body="Create an incident manually, or start a simulator scenario to trigger auto-incidents (labeled SIMULATED)." />
        )}
        {query.data && query.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Title</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Detected</th>
                  <th className="py-2 pr-3">Source</th>
                </tr>
              </thead>
              <tbody>
                {query.data.items.map((incident) => (
                  <tr key={incident.id} className="border-b border-border/60 hover:bg-surface-overlay/40">
                    <td className="py-2.5 pr-3">
                      <Link to={`/incidents/${incident.id}`} className="flex flex-wrap items-center gap-2 font-medium text-slate-100 hover:text-accent">
                        {incident.title}
                        {incident.is_simulated && <SimulatedBadge />}
                      </Link>
                    </td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={incident.severity} /></td>
                    <td className="py-2.5 pr-3"><StatusPill status={incident.status} /></td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">{incident.category.replace(/_/g, " ")}</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-500">{formatDateTime(incident.detected_at)}</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-500">{incident.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {query.data && <div className="mt-4"><Pagination page={query.data.page} pages={query.data.pages} total={query.data.total} onPage={setPage} /></div>}
      </Panel>

      <Modal open={open} onClose={() => setOpen(false)} title="New incident" width="max-w-lg">
        <form onSubmit={form.handleSubmit((values) => createMutation.mutate(values))} className="space-y-3">
          <Field label="Title"><Input required {...form.register("title", { required: true })} /></Field>
          <Field label="Description"><Textarea {...form.register("description")} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Severity">
              <Select {...form.register("severity")}>
                {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
            </Field>
            <Field label="Category">
              <Select {...form.register("category")}>
                {CATEGORIES.map((c) => <option key={c} value={c}>{c.replace(/_/g, " ")}</option>)}
              </Select>
            </Field>
          </div>
          <ErrorNote message={error} />
          <div className="flex justify-end gap-2">
            <ActionButton onClick={() => setOpen(false)}>Cancel</ActionButton>
            <ActionButton type="submit" variant="primary" disabled={createMutation.isPending}>
              {createMutation.isPending ? "Creating..." : "Create incident"}
            </ActionButton>
          </div>
        </form>
      </Modal>
    </div>
  );
}
