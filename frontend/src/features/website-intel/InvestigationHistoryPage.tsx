import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Eye, GitCompare, Search, Trash2 } from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { IntelCompareResponse, IntelHistoryResponse } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Input, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { CATEGORY_SHORT, RiskTag, riskColor } from "@/features/website-intel/shared";

const RISK_OPTIONS = ["all", "critical", "high", "medium", "low", "unknown"];

export function InvestigationHistoryPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const hasPermission = useAuth((state) => state.hasPermission);
  const canWrite = hasPermission("website_intel:write");
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("all");
  const [risk, setRisk] = useState("all");
  const [selected, setSelected] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const historyQuery = useQuery({
    queryKey: ["website-intel-history", search, category, risk],
    queryFn: async () => (await apiClient.get<IntelHistoryResponse>("/website-intel/investigations", { params: { search: search || undefined, category: category === "all" ? undefined : category, risk_level: risk === "all" ? undefined : risk, limit: 100 } })).data,
  });

  const compareQuery = useQuery({
    queryKey: ["website-intel-compare", selected],
    queryFn: async () => (await apiClient.get<IntelCompareResponse>("/website-intel/investigations/compare", { params: { ids: selected.join(",") } })).data,
    enabled: selected.length >= 2,
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["website-intel-history"] });
    void queryClient.invalidateQueries({ queryKey: ["website-intel-recent"] });
    void queryClient.invalidateQueries({ queryKey: ["website-intel-map"] });
  };

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => { await apiClient.delete(`/website-intel/investigations/${id}`); },
    onSuccess: () => { setError(null); setMessage("Investigation and its report drafts were deleted."); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not delete the investigation.")),
  });

  const data = historyQuery.data;
  const items = data?.items ?? [];
  const categories = Object.keys(data?.stats.by_category ?? {}).sort();

  const toggle = (id: string) => {
    setSelected((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : prev.length >= 4 ? prev : [...prev, id]);
  };

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Website intel · History</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Website Investigation History</h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Real passive investigations with collected evidence. History is isolated per organization. Select 2–4 investigations to compare their scores, categories and contributing sources.
          </p>
        </div>
        <ActionButton variant="primary" onClick={() => navigate("/website-intel")}>New investigation</ActionButton>
      </header>

      <ErrorNote message={error} />
      {message && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{message}</div>}

      <div className="grid gap-3 sm:grid-cols-4">
        {(["critical", "high", "medium", "low"] as const).map((level) => (
          <div key={level} className="rounded-lg border border-border bg-surface-raised p-4">
            <p className="flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.18em] text-slate-500">
              {level} risk <span className="size-2 rounded-full" style={{ backgroundColor: riskColor(level) }} />
            </p>
            <p className="mt-1 font-mono text-2xl font-bold" style={{ color: riskColor(level) }}>{data?.stats.by_risk[level] ?? 0}</p>
          </div>
        ))}
      </div>

      <Panel
        title="Investigations"
        subtitle={`${data?.total ?? 0} record(s) in this organization`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
              <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search domain..." className="h-8 w-44 pl-8 text-[11px]" aria-label="Search by domain" />
            </div>
            <Select value={category} onChange={(e) => setCategory(e.target.value)} className="h-8 w-40 text-[11px]" aria-label="Filter by category">
              <option value="all">All categories</option>
              {categories.map((c) => <option key={c} value={c}>{CATEGORY_SHORT[c] ?? c}</option>)}
            </Select>
            <Select value={risk} onChange={(e) => setRisk(e.target.value)} className="h-8 w-32 text-[11px]" aria-label="Filter by risk">
              {RISK_OPTIONS.map((r) => <option key={r} value={r}>{r === "all" ? "All risk levels" : r}</option>)}
            </Select>
            {selected.length >= 2 && (
              <ActionButton variant="primary" onClick={() => void compareQuery.refetch()}><GitCompare className="size-3.5" /> Compare ({selected.length})</ActionButton>
            )}
          </div>
        }
      >
        {historyQuery.isPending && <LoadingBlock label="Loading investigations..." />}
        {historyQuery.isError && <ErrorNote message="Could not load investigation history." />}
        {!historyQuery.isPending && items.length === 0 && (
          <EmptyState title="No investigations found" body={search || category !== "all" || risk !== "all" ? "Change the search or filters." : "Enter a website URL in the Website Threat Intelligence Center to start."} />
        )}
        {items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[9px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-2">Compare</th>
                  <th className="py-2 pr-2">Domain</th>
                  <th className="py-2 pr-2">Top classification</th>
                  <th className="py-2 pr-2">Risk</th>
                  <th className="py-2 pr-2">Confidence</th>
                  <th className="py-2 pr-2">Dates</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id} className={cn("border-b border-border/60 align-top", selected.includes(item.id) && "bg-accent/5")}>
                    <td className="py-2.5 pr-2"><input type="checkbox" checked={selected.includes(item.id)} onChange={() => toggle(item.id)} aria-label={`Select ${item.hostname} for comparison`} className="accent-emerald-400" /></td>
                    <td className="py-2.5 pr-2">
                      <Link to={`/website-intel/investigations/${item.id}`} className="font-mono text-[11.5px] text-slate-200 hover:text-accent">{item.hostname}</Link>
                      <p className="max-w-56 truncate font-mono text-[9px] text-slate-600">{item.url}</p>
                    </td>
                    <td className="py-2.5 pr-2 text-[11px] text-slate-400">{item.top_category_label ?? "No indicators detected"}<p className="font-mono text-[9px] text-slate-600">{item.top_category ?? "—"}</p></td>
                    <td className="py-2.5 pr-2"><div className="flex items-center gap-2"><RiskTag level={item.risk_level} /><span className="font-mono text-[10px] text-slate-500">{item.risk_score}/100</span></div></td>
                    <td className="py-2.5 pr-2 font-mono text-[10.5px] text-slate-400">{item.confidence}%</td>
                    <td className="py-2.5 pr-2 font-mono text-[9.5px] text-slate-500">{formatDateTime(item.created_at)}{!item.external_intel_consent && <span className="mt-0.5 block text-slate-600">no external consent</span>}</td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1">
                        <ActionButton className="h-7 px-2" onClick={() => navigate(`/website-intel/investigations/${item.id}`)}><Eye className="size-3" /> Open</ActionButton>
                        <ActionButton className="h-7 px-2" onClick={() => void downloadAuthenticatedFile(`/website-intel/investigations/${item.id}/pdf`, `blacktrace-website-investigation-${item.hostname}.pdf`)}><Download className="size-3" /> PDF</ActionButton>
                        {canWrite && (
                          <ActionButton variant="ghost" className="h-7 px-2 text-severity-critical" disabled={deleteMutation.isPending} onClick={() => { if (window.confirm(`Delete investigation for ${item.hostname} and all its report drafts?`)) deleteMutation.mutate(item.id); }}>
                            <Trash2 className="size-3" />
                          </ActionButton>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selected.length >= 2 && compareQuery.data && (
        <Panel title="Investigation comparison" subtitle={`${compareQuery.data.note} Average score ${compareQuery.data.average_risk_score}/100`} actions={<ActionButton onClick={() => setSelected([])}>Clear selection</ActionButton>}>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {compareQuery.data.items.map((item) => (
              <div key={item.id} className="rounded-md border border-border bg-surface-base p-3">
                <div className="flex items-start justify-between gap-2">
                  <Link to={`/website-intel/investigations/${item.id}`} className="break-all font-mono text-xs text-slate-200 hover:text-accent">{item.hostname}</Link>
                  <RiskTag level={item.risk_level} />
                </div>
                <p className="mt-2 font-mono text-3xl font-bold" style={{ color: riskColor(item.risk_level) }}>{item.risk_score}<span className="text-xs text-slate-600">/100</span></p>
                <p className="mt-1 font-mono text-[10px] text-slate-500">confidence {item.confidence}% · {item.evidence_count} evidence item(s)</p>
                <p className="mt-1 font-mono text-[10px] text-slate-500">created {formatDateTime(item.created_at)}</p>
                <div className="mt-2 space-y-1">
                  {item.top_categories.length === 0 ? <span className="font-mono text-[10px] text-slate-600">No positive categories</span> : item.top_categories.map((c) => (
                    <div key={c.key} className="flex items-center justify-between gap-2 text-[10.5px]">
                      <span className="truncate text-slate-400">{c.label}</span>
                      <span className="font-mono text-[9.5px]" style={{ color: riskColor(c.risk_level) }}>{c.risk_level} · {c.score}</span>
                    </div>
                  ))}
                </div>
                <p className="mt-2 border-t border-border pt-1.5 font-mono text-[9px] text-slate-600">sources: {item.providers_contributed.join(", ") || "none"}</p>
              </div>
            ))}
          </div>
        </Panel>
      )}
      {selected.length >= 2 && compareQuery.isLoading && <LoadingBlock label="Comparing investigations..." />}
      {selected.length >= 2 && compareQuery.isError && <ErrorNote message={apiErrorMessage(compareQuery.error, "Could not compare investigations.")} />}

      <div className="flex flex-wrap gap-3 font-mono text-[10px]">
        <Link to="/website-intel/reports" className="text-accent hover:underline">Abuse reports →</Link>
        <Link to="/website-intel/map" className="text-accent hover:underline">Global threat map →</Link>
      </div>
    </div>
  );
}
