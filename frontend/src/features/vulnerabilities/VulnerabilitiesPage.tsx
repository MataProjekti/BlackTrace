import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, Search } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { CveListItem, Paged } from "@/types/api";
import { Panel, SeverityBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Input, LoadingBlock, Pagination, Select } from "@/components/shared/ui";
import { formatDate } from "@/lib/format";

interface SyncRunInfo {
  sync_run_id: string;
  source: string;
  status: string;
  started_at?: string;
  finished_at?: string;
  records_processed?: number;
  created?: number;
  updated?: number;
  failed?: number;
  error_summary?: string | null;
}

interface SyncStatus {
  total_cves?: number;
  kev_count?: number;
  new_last_7_days?: number;
  last_sync_at?: string | null;
  nvd_last_sync?: SyncRunInfo | null;
  cisa_last_sync?: SyncRunInfo | null;
  recent_runs?: SyncRunInfo[];
  [k: string]: unknown;
}

export function VulnerabilitiesPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const queryClient = useQueryClient();
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [kev, setKev] = useState("");
  const [minCvss, setMinCvss] = useState("");
  const [page, setPage] = useState(1);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncResult, setSyncResult] = useState<string | null>(null);

  const params: Record<string, string | number | boolean> = { page, page_size: 25 };
  if (search) params.q = search;
  if (severity) params.severity = severity;
  if (kev) params.kev = kev === "kev";
  if (minCvss) params.min_cvss = Number(minCvss);

  const query = useQuery({
    queryKey: ["vulnerabilities", params],
    queryFn: async () => (await apiClient.get<Paged<CveListItem>>("/vulnerabilities", { params })).data,
  });

  const syncStatusQuery = useQuery({
    queryKey: ["sync-status"],
    queryFn: async () => (await apiClient.get<SyncStatus>("/vulnerabilities/sync/status")).data,
    enabled: hasPermission("vulnerabilities:sync"),
    refetchInterval: 15_000,
  });

  const syncMutation = useMutation({
    mutationFn: async (source: "nvd" | "cisa") =>
      (await apiClient.post("/vulnerabilities/sync", { source })).data as { sync_run_id: string; status: string; source: string },
    onSuccess: (data) => {
      setSyncError(null);
      setSyncResult(`${data.source.toUpperCase()} sync ${data.status} (run ${data.sync_run_id.slice(0, 8)}).`);
      void queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      void queryClient.invalidateQueries({ queryKey: ["sync-status"] });
    },
    onError: (error) => {
      setSyncResult(null);
      setSyncError(apiErrorMessage(error, "Sync trigger failed."));
    },
  });

  const submitSearch = (event: React.FormEvent) => {
    event.preventDefault();
    setPage(1);
    setSearch(q.trim());
  };

  const syncStatus = syncStatusQuery.data;
  const lastRun = syncStatus?.nvd_last_sync ?? syncStatus?.cisa_last_sync ?? syncStatus?.recent_runs?.[0] ?? null;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Vulnerability intelligence</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Known vulnerabilities</h1>
          <p className="mt-1 text-xs text-slate-500">Source: NVD CVE API 2.0 and CISA KEV. Find data on an asset page to correlate versions.</p>
        </div>
        {hasPermission("vulnerabilities:sync") && (
          <div className="flex flex-wrap gap-2">
            <ActionButton variant="primary" disabled={syncMutation.isPending} onClick={() => syncMutation.mutate("nvd")}>
              <RefreshCw className={syncMutation.isPending ? "size-3.5 animate-spin" : "size-3.5"} /> Sync NVD
            </ActionButton>
            <ActionButton disabled={syncMutation.isPending} onClick={() => syncMutation.mutate("cisa")}>
              Sync CISA KEV
            </ActionButton>
          </div>
        )}
      </header>

      {hasPermission("vulnerabilities:sync") && (
        <Panel title="Last sync" subtitle="Recorded sync run status">
          {syncStatusQuery.isPending ? (
            <LoadingBlock label="Loading sync status..." />
          ) : (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[11px] text-slate-400">
                <span>CVEs stored <span className="text-slate-200">{syncStatus?.total_cves ?? 0}</span></span>
                <span>KEV entries <span className="text-slate-200">{syncStatus?.kev_count ?? 0}</span></span>
                <span>new in 7 days <span className="text-slate-200">{syncStatus?.new_last_7_days ?? 0}</span></span>
                <span>last sync <span className="text-slate-200">{syncStatus?.last_sync_at ? formatDate(syncStatus.last_sync_at) : "never in this deployment"}</span></span>
              </div>
              {lastRun ? (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-slate-400">
                  <span className="uppercase text-slate-200">{lastRun.source}</span>
                  <StatusPill status={lastRun.status} />
                  <span>started {formatDate(lastRun.started_at)}</span>
                  <span>processed {lastRun.records_processed ?? 0}</span>
                  <span>created {lastRun.created ?? 0}</span>
                  <span>updated {lastRun.updated ?? 0}</span>
                  <span>failed {lastRun.failed ?? 0}</span>
                  {lastRun.error_summary && <span className="text-severity-critical">{lastRun.error_summary}</span>}
                </div>
              ) : (
                <p className="font-mono text-[11px] text-slate-500">
                  No sync runs recorded yet. This demo database was loaded from offline fixtures; a Sync NVD run needs network access and an NVD API key (optional).
                </p>
              )}
            </div>
          )}
          <ErrorNote message={syncError} />
          {syncResult && <p className="mt-2 font-mono text-[11px] text-accent">{syncResult}</p>}
        </Panel>
      )}

      <Panel>
        <form onSubmit={submitSearch} className="mb-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-slate-600" aria-hidden="true" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search CVE ID or description" className="pl-8" aria-label="Search vulnerabilities" />
          </div>
          <Select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} aria-label="Filter severity">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </Select>
          <Select value={kev} onChange={(e) => { setKev(e.target.value); setPage(1); }} aria-label="Filter KEV">
            <option value="">KEV: any</option>
            <option value="kev">KEV only</option>
            <option value="nonkev">Not in KEV</option>
          </Select>
          <div className="flex gap-2">
            <Input
              type="number"
              min={0}
              max={10}
              step={0.1}
              value={minCvss}
              onChange={(e) => { setMinCvss(e.target.value); setPage(1); }}
              placeholder="Min CVSS"
              aria-label="Minimum CVSS"
            />
            <ActionButton type="submit" variant="primary" className="shrink-0">Search</ActionButton>
          </div>
        </form>

        {query.isError && <ErrorNote message="Could not load vulnerabilities." />}
        {query.isPending && <LoadingBlock />}
        {query.data && query.data.items.length === 0 && (
          <EmptyState title="No vulnerabilities match" body="Sync NVD to ingest CVE data, or adjust the filters." />
        )}
        {query.data && query.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">CVE</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">CVSS</th>
                  <th className="py-2 pr-3">KEV</th>
                  <th className="py-2 pr-3">Affected assets</th>
                  <th className="py-2 pr-3">Remediation</th>
                  <th className="py-2 pr-3">Description</th>
                </tr>
              </thead>
              <tbody>
                {query.data.items.map((item) => (
                  <tr key={item.id} className="border-b border-border/60 align-top hover:bg-surface-overlay/40">
                    <td className="py-2.5 pr-3 font-mono">
                      <Link to={`/vulnerabilities/${item.cve_id}`} className="text-accent hover:underline">
                        {item.cve_id}
                      </Link>
                    </td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={item.severity} /></td>
                    <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-300">{item.cvss_score ?? "—"}</td>
                    <td className="py-2.5 pr-3">
                      {item.is_kev ? (
                        <span className="inline-flex flex-col gap-0.5">
                          <span className="w-fit rounded border border-severity-critical/50 bg-severity-critical/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-severity-critical">KEV</span>
                          {item.kev_due_date && <span className="font-mono text-[10px] text-slate-500">due {formatDate(item.kev_due_date)}</span>}
                        </span>
                      ) : (
                        <span className="font-mono text-[10px] text-slate-600">—</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-300">{item.affected_asset_count}</td>
                    <td className="py-2.5 pr-3">{item.remediation_status ? <StatusPill status={item.remediation_status} /> : <span className="text-slate-600">—</span>}</td>
                    <td className="max-w-md py-2.5 pr-3 text-slate-400">
                      <span className="line-clamp-2" title={item.description}>{item.description}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {query.data && (
          <div className="mt-4">
            <Pagination page={query.data.page} pages={query.data.pages} total={query.data.total} onPage={setPage} />
          </div>
        )}
      </Panel>
    </div>
  );
}
