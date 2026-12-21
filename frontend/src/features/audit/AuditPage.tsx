import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { AuditLogPage } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Input, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";

export function AuditPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const [action, setAction] = useState("");
  const [resourceType, setResourceType] = useState("");
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const limit = 50;

  const params: Record<string, string | number> = { limit, offset };
  if (action.trim()) params.action = action.trim();
  if (resourceType.trim()) params.resource_type = resourceType.trim();

  const query = useQuery({
    queryKey: ["audit-logs", params],
    queryFn: async () => (await apiClient.get<AuditLogPage>("/audit-logs", { params })).data,
  });

  const exportCsv = async () => {
    try {
      const exportParams: Record<string, string> = {};
      if (action.trim()) exportParams.action = action.trim();
      if (resourceType.trim()) exportParams.resource_type = resourceType.trim();
      const response = await apiClient.get("/audit-logs/export", { params: exportParams, responseType: "blob" });
      const url = URL.createObjectURL(new Blob([response.data as BlobPart], { type: "text/csv" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "audit-log.csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(apiErrorMessage(err, "Export failed."));
    }
  };

  const data = query.data;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Governance</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Audit log</h1>
          <p className="mt-1 text-xs text-slate-500">Append-only record of security-relevant actions in your organization. Updates and deletes are blocked.</p>
        </div>
        {hasPermission("audit:export") && (
          <ActionButton onClick={() => void exportCsv()}>
            <Download className="size-3.5" /> Export CSV
          </ActionButton>
        )}
      </header>

      <ErrorNote message={error} />

      <Panel>
        <div className="mb-4 grid gap-2 sm:grid-cols-3">
          <Select value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }} aria-label="Filter action">
            <option value="">All actions</option>
            {["create", "update", "delete", "login", "logout", "export"].map((a) => <option key={a} value={a}>{a}</option>)}
          </Select>
          <Input value={resourceType} onChange={(e) => { setResourceType(e.target.value); setOffset(0); }} placeholder="Resource type (e.g. incident)" aria-label="Filter resource type" />
          <div className="flex items-center font-mono text-[11px] text-slate-500">
            {data ? `${data.total} entries` : ""}
          </div>
        </div>

        {query.isError && <ErrorNote message="Could not load audit logs." />}
        {query.isPending && <LoadingBlock />}
        {data && data.items.length === 0 && <EmptyState title="No audit entries match" />}
        {data && data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2 pr-3">Actor</th>
                  <th className="py-2 pr-3">IP</th>
                  <th className="py-2 pr-3">Request</th>
                  <th className="py-2 pr-3">Changes</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((entry) => (
                  <tr key={entry.id} className="border-b border-border/60 align-top">
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[10px] text-slate-500">{formatDateTime(entry.created_at)}</td>
                    <td className="py-2 pr-3 font-mono text-slate-200">{entry.action}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300">
                      {entry.resource_type}
                      {entry.resource_id && <span className="ml-1 text-slate-600">#{entry.resource_id.slice(0, 8)}</span>}
                    </td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-500">{entry.actor_id ? entry.actor_id.slice(0, 8) : "system"}</td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-500">{entry.ip_address ?? "—"}</td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-600">{entry.request_id ? entry.request_id.slice(0, 8) : "—"}</td>
                    <td className="max-w-xs py-2 pr-3 font-mono text-[10px] text-slate-500">
                      {entry.changes ? <span className="line-clamp-2 break-all" title={JSON.stringify(entry.changes)}>{JSON.stringify(entry.changes)}</span> : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && (
          <div className="mt-4 flex items-center gap-3 font-mono text-[11px] text-slate-500">
            <button type="button" disabled={offset <= 0} onClick={() => setOffset(Math.max(0, offset - limit))} className="rounded border border-border px-2 py-1 disabled:opacity-40">PREV</button>
            <span>{offset + 1}–{Math.min(offset + limit, data.total)} of {data.total}</span>
            <button type="button" disabled={offset + limit >= data.total} onClick={() => setOffset(offset + limit)} className="rounded border border-border px-2 py-1 disabled:opacity-40">NEXT</button>
          </div>
        )}
      </Panel>
    </div>
  );
}
