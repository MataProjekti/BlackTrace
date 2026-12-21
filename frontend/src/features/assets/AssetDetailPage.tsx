import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Plus, RefreshCw, X } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { AssetDetail, Relationship } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Modal, Select, Textarea } from "@/components/shared/ui";
import { formatDateTime, humanize } from "@/lib/format";

interface SoftwareRow {
  name: string;
  version: string;
  vendor: string;
}

interface ConfigRow {
  id: string;
  title: string;
  description: string | null;
  severity: string;
  status: string;
  is_simulated: boolean;
}

interface AssetFinding {
  id: string;
  cve_id?: string;
  cve?: string;
  severity?: string;
  status?: string;
  priority_score?: number;
  sla_overdue?: boolean;
  match_confidence?: string;
  [k: string]: unknown;
}

export function AssetDetailPage() {
  const { assetId = "" } = useParams();
  const canWrite = useAuth((state) => state.hasPermission("assets:write"));
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [editOpen, setEditOpen] = useState(false);
  const [softwareOpen, setSoftwareOpen] = useState(false);
  const [relOpen, setRelOpen] = useState(false);
  const [configOpen, setConfigOpen] = useState(false);

  const detailKey = ["asset", assetId];
  const query = useQuery({
    queryKey: detailKey,
    queryFn: async () => (await apiClient.get<AssetDetail>(`/assets/${assetId}`)).data,
    enabled: Boolean(assetId),
  });
  const allAssetsQuery = useQuery({
    queryKey: ["assets", "all-for-relationships"],
    queryFn: async () => (await apiClient.get<{ items: AssetDetail[] }>("/assets", { params: { page_size: 200 } })).data,
    enabled: canWrite,
  });

  const [editForm, setEditForm] = useState<Record<string, string | boolean>>({});
  const [software, setSoftware] = useState<SoftwareRow[]>([]);
  const [relForm, setRelForm] = useState({ target_asset_id: "", relation_type: "network", protocol: "", port: "", notes: "" });
  const [configForm, setConfigForm] = useState({ title: "", description: "", severity: "medium" });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: detailKey });
    void queryClient.invalidateQueries({ queryKey: ["assets"] });
    void queryClient.invalidateQueries({ queryKey: ["threat-map"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const updateMutation = useMutation({
    mutationFn: async () => (await apiClient.patch(`/assets/${assetId}`, editForm)).data,
    onSuccess: () => { setEditOpen(false); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Update failed.")),
  });

  const softwareMutation = useMutation({
    mutationFn: async () =>
      (
        await apiClient.put(`/assets/${assetId}/software`, {
          software: software
            .filter((s) => s.name.trim())
            .map((s) => ({ name: s.name.trim(), version: s.version.trim() || null, vendor: s.vendor.trim() || null })),
        })
      ).data,
    onSuccess: () => { setSoftwareOpen(false); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Software update failed.")),
  });

  const rescanMutation = useMutation({
    mutationFn: async () => (await apiClient.post(`/assets/${assetId}/rescan`)).data,
    onSuccess: () => { setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Rescan failed.")),
  });

  const relMutation = useMutation({
    mutationFn: async () =>
      (
        await apiClient.post(`/assets/${assetId}/relationships`, {
          target_asset_id: relForm.target_asset_id,
          relation_type: relForm.relation_type,
          protocol: relForm.protocol || null,
          port: relForm.port ? Number(relForm.port) : null,
          notes: relForm.notes || null,
        })
      ).data,
    onSuccess: () => { setRelOpen(false); setError(null); refresh(); void queryClient.invalidateQueries({ queryKey: ["threat-map"] }); },
    onError: (err) => setError(apiErrorMessage(err, "Could not record relationship.")),
  });

  const deleteRelMutation = useMutation({
    mutationFn: async (id: string) => (await apiClient.delete(`/assets/relationships/${id}`)).data,
    onSuccess: () => { setError(null); refresh(); void queryClient.invalidateQueries({ queryKey: ["threat-map"] }); },
    onError: (err) => setError(apiErrorMessage(err, "Could not delete relationship.")),
  });

  const configMutation = useMutation({
    mutationFn: async () => (await apiClient.post(`/assets/${assetId}/config-findings`, configForm)).data,
    onSuccess: () => { setConfigOpen(false); setConfigForm({ title: "", description: "", severity: "medium" }); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not add config finding.")),
  });

  const configStatusMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) =>
      (await apiClient.patch(`/assets/config-findings/${id}`, { status })).data,
    onSuccess: () => { setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not update config finding.")),
  });

  const data = query.data;
  const findings = (data?.vulnerabilities ?? []) as unknown as AssetFinding[];
  const configFindings = (data?.config_findings ?? []) as ConfigRow[];
  const relationships = data?.relationships ?? [];
  const softwareRows = data?.software ?? [];

  const openEdit = () => {
    if (!data) return;
    setEditForm({
      hostname: data.hostname,
      asset_type: data.asset_type,
      ip_address: data.ip_address ?? "",
      os: data.os ?? "",
      environment: data.environment ?? "",
      criticality: data.criticality,
      status: data.status,
      owner_team: data.owner_team ?? "",
      description: data.description ?? "",
      is_internet_facing: data.is_internet_facing,
    });
    setEditOpen(true);
  };

  const openSoftware = () => {
    setSoftware(softwareRows.map((s) => ({ name: s.name, version: s.version ?? "", vendor: s.vendor ?? "" })));
    setSoftwareOpen(true);
  };

  return (
    <div className="space-y-5">
      <Link to="/assets" className="inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-500 hover:text-accent">
        <ArrowLeft className="size-3.5" /> Back to assets
      </Link>

      {query.isError && <ErrorNote message="Asset not found." />}
      {query.isPending && <LoadingBlock />}
      <ErrorNote message={error} />

      {data && (
        <>
          <header className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-border bg-surface-raised p-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="font-mono text-xl font-bold text-slate-100">{data.hostname}</h1>
                <StatusPill status={data.status} />
                <StatusPill status={data.criticality} />
                {data.is_internet_facing && (
                  <span className="rounded border border-severity-high/40 bg-severity-high/10 px-1.5 py-0.5 font-mono text-[10px] text-severity-high">INTERNET-FACING</span>
                )}
                {data.is_simulated && <SimulatedBadge />}
              </div>
              <p className="mt-2 font-mono text-[11px] text-slate-500">
                {data.asset_type} · {data.environment ?? "no environment"} · {data.ip_address ?? "no IP"} · OS {data.os ?? "—"}
                {data.owner_team ? ` · owner ${data.owner_team}` : ""}
              </p>
              {data.description && <p className="mt-2 max-w-2xl text-xs text-slate-400">{data.description}</p>}
            </div>
            {canWrite && (
              <div className="flex flex-wrap gap-2">
                <ActionButton variant="primary" onClick={openEdit}>Edit</ActionButton>
                <ActionButton onClick={() => rescanMutation.mutate()} disabled={rescanMutation.isPending}>
                  <RefreshCw className={rescanMutation.isPending ? "size-3.5 animate-spin" : "size-3.5"} /> Rescan
                </ActionButton>
              </div>
            )}
          </header>

          <div className="grid gap-4 lg:grid-cols-2">
            <Panel
              title="Software inventory"
              subtitle="Name, vendor and exact version are used for CPE range matching"
              actions={canWrite ? <ActionButton onClick={openSoftware}><Plus className="size-3.5" /> Edit software</ActionButton> : undefined}
            >
              {softwareRows.length === 0 ? (
                <EmptyState title="No software recorded" body="Add software to correlate this asset against NVD/CISA affected product ranges." />
              ) : (
                <ul className="divide-y divide-border text-xs">
                  {softwareRows.map((s, idx) => (
                    <li key={s.id ?? idx} className="flex items-center justify-between gap-2 py-1.5">
                      <span className="text-slate-200">{s.name} <span className="text-slate-500">{s.vendor ? `(${s.vendor})` : ""}</span></span>
                      <span className="font-mono text-[11px] text-slate-400">{s.version ?? "—"}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel
              title="Network relationships"
              subtitle="Only recorded relationships appear on the Threat Map"
              actions={canWrite ? <ActionButton onClick={() => setRelOpen(true)}><Plus className="size-3.5" /> Record link</ActionButton> : undefined}
            >
              {relationships.length === 0 ? (
                <EmptyState title="No recorded relationships" body="BLACKTRACE never invents network links." />
              ) : (
                <ul className="divide-y divide-border text-xs">
                  {relationships.map((rel: Relationship) => (
                    <li key={rel.id} className="flex items-center justify-between gap-2 py-1.5">
                      <span>
                        <span className="font-mono text-slate-200">{rel.target_hostname ?? rel.source_hostname ?? String(rel.target_asset_id ?? "")}</span>
                        <span className="ml-2 text-slate-500">
                          {rel.relation_type}{rel.protocol ? ` · ${rel.protocol}` : ""}{rel.port ? `:${rel.port}` : ""}
                        </span>
                      </span>
                      {canWrite && (
                        <button type="button" aria-label="Delete relationship" onClick={() => deleteRelMutation.mutate(rel.id)} className="rounded p-1 text-slate-500 hover:text-severity-critical">
                          <X className="size-3.5" />
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          <Panel title="Correlated vulnerabilities" subtitle="Priority score, SLA and match confidence">
            {findings.length === 0 ? (
              <EmptyState title="No vulnerabilities correlated" body="Run Rescan after adding software, or sync NVD/CISA data first." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border font-mono text-[10px] uppercase text-slate-500">
                      <th className="py-2 pr-3">CVE</th>
                      <th className="py-2 pr-3">Severity</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Priority</th>
                      <th className="py-2 pr-3">Confidence</th>
                      <th className="py-2" />
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f) => (
                      <tr key={f.id} className="border-b border-border/50">
                        <td className="py-2 pr-3 font-mono text-accent">{f.cve_id ?? f.cve ?? "—"}</td>
                        <td className="py-2 pr-3">{f.severity ? <SeverityBadge severity={f.severity} /> : "—"}</td>
                        <td className="py-2 pr-3"><StatusPill status={f.status ?? "unknown"} /></td>
                        <td className="py-2 pr-3 font-mono tabular-nums">{typeof f.priority_score === "number" ? f.priority_score.toFixed(1) : "—"}</td>
                        <td className="py-2 pr-3 font-mono text-[10px] text-slate-500">{f.match_confidence ?? "—"}</td>
                        <td className="py-2 text-right">
                          {f.cve_id && <Link to={`/vulnerabilities/${f.cve_id}`} className="font-mono text-[10px] text-accent hover:underline">OPEN →</Link>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel
            title="Configuration findings"
            subtitle="Non-CVE weaknesses recorded for this asset"
            actions={canWrite ? <ActionButton onClick={() => setConfigOpen(true)}><Plus className="size-3.5" /> Add finding</ActionButton> : undefined}
          >
            {configFindings.length === 0 ? (
              <EmptyState title="No configuration findings recorded" />
            ) : (
              <ul className="space-y-2">
                {configFindings.map((c) => (
                  <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-border px-3 py-2">
                    <div>
                      <p className="flex items-center gap-2 text-xs text-slate-200">
                        {c.title} <SeverityBadge severity={c.severity} /> {c.is_simulated && <SimulatedBadge />}
                      </p>
                      {c.description && <p className="mt-0.5 text-[11px] text-slate-500">{c.description}</p>}
                    </div>
                    {canWrite ? (
                      <Select
                        value={c.status}
                        className="h-7 w-32 text-[11px]"
                        onChange={(e) => configStatusMutation.mutate({ id: c.id, status: e.target.value })}
                        aria-label={`Status for ${c.title}`}
                      >
                        {["open", "acknowledged", "resolved"].map((s) => <option key={s} value={s}>{s}</option>)}
                      </Select>
                    ) : (
                      <StatusPill status={c.status} />
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Modal open={editOpen} onClose={() => setEditOpen(false)} title="Edit asset" width="max-w-xl">
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                {(["hostname", "asset_type", "ip_address", "os", "environment", "criticality", "status", "owner_team"] as const).map((field) => (
                  <Field key={field} label={humanize(field)}>
                    <Input
                      value={String(editForm[field] ?? "")}
                      onChange={(e) => setEditForm((prev) => ({ ...prev, [field]: e.target.value }))}
                    />
                  </Field>
                ))}
              </div>
              <Field label="Description">
                <Textarea value={String(editForm.description ?? "")} onChange={(e) => setEditForm((prev) => ({ ...prev, description: e.target.value }))} />
              </Field>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={Boolean(editForm.is_internet_facing)}
                  onChange={(e) => setEditForm((prev) => ({ ...prev, is_internet_facing: e.target.checked }))}
                  className="size-4 accent-[#00FF9C]"
                />
                Internet-facing
              </label>
              <div className="flex justify-end gap-2">
                <ActionButton onClick={() => setEditOpen(false)}>Cancel</ActionButton>
                <ActionButton variant="primary" disabled={updateMutation.isPending} onClick={() => updateMutation.mutate()}>Save changes</ActionButton>
              </div>
            </div>
          </Modal>

          <Modal open={softwareOpen} onClose={() => setSoftwareOpen(false)} title="Software inventory" width="max-w-2xl">
            <div className="space-y-2">
              {software.map((row, idx) => (
                <div key={idx} className="grid grid-cols-12 gap-2">
                  <Input className="col-span-5" placeholder="Name" value={row.name} onChange={(e) => setSoftware((prev) => prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))} />
                  <Input className="col-span-3" placeholder="Version" value={row.version} onChange={(e) => setSoftware((prev) => prev.map((r, i) => (i === idx ? { ...r, version: e.target.value } : r)))} />
                  <Input className="col-span-3" placeholder="Vendor" value={row.vendor} onChange={(e) => setSoftware((prev) => prev.map((r, i) => (i === idx ? { ...r, vendor: e.target.value } : r)))} />
                  <button type="button" aria-label="Remove software row" className="col-span-1 rounded border border-border text-slate-400 hover:text-severity-critical" onClick={() => setSoftware((prev) => prev.filter((_, i) => i !== idx))}>
                    <X className="mx-auto size-3.5" />
                  </button>
                </div>
              ))}
              <ActionButton onClick={() => setSoftware((prev) => [...prev, { name: "", version: "", vendor: "" }])}>
                <Plus className="size-3.5" /> Add row
              </ActionButton>
              <p className="font-mono text-[10px] text-slate-600">Saving replaces the inventory and re-runs correlation.</p>
              <div className="flex justify-end gap-2 pt-2">
                <ActionButton onClick={() => setSoftwareOpen(false)}>Cancel</ActionButton>
                <ActionButton variant="primary" disabled={softwareMutation.isPending} onClick={() => softwareMutation.mutate()}>Save inventory</ActionButton>
              </div>
            </div>
          </Modal>

          <Modal open={relOpen} onClose={() => setRelOpen(false)} title="Record relationship" width="max-w-lg">
            <div className="space-y-3">
              <Field label="Target asset">
                <Select value={relForm.target_asset_id} onChange={(e) => setRelForm((p) => ({ ...p, target_asset_id: e.target.value }))}>
                  <option value="">Select recorded asset</option>
                  {(allAssetsQuery.data?.items ?? []).filter((a) => a.id !== assetId).map((a) => (
                    <option key={a.id} value={a.id}>{a.hostname}</option>
                  ))}
                </Select>
              </Field>
              <div className="grid grid-cols-3 gap-2">
                <Field label="Type">
                  <Select value={relForm.relation_type} onChange={(e) => setRelForm((p) => ({ ...p, relation_type: e.target.value }))}>
                    {["network", "dependency", "ownership", "observed"].map((r) => <option key={r} value={r}>{r}</option>)}
                  </Select>
                </Field>
                <Field label="Protocol"><Input value={relForm.protocol} onChange={(e) => setRelForm((p) => ({ ...p, protocol: e.target.value }))} placeholder="tcp" /></Field>
                <Field label="Port"><Input type="number" value={relForm.port} onChange={(e) => setRelForm((p) => ({ ...p, port: e.target.value }))} placeholder="443" /></Field>
              </div>
              <Field label="Notes"><Input value={relForm.notes} onChange={(e) => setRelForm((p) => ({ ...p, notes: e.target.value }))} /></Field>
              <div className="flex justify-end gap-2">
                <ActionButton onClick={() => setRelOpen(false)}>Cancel</ActionButton>
                <ActionButton variant="primary" disabled={!relForm.target_asset_id || relMutation.isPending} onClick={() => relMutation.mutate()}>Record link</ActionButton>
              </div>
            </div>
          </Modal>

          <Modal open={configOpen} onClose={() => setConfigOpen(false)} title="Add configuration finding" width="max-w-lg">
            <div className="space-y-3">
              <Field label="Title"><Input value={configForm.title} onChange={(e) => setConfigForm((p) => ({ ...p, title: e.target.value }))} /></Field>
              <Field label="Description"><Textarea value={configForm.description} onChange={(e) => setConfigForm((p) => ({ ...p, description: e.target.value }))} /></Field>
              <Field label="Severity">
                <Select value={configForm.severity} onChange={(e) => setConfigForm((p) => ({ ...p, severity: e.target.value }))}>
                  {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
                </Select>
              </Field>
              <div className="flex justify-end gap-2">
                <ActionButton onClick={() => setConfigOpen(false)}>Cancel</ActionButton>
                <ActionButton variant="primary" disabled={!configForm.title || configMutation.isPending} onClick={() => configMutation.mutate()}>Add finding</ActionButton>
              </div>
            </div>
          </Modal>

          {data.history && Array.isArray(data.history) && data.history.length > 0 && (
            <Panel title="Change history">
              <ul className="space-y-1 font-mono text-[10px] text-slate-500">
                {(data.history as Array<Record<string, unknown>>).slice(0, 10).map((h) => (
                  <li key={String(h.id)}>{formatDateTime(h.created_at as string | undefined)} · {String(h.change_type)}</li>
                ))}
              </ul>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}
