import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Send, Trash2 } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { Asset, Incident, Member, Paged } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime, humanize } from "@/lib/format";

interface TimelineEntry {
  entry_type?: string;
  id?: string;
  at?: string;
  event_type?: string;
  message?: string;
  actor_id?: string | null;
  severity?: string | null;
}

interface LinkedAsset {
  id: string;
  hostname: string;
  asset_type: string;
  criticality: string;
}

interface LinkedVuln {
  cve_id: string;
  severity: string;
  cvss_score: number | null;
  is_kev: boolean;
}

interface IncidentDetail extends Incident {
  assignee_name?: string | null;
  reporter_name?: string | null;
  linked_assets?: LinkedAsset[];
  linked_vulnerabilities?: LinkedVuln[];
  timeline?: TimelineEntry[];
}

export function IncidentDetailPage() {
  const { incidentId = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const canWrite = useAuth((state) => state.hasPermission("incidents:write"));
  const canDelete = useAuth((state) => state.hasPermission("incidents:delete"));
  const canAssignAny = useAuth((state) => state.hasPermission("incidents:assign_any"));
  const user = useAuth((state) => state.user);
  const [error, setError] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [note, setNote] = useState("");
  const [assetId, setAssetId] = useState("");
  const [cveId, setCveId] = useState("");
  const [newAssignee, setNewAssignee] = useState("");
  const [resolveSummary, setResolveSummary] = useState("");

  const detailKey = ["incident", incidentId];
  const query = useQuery({
    queryKey: detailKey,
    queryFn: async () => (await apiClient.get<IncidentDetail>(`/incidents/${incidentId}`)).data,
    enabled: Boolean(incidentId),
  });
  const assetsQuery = useQuery({
    queryKey: ["assets", "for-incident"],
    queryFn: async () => (await apiClient.get<Paged<Asset>>("/assets", { params: { page_size: 200 } })).data,
    enabled: canWrite,
  });
  const membersQuery = useQuery({
    queryKey: ["members", user?.organization_id],
    queryFn: async () => (await apiClient.get<Member[]>(`/organizations/${user?.organization_id}/members`)).data,
    enabled: Boolean(user?.organization_id) && canAssignAny,
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: detailKey });
    void queryClient.invalidateQueries({ queryKey: ["incidents"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const transitionMutation = useMutation({
    mutationFn: async ({ status, reason }: { status: string; reason?: string }) =>
      (
        await apiClient.patch(`/incidents/${incidentId}`, {
          status,
          reason: reason || undefined,
          resolution_summary: status === "resolved" && resolveSummary ? resolveSummary : undefined,
        })
      ).data,
    onSuccess: () => { setError(null); setResolveSummary(""); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Status change failed.")),
  });

  const assignMutation = useMutation({
    mutationFn: async (assignee: string) => (await apiClient.patch(`/incidents/${incidentId}`, { assignee_id: assignee || null })).data,
    onSuccess: () => { setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Assignment failed.")),
  });

  const commentMutation = useMutation({
    mutationFn: async () => (await apiClient.post(`/incidents/${incidentId}/comments`, { body: comment })).data,
    onSuccess: () => { setComment(""); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Comment failed.")),
  });

  const noteMutation = useMutation({
    mutationFn: async () => (await apiClient.post(`/incidents/${incidentId}/events`, { event_type: "note", message: note })).data,
    onSuccess: () => { setNote(""); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Note failed.")),
  });

  const linkAssetMutation = useMutation({
    mutationFn: async () => (await apiClient.post(`/incidents/${incidentId}/assets`, { asset_id: assetId })).data,
    onSuccess: () => { setAssetId(""); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not link asset.")),
  });

  const linkVulnMutation = useMutation({
    mutationFn: async () => (await apiClient.post(`/incidents/${incidentId}/vulnerabilities`, { cve_id: cveId.trim() })).data,
    onSuccess: () => { setCveId(""); setError(null); refresh(); },
    onError: (err) => setError(apiErrorMessage(err, "Could not link vulnerability.")),
  });

  const deleteMutation = useMutation({
    mutationFn: async () => (await apiClient.delete(`/incidents/${incidentId}`)).data,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      navigate("/incidents", { replace: true });
    },
    onError: (err) => setError(apiErrorMessage(err, "Delete failed.")),
  });

  const data = query.data;
  const isResolved = data?.status === "resolved";

  return (
    <div className="space-y-5">
      <Link to="/incidents" className="inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-500 hover:text-accent">
        <ArrowLeft className="size-3.5" /> Back to incidents
      </Link>

      {query.isError && <ErrorNote message="Incident not found." />}
      {query.isPending && <LoadingBlock />}
      <ErrorNote message={error} />

      {data && (
        <>
          <header className="rounded-lg border border-border bg-surface-raised p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-xl font-semibold tracking-tight text-slate-100">{data.title}</h1>
                  {data.is_simulated && <SimulatedBadge />}
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={data.severity} />
                  <StatusPill status={data.status} />
                  <span className="font-mono text-[11px] text-slate-500">
                    {data.category.replace(/_/g, " ")} · detected {formatDateTime(data.detected_at)}
                  </span>
                </div>
                {data.description && <p className="mt-3 max-w-3xl whitespace-pre-wrap text-sm text-slate-300">{data.description}</p>}
                {data.mitre_tactics.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {data.mitre_tactics.map((tactic) => (
                      <span key={tactic} className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-slate-400">{tactic}</span>
                    ))}
                  </div>
                )}
                <p className="mt-3 font-mono text-[10px] text-slate-500">
                  reporter: {data.reporter_name ?? data.reporter_id ?? "—"} · assignee: {data.assignee_name ?? data.assignee_id ?? "unassigned"}
                  {data.is_simulated && ` · source ${data.source}`}
                </p>
              </div>
              {canDelete && (
                <ActionButton
                  variant="danger"
                  onClick={() => {
                    if (window.confirm("Delete this incident? The delete is soft and audited.")) deleteMutation.mutate();
                  }}
                >
                  <Trash2 className="size-3.5" /> Delete
                </ActionButton>
              )}
            </div>
          </header>

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="space-y-4 lg:col-span-2">
              {canWrite && !isResolved && (
                <Panel title="Workflow" subtitle="Allowed transitions follow the incident state machine">
                  <div className="flex flex-wrap gap-2">
                    {data.allowed_next_states.length === 0 && (
                      <p className="font-mono text-xs text-slate-500">This incident is resolved. No further transitions are allowed.</p>
                    )}
                    {data.allowed_next_states.map((next) => (
                      <ActionButton
                        key={next}
                        variant={next === "resolved" ? "primary" : "outline"}
                        disabled={transitionMutation.isPending}
                        onClick={() => transitionMutation.mutate({ status: next, reason: note || undefined })}
                      >
                        Move to {next}
                      </ActionButton>
                    ))}
                  </div>
                  {data.allowed_next_states.includes("resolved") && (
                    <div className="mt-3">
                      <Field label="Resolution summary (optional)" hint="Stored on the incident when you move it to resolved.">
                        <Input value={resolveSummary} onChange={(e) => setResolveSummary(e.target.value)} placeholder="Root cause and remediation" />
                      </Field>
                    </div>
                  )}
                  {data.allowed_next_states.length > 0 && note && (
                    <p className="mt-2 font-mono text-[10px] text-slate-500">Reason from the note field below will be attached to the status change.</p>
                  )}
                </Panel>
              )}

              <Panel title="Timeline" subtitle="Events and comments in order">
                {(data.timeline ?? []).length === 0 ? (
                  <EmptyState title="No timeline entries" />
                ) : (
                  <ol className="relative space-y-3 border-l border-border pl-4">
                    {(data.timeline ?? []).map((entry, idx) => (
                      <li key={entry.id ?? idx} className="relative">
                        <span
                          className={`absolute -left-[21px] top-1.5 size-2 rounded-full ${entry.entry_type === "comment" ? "bg-severity-info" : "bg-accent"}`}
                          aria-hidden="true"
                        />
                        <div className="rounded border border-border bg-surface-base/60 px-3 py-2">
                          <p className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-slate-500">
                            <span className="text-slate-300">{entry.entry_type === "comment" ? "comment" : String(entry.event_type ?? "event").replace(/_/g, " ")}</span>
                            <span>{formatDateTime(entry.at)}</span>
                            {entry.severity && <span className="text-severity-high">{entry.severity}</span>}
                          </p>
                          <p className="mt-1 whitespace-pre-wrap text-xs text-slate-300">{entry.message}</p>
                        </div>
                      </li>
                    ))}
                  </ol>
                )}
              </Panel>

              {canWrite && (
                <Panel title="Add comment or note">
                  <div className="space-y-3">
                    <Field label="Comment (visible on timeline)">
                      <div className="flex gap-2">
                        <Input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Investigation update" />
                        <ActionButton variant="primary" disabled={!comment.trim() || commentMutation.isPending} onClick={() => commentMutation.mutate()}>
                          <Send className="size-3.5" /> Post
                        </ActionButton>
                      </div>
                    </Field>
                    <Field label="Timeline note / evidence" hint="Added as an incident event. Also used as transition reason when you change status.">
                      <div className="flex gap-2">
                        <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Evidence reference, IOC, reason for transition" />
                        <ActionButton disabled={!note.trim() || noteMutation.isPending} onClick={() => noteMutation.mutate()}>Add note</ActionButton>
                      </div>
                    </Field>
                  </div>
                </Panel>
              )}
            </div>

            <div className="space-y-4">
              <Panel title="Linked assets">
                {(data.linked_assets ?? []).length === 0 ? (
                  <p className="font-mono text-xs text-slate-500">No assets linked.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {(data.linked_assets ?? []).map((asset) => (
                      <li key={asset.id} className="flex items-center justify-between gap-2 text-xs">
                        <Link to={`/assets/${asset.id}`} className="font-mono text-slate-200 hover:text-accent">{asset.hostname}</Link>
                        <StatusPill status={asset.criticality} />
                      </li>
                    ))}
                  </ul>
                )}
                {canWrite && (
                  <div className="mt-3 flex gap-2">
                    <Select value={assetId} onChange={(e) => setAssetId(e.target.value)} aria-label="Asset to link" className="text-xs">
                      <option value="">Select asset</option>
                      {(assetsQuery.data?.items ?? []).map((asset) => <option key={asset.id} value={asset.id}>{asset.hostname}</option>)}
                    </Select>
                    <ActionButton disabled={!assetId || linkAssetMutation.isPending} onClick={() => linkAssetMutation.mutate()}>Link</ActionButton>
                  </div>
                )}
              </Panel>

              <Panel title="Linked vulnerabilities">
                {(data.linked_vulnerabilities ?? []).length === 0 ? (
                  <p className="font-mono text-xs text-slate-500">No vulnerabilities linked.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {(data.linked_vulnerabilities ?? []).map((vuln) => (
                      <li key={vuln.cve_id} className="flex items-center justify-between gap-2 text-xs">
                        <Link to={`/vulnerabilities/${vuln.cve_id}`} className="font-mono text-accent hover:underline">{vuln.cve_id}</Link>
                        <span className="flex items-center gap-1.5">
                          {vuln.is_kev && <span className="font-mono text-[10px] font-semibold text-severity-critical">KEV</span>}
                          <SeverityBadge severity={vuln.severity} />
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                {canWrite && (
                  <div className="mt-3 flex gap-2">
                    <Input value={cveId} onChange={(e) => setCveId(e.target.value)} placeholder="CVE-2024-12345" aria-label="CVE to link" />
                    <ActionButton disabled={!cveId.trim() || linkVulnMutation.isPending} onClick={() => linkVulnMutation.mutate()}>Link</ActionButton>
                  </div>
                )}
              </Panel>

              {canAssignAny && (
                <Panel title="Assignment" subtitle="Admins and owners can assign to any member">
                  <div className="flex gap-2">
                    <Select value={newAssignee} onChange={(e) => setNewAssignee(e.target.value)} aria-label="Assignee">
                      <option value="">Unassigned</option>
                      {(membersQuery.data ?? []).map((member) => (
                        <option key={member.user_id ?? member.email} value={member.user_id ?? ""}>
                          {member.full_name ?? member.email} ({member.role})
                        </option>
                      ))}
                    </Select>
                    <ActionButton disabled={assignMutation.isPending} onClick={() => assignMutation.mutate(newAssignee)}>Assign</ActionButton>
                  </div>
                </Panel>
              )}

              <Panel title="Context">
                <dl className="space-y-1.5 font-mono text-[11px] text-slate-400">
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Created</dt><dd>{formatDateTime(data.created_at)}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Contained</dt><dd>{formatDateTime(data.contained_at)}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Resolved</dt><dd>{formatDateTime(data.resolved_at)}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Source</dt><dd>{data.source}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Simulated</dt><dd>{data.is_simulated ? "SIMULATED" : "no"}</dd></div>
                </dl>
                {data.resolution_summary && (
                  <p className="mt-3 rounded border border-border px-2.5 py-2 text-xs text-slate-300">
                    <span className="font-mono text-[10px] uppercase text-slate-500">Resolution: </span>
                    {humanize(data.resolution_summary)}
                  </p>
                )}
              </Panel>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
