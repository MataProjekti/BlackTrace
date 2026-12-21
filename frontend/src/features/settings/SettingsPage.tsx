import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, ImagePlus, Plus, ShieldCheck, Trash2, Users } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { Difficulty, Member, OrgSecuritySettings, OrgSettings, OrganizationSummary, Role } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, ErrorNote, Field, Input, LoadingBlock, Select, Textarea } from "@/components/shared/ui";

const SLA_KEYS = ["critical", "high", "medium", "low", "info"] as const;
const ROLES: Role[] = ["owner", "admin", "analyst", "viewer"];
const DIFFICULTIES: Difficulty[] = ["beginner", "intermediate", "advanced", "expert"];
const MAX_LOGO_BYTES = 300_000;

interface OrgProfile {
  organization_id: string;
  name: string;
  slug: string;
  description: string | null;
  logo_url: string | null;
  role: Role;
  member_count: number;
}

export function SettingsPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const user = useAuth((state) => state.user);
  const refreshMe = useAuth((state) => state.refreshMe);
  const applyAccessToken = useAuth((state) => state.applyAccessToken);
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const canWriteOrg = hasPermission("organizations:write");
  const canWriteSettings = hasPermission("settings:write");
  const canInvite = hasPermission("members:invite");
  const canManageMembers = hasPermission("members:write");
  const isOwner = user?.role === "owner";

  const [profile, setProfile] = useState({ name: "", description: "", logo_url: "" });
  const [sla, setSla] = useState<Record<string, string>>({});
  const [kevDays, setKevDays] = useState("3");
  const [security, setSecurity] = useState<OrgSecuritySettings>({ session_timeout_minutes: 30, default_difficulty: "beginner", allow_member_invites: true });
  const [invite, setInvite] = useState({ email: "", full_name: "", role: "analyst" });
  const [newOrg, setNewOrg] = useState({ name: "", description: "" });
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [inviteMessage, setInviteMessage] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const orgQuery = useQuery({
    queryKey: ["org-current"],
    queryFn: async () => (await apiClient.get<OrgProfile>("/organizations/current")).data,
  });
  const settingsQuery = useQuery({
    queryKey: ["org-settings"],
    queryFn: async () => (await apiClient.get<OrgSettings>("/settings/org")).data,
  });
  const orgsQuery = useQuery({
    queryKey: ["organizations-mine"],
    queryFn: async () => (await apiClient.get<OrganizationSummary[]>("/organizations/mine")).data,
  });
  const membersQuery = useQuery({
    queryKey: ["members", user?.organization_id],
    queryFn: async () => (await apiClient.get<Member[]>(`/organizations/${user?.organization_id}/members`)).data,
    enabled: Boolean(user?.organization_id),
  });

  useEffect(() => {
    const data = orgQuery.data;
    if (!data) return;
    setProfile({ name: data.name, description: data.description ?? "", logo_url: data.logo_url ?? "" });
  }, [orgQuery.data]);

  useEffect(() => {
    const data = settingsQuery.data;
    if (!data) return;
    setSla(Object.fromEntries(SLA_KEYS.map((key) => [key, String(data.sla_days[key] ?? "")])));
    setKevDays(String(data.kev_sla_days));
    if (data.security_settings) setSecurity(data.security_settings);
  }, [settingsQuery.data]);

  const showDone = (text: string) => { setError(null); setMessage(text); };
  const showError = (err: unknown, fallback: string) => { setMessage(null); setError(apiErrorMessage(err, fallback)); };

  const invalidateOrg = () => {
    void queryClient.invalidateQueries({ queryKey: ["org-current"] });
    void queryClient.invalidateQueries({ queryKey: ["org-settings"] });
    void queryClient.invalidateQueries({ queryKey: ["organizations-mine"] });
    void queryClient.invalidateQueries({ queryKey: ["members"] });
  };

  const afterOrgSwitch = async (token: string, text: string) => {
    await applyAccessToken(token);
    queryClient.clear();
    void refreshMe();
    setError(null);
    setMessage(text);
    setInviteMessage(null);
  };

  const saveProfile = async () => {
    setBusyAction("profile");
    try {
      const logo = profile.logo_url.trim();
      await apiClient.patch("/organizations/current", { name: profile.name, description: profile.description, logo_url: logo ? logo : null });
      await refreshMe();
      invalidateOrg();
      showDone("Organization profile saved.");
    } catch (err) {
      showError(err, "Could not save the organization profile.");
    } finally {
      setBusyAction(null);
    }
  };

  const onLogoFile = (file: File | null) => {
    if (!file) return;
    if (!["image/png", "image/jpeg", "image/webp", "image/gif", "image/svg+xml"].includes(file.type)) {
      setError("Logo must be PNG, JPEG, WebP, GIF or SVG.");
      return;
    }
    if (file.size > MAX_LOGO_BYTES) {
      setError("Logo is too large. Use an image under 300 KB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setProfile((prev) => ({ ...prev, logo_url: String(reader.result) }));
      setError(null);
    };
    reader.readAsDataURL(file);
  };

  const createOrg = async () => {
    if (!newOrg.name.trim()) { setError("Enter an organization name."); return; }
    setBusyAction("create-org");
    try {
      const { data } = await apiClient.post<{ organization: OrgProfile; access_token: string }>("/organizations", { name: newOrg.name, description: newOrg.description || null });
      setNewOrg({ name: "", description: "" });
      await afterOrgSwitch(data.access_token, `Organization "${data.organization.name}" created and selected. It starts completely empty.`);
    } catch (err) {
      showError(err, "Could not create the organization.");
    } finally {
      setBusyAction(null);
    }
  };

  const switchOrg = async (organizationId: string) => {
    setBusyAction("switch-org");
    try {
      const { data } = await apiClient.post<{ access_token: string }>("/auth/switch-org", { organization_id: organizationId });
      await afterOrgSwitch(data.access_token, "Switched organization.");
    } catch (err) {
      showError(err, "Could not switch organization.");
    } finally {
      setBusyAction(null);
    }
  };

  const deleteOrg = async () => {
    if (!window.confirm("Delete this organization and all of its data? Tenant-owned records are removed. This cannot be undone.")) return;
    setBusyAction("delete-org");
    try {
      const { data } = await apiClient.delete<{ deleted: boolean; access_token?: string }>("/organizations/current");
      if (data.access_token) await afterOrgSwitch(data.access_token, "Organization deleted. Switched to your next organization.");
      else invalidateOrg();
    } catch (err) {
      showError(err, "Could not delete the organization.");
    } finally {
      setBusyAction(null);
    }
  };

  const saveSettings = async () => {
    setBusyAction("settings");
    try {
      await apiClient.patch("/settings/org", {
        kev_sla_days: Number(kevDays),
        sla_days: Object.fromEntries(Object.entries(sla).map(([k, v]) => [k, Number(v)])),
        security_settings: {
          session_timeout_minutes: Number(security.session_timeout_minutes),
          default_difficulty: security.default_difficulty,
          allow_member_invites: security.allow_member_invites,
        },
      });
      invalidateOrg();
      showDone("Security settings and SLA policy saved.");
    } catch (err) {
      showError(err, "Could not save settings.");
    } finally {
      setBusyAction(null);
    }
  };

  const inviteMutation = useMutation({
    mutationFn: async () =>
      (await apiClient.post<Member>(`/organizations/${user?.organization_id}/members/invitations`, { email: invite.email, full_name: invite.full_name || null, role: invite.role })).data,
    onSuccess: (data) => {
      setError(null);
      setMessage(null);
      setInviteMessage(
        data.temporary_password
          ? `Account created for ${data.email}. Temporary password (shown once): ${data.temporary_password} — the user must change it on first login.`
          : `${data.email} was added to the organization.`,
      );
      setInvite({ email: "", full_name: "", role: "analyst" });
      void queryClient.invalidateQueries({ queryKey: ["members"] });
      void queryClient.invalidateQueries({ queryKey: ["org-current"] });
    },
    onError: (err) => { setError(apiErrorMessage(err, "Could not add the member.")); setInviteMessage(null); },
  });

  const roleMutation = useMutation({
    mutationFn: async ({ membershipId, role }: { membershipId: string; role: Role }) =>
      (await apiClient.patch(`/organizations/${user?.organization_id}/members/${membershipId}`, { role })).data,
    onSuccess: () => { showDone("Member role updated."); void queryClient.invalidateQueries({ queryKey: ["members"] }); },
    onError: (err) => showError(err, "Could not change the role."),
  });

  const removeMutation = useMutation({
    mutationFn: async (membershipId: string) => { await apiClient.delete(`/organizations/${user?.organization_id}/members/${membershipId}`); },
    onSuccess: () => { showDone("Member removed from the organization."); void queryClient.invalidateQueries({ queryKey: ["members"] }); void queryClient.invalidateQueries({ queryKey: ["org-current"] }); },
    onError: (err) => showError(err, "Could not remove the member."),
  });

  const org = orgQuery.data;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Configuration</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Organization &amp; Settings</h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Manage your organization profile, logo, security settings, SLA policy and team access. Every organization starts completely empty and only sees its own data.
          </p>
        </div>
        {org && (
          <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-raised px-3 py-2">
            {org.logo_url ? (
              <img src={org.logo_url} alt="" className="size-8 rounded object-contain" />
            ) : (
              <Building2 className="size-5 text-accent" />
            )}
            <div>
              <p className="text-xs font-medium text-slate-200">{org.name}</p>
              <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">{org.role} · {org.member_count} member(s)</p>
            </div>
          </div>
        )}
      </header>

      <ErrorNote message={error} />
      {message && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{message}</div>}

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Organization profile" subtitle="Name, description and logo. The logo is stored with your organization only.">
          {orgQuery.isPending && <LoadingBlock />}
          {org && (
            <div className="space-y-3">
              <Field label="Organization name">
                <Input value={profile.name} disabled={!canWriteOrg} onChange={(e) => setProfile((p) => ({ ...p, name: e.target.value }))} maxLength={255} />
              </Field>
              <Field label="Description (optional)">
                <Textarea value={profile.description} disabled={!canWriteOrg} onChange={(e) => setProfile((p) => ({ ...p, description: e.target.value }))} maxLength={1000} placeholder="What does this organization use BLACKTRACE for?" />
              </Field>
              <div>
                <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-slate-500">Logo</p>
                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex size-16 items-center justify-center overflow-hidden rounded-lg border border-border bg-surface-base">
                    {profile.logo_url ? <img src={profile.logo_url} alt="Organization logo preview" className="max-h-full max-w-full object-contain" /> : <Building2 className="size-6 text-slate-600" />}
                  </div>
                  <div className="flex flex-1 flex-col gap-2">
                    <Input value={profile.logo_url.startsWith("data:") ? "(uploaded image)" : profile.logo_url} disabled={!canWriteOrg || profile.logo_url.startsWith("data:")} onChange={(e) => setProfile((p) => ({ ...p, logo_url: e.target.value }))} placeholder="https://... or upload an image" aria-label="Logo URL" />
                    <div className="flex flex-wrap gap-2">
                      <input ref={fileInputRef} type="file" accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml" className="hidden" onChange={(e) => onLogoFile(e.target.files?.[0] ?? null)} />
                      <ActionButton disabled={!canWriteOrg} onClick={() => fileInputRef.current?.click()}><ImagePlus className="size-3.5" /> Upload logo</ActionButton>
                      {profile.logo_url && <ActionButton disabled={!canWriteOrg} onClick={() => setProfile((p) => ({ ...p, logo_url: "" }))}>Remove</ActionButton>}
                    </div>
                  </div>
                </div>
                <p className="mt-1.5 text-[10px] text-slate-600">PNG, JPEG, WebP, GIF or SVG up to 300 KB, or an https image URL.</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {canWriteOrg ? (
                  <ActionButton variant="primary" disabled={busyAction === "profile"} onClick={() => void saveProfile()}>{busyAction === "profile" ? "Saving..." : "Save profile"}</ActionButton>
                ) : (
                  <p className="font-mono text-[10px] text-slate-500">Only owners and admins can edit the organization profile.</p>
                )}
              </div>
            </div>
          )}
        </Panel>

        <div className="space-y-4">
          <Panel title="Organizations" subtitle="Each organization is a separate isolated tenant with its own empty workspace.">
            {orgsQuery.isPending && <LoadingBlock />}
            {orgsQuery.data && (
              <ul className="space-y-2">
                {orgsQuery.data.map((item) => (
                  <li key={item.organization_id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-border px-3 py-2">
                    <div className="flex items-center gap-2">
                      {item.logo_url ? <img src={item.logo_url} alt="" className="size-6 rounded object-contain" /> : <Building2 className="size-4 text-slate-500" />}
                      <div>
                        <p className="text-xs font-medium text-slate-200">{item.name}</p>
                        <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">{item.role}{item.is_current ? " · current" : ""}</p>
                      </div>
                    </div>
                    {item.is_current ? (
                      <span className="rounded border border-accent/40 bg-accent/10 px-2 py-0.5 font-mono text-[9px] uppercase text-accent">active</span>
                    ) : (
                      <ActionButton disabled={busyAction === "switch-org"} onClick={() => void switchOrg(item.organization_id)}>Switch</ActionButton>
                    )}
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-4 border-t border-border pt-3">
              <p className="mb-2 font-mono text-[10px] uppercase tracking-wider text-slate-500">Create another organization</p>
              <div className="grid gap-2 sm:grid-cols-2">
                <Input value={newOrg.name} onChange={(e) => setNewOrg((p) => ({ ...p, name: e.target.value }))} placeholder="Organization name" aria-label="New organization name" maxLength={255} />
                <Input value={newOrg.description} onChange={(e) => setNewOrg((p) => ({ ...p, description: e.target.value }))} placeholder="Description (optional)" aria-label="New organization description" maxLength={1000} />
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <ActionButton variant="primary" disabled={busyAction === "create-org"} onClick={() => void createOrg()}>
                  <Plus className="size-3.5" /> {busyAction === "create-org" ? "Creating..." : "Create organization"}
                </ActionButton>
                <p className="font-mono text-[9px] text-slate-600">Starts empty: no fake assets, vulnerabilities or incidents.</p>
              </div>
            </div>
          </Panel>

          <Panel title="Danger zone" subtitle="Only the organization owner can delete it; it must not be your only organization.">
            {isOwner ? (
              <div className="flex flex-wrap items-center gap-2">
                <ActionButton variant="danger" disabled={busyAction === "delete-org" || (orgsQuery.data?.length ?? 0) <= 1} onClick={() => void deleteOrg()}>
                  <Trash2 className="size-3.5" /> {busyAction === "delete-org" ? "Deleting..." : "Delete current organization"}
                </ActionButton>
                {(orgsQuery.data?.length ?? 0) <= 1 && <p className="font-mono text-[10px] text-slate-500">Create another organization first to enable deletion.</p>}
              </div>
            ) : (
              <p className="font-mono text-[10px] text-slate-500">Only the organization owner can delete the organization.</p>
            )}
          </Panel>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Security settings" subtitle="Organization-level policy applied to members and exercises.">
          {settingsQuery.isPending && <LoadingBlock />}
          {settingsQuery.data && (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Idle session timeout (minutes)" hint="The UI signs out inactive users after this time (5-480).">
                  <Input type="number" min={5} max={480} disabled={!canWriteSettings} value={security.session_timeout_minutes} onChange={(e) => setSecurity((s) => ({ ...s, session_timeout_minutes: Number(e.target.value) }))} />
                </Field>
                <Field label="Default simulation difficulty">
                  <Select disabled={!canWriteSettings} value={security.default_difficulty} onChange={(e) => setSecurity((s) => ({ ...s, default_difficulty: e.target.value as Difficulty }))}>
                    {DIFFICULTIES.map((d) => <option key={d} value={d}>{d}</option>)}
                  </Select>
                </Field>
              </div>
              <label className="flex items-start gap-2 rounded border border-border px-3 py-2 text-xs text-slate-300">
                <input type="checkbox" checked={security.allow_member_invites} disabled={!canWriteSettings} onChange={(e) => setSecurity((s) => ({ ...s, allow_member_invites: e.target.checked }))} className="mt-0.5 accent-emerald-400" />
                <span>
                  Allow owners and admins to add members
                  <span className="mt-0.5 block text-[10px] text-slate-500">When disabled, invitations are rejected by the service layer.</span>
                </span>
              </label>
              <div className="grid gap-3 sm:grid-cols-3">
                {SLA_KEYS.map((key) => (
                  <Field key={key} label={`${key} SLA (days)`}>
                    <Input type="number" min={1} max={365} disabled={!canWriteSettings} value={sla[key] ?? ""} onChange={(e) => setSla((prev) => ({ ...prev, [key]: e.target.value }))} />
                  </Field>
                ))}
                <Field label="KEV SLA (days)">
                  <Input type="number" min={1} max={90} disabled={!canWriteSettings} value={kevDays} onChange={(e) => setKevDays(e.target.value)} />
                </Field>
              </div>
              {canWriteSettings ? (
                <div className="flex flex-wrap items-center gap-2">
                  <ActionButton variant="primary" disabled={busyAction === "settings"} onClick={() => void saveSettings()}>
                    <ShieldCheck className="size-3.5" /> {busyAction === "settings" ? "Saving..." : "Save policy & SLA settings"}
                  </ActionButton>
                  <p className="font-mono text-[10px] text-slate-600">SLA defaults and formula: docs/SCORING.md</p>
                </div>
              ) : (
                <p className="font-mono text-[11px] text-slate-500">Only owners and admins can change organization settings.</p>
              )}
            </div>
          )}
        </Panel>

        <Panel title="Security notes" subtitle="How BLACKTRACE keeps real and simulated data separate">
          <ul className="list-inside list-disc space-y-1.5 text-xs text-slate-400">
            <li>Simulated events, alerts, incidents and exercises always carry <span className="font-mono text-severity-medium">is_simulated=true</span> and are labeled <span className="font-mono text-severity-medium">SIMULATED</span>.</li>
            <li>Security Score uses real recorded findings, active incidents and configuration findings only (formula in <span className="font-mono text-slate-300">docs/SCORING.md</span>).</li>
            <li>Website analysis is passive observation only: one HTTP GET plus TLS metadata; no exploitation.</li>
            <li>Threat Map shows only recorded relationships; it does not scan the network.</li>
            <li>Passwords are hashed with Argon2id. The bootstrap account must change its temporary password on first login.</li>
          </ul>
        </Panel>
      </div>

      <Panel title="Members" subtitle={`Organization: ${user?.organization_name ?? ""}`} actions={<span className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-500"><Users className="size-3" /> {membersQuery.data?.length ?? 0} member(s)</span>}>
        {membersQuery.isPending && <LoadingBlock />}
        {membersQuery.data && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Member</th>
                  <th className="py-2 pr-3">Role</th>
                  <th className="py-2 pr-3">Joined</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {membersQuery.data.map((member) => {
                  const membershipId = String(member.id ?? member.membership_id ?? "");
                  const isSelf = member.user_id === user?.user_id;
                  return (
                    <tr key={membershipId || member.email} className="border-b border-border/60">
                      <td className="py-2 pr-3">
                        <p className="text-slate-200">{member.full_name || member.email}</p>
                        <p className="font-mono text-[10px] text-slate-500">{member.email}{isSelf ? " (you)" : ""}</p>
                      </td>
                      <td className="py-2 pr-3">
                        {canManageMembers && membershipId && !isSelf && member.role !== "owner" ? (
                          <Select
                            value={member.role}
                            className="h-7 w-32 text-[11px]"
                            aria-label={`Role for ${member.email}`}
                            onChange={(e) => roleMutation.mutate({ membershipId, role: e.target.value as Role })}
                          >
                            {ROLES.filter((role) => role !== "owner").map((role) => <option key={role} value={role}>{role}</option>)}
                          </Select>
                        ) : (
                          <span className="font-mono text-[11px] uppercase text-accent">{member.role}</span>
                        )}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[10px] text-slate-500">{String(member.created_at ?? "—").slice(0, 10)}</td>
                      <td className="py-2 text-right">
                        {canManageMembers && membershipId && !isSelf && member.role !== "owner" && (
                          <ActionButton
                            variant="ghost"
                            className="h-7 px-2 text-severity-critical"
                            disabled={removeMutation.isPending}
                            onClick={() => { if (window.confirm(`Remove ${member.email} from this organization?`)) removeMutation.mutate(membershipId); }}
                          >
                            <Trash2 className="size-3" /> Remove
                          </ActionButton>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {canInvite && (
          <div className="mt-5 border-t border-border pt-4">
            <p className="mb-2 font-mono text-[10px] uppercase tracking-wider text-slate-500">Add member</p>
            <div className="grid gap-2 sm:grid-cols-4">
              <Input placeholder="Email" type="email" value={invite.email} onChange={(e) => setInvite((p) => ({ ...p, email: e.target.value }))} aria-label="Member email" />
              <Input placeholder="Full name (optional)" value={invite.full_name} onChange={(e) => setInvite((p) => ({ ...p, full_name: e.target.value }))} aria-label="Member full name" />
              <Select value={invite.role} onChange={(e) => setInvite((p) => ({ ...p, role: e.target.value }))} aria-label="Member role">
                {ROLES.filter((role) => role !== "owner").map((role) => <option key={role} value={role}>{role}</option>)}
              </Select>
              <ActionButton variant="primary" disabled={!invite.email || inviteMutation.isPending} onClick={() => inviteMutation.mutate()}>
                {inviteMutation.isPending ? "Adding..." : "Add member"}
              </ActionButton>
            </div>
            <p className="mt-1.5 text-[10px] text-slate-600">If the email is not registered yet, an account is created with a temporary password shown once. The user must change it on first login.</p>
            {inviteMessage && <p className="mt-2 break-words rounded border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{inviteMessage}</p>}
          </div>
        )}
        {!canInvite && <p className="mt-4 font-mono text-[10px] text-slate-500">Only owners and admins can add members.</p>}
      </Panel>
    </div>
  );
}
