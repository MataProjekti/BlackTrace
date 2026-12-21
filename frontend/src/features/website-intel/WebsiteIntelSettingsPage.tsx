import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, ExternalLink, KeyRound, Lock, PlugZap, Save, Trash2 } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { IntelDestinationsResponse, IntelProvidersResponse, IntelProviderSetting } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Select } from "@/components/shared/ui";
import { cn } from "@/lib/utils";

function ProviderRow({ provider, canAdmin, destinationsNote }: { provider: IntelProviderSetting; canAdmin: boolean; destinationsNote?: string }) {
  const queryClient = useQueryClient();
  const [keyInput, setKeyInput] = useState("");
  const [enabled, setEnabled] = useState(provider.enabled);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => { setEnabled(provider.enabled); }, [provider.enabled]);

  const saveMutation = useMutation({
    mutationFn: async (payload: { api_key?: string; enabled?: boolean; clear_key?: boolean }) => (await apiClient.put(`/website-intel/providers/${provider.key}`, payload)).data,
    onSuccess: () => {
      setKeyInput("");
      setError(null);
      setSaved(true);
      window.setTimeout(() => setSaved(false), 2500);
      void queryClient.invalidateQueries({ queryKey: ["website-intel-providers"] });
    },
    onError: (err) => setError(apiErrorMessage(err, "Could not update the provider.")),
  });

  return (
    <div className="rounded-lg border border-border bg-surface-base p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2 text-xs font-semibold text-slate-100">
            {provider.label}
            <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-500">{provider.requires_key ? "API key" : "No key"}</span>
          </p>
          <p className="mt-1 max-w-2xl text-[11px] leading-relaxed text-slate-400">{provider.description}</p>
          <p className="mt-1 font-mono text-[9.5px] text-slate-600">env var: {provider.env_attr} · key scope: {provider.key_source === "organization" ? "this organization (encrypted)" : provider.key_source === "environment" ? "server environment" : provider.requires_key ? "not set" : "not required"}</p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {provider.has_key && provider.requires_key && (
            <span className="inline-flex items-center gap-1 rounded border border-accent/50 bg-accent/10 px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-accent"><KeyRound className="size-3" /> configured</span>
          )}
          <span className={cn("inline-flex rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider", enabled ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface-overlay text-slate-500")}>{enabled ? "enabled" : "disabled"}</span>
        </div>
      </div>

      {canAdmin && (
        <div className="mt-3 grid gap-2 border-t border-border pt-3 sm:grid-cols-[1fr_auto]">
          {provider.requires_key ? (
            <Field label={provider.has_key ? "Replace API key" : "API key"}>
              <Input type="password" autoComplete="off" value={keyInput} onChange={(e) => setKeyInput(e.target.value)} placeholder={provider.has_key ? "•••••••• (stored masked on the server)" : "Paste provider API key..."} className="h-8 font-mono text-[11px]" />
            </Field>
          ) : (
            <div className="flex items-end pb-1.5 text-[11px] text-slate-500">This source is public and needs no API key. You can disable or enable it.</div>
          )}
          <div className="flex flex-wrap items-end gap-1.5">
            {provider.requires_key && (
              <ActionButton variant="primary" className="h-8" disabled={saveMutation.isPending || !keyInput.trim()} onClick={() => saveMutation.mutate({ api_key: keyInput.trim(), enabled })}><Save className="size-3.5" /> Save key</ActionButton>
            )}
            <ActionButton className="h-8" disabled={saveMutation.isPending || enabled === provider.enabled} onClick={() => saveMutation.mutate({ enabled })}>
              {enabled ? "Disable" : "Enable"}
            </ActionButton>
            {provider.has_key && provider.key_source === "organization" && (
              <ActionButton variant="ghost" className="h-8 text-severity-critical" disabled={saveMutation.isPending} onClick={() => { if (window.confirm(`Remove the stored ${provider.label} key for this organization?`)) saveMutation.mutate({ clear_key: true }); }}><Trash2 className="size-3.5" /> Clear key</ActionButton>
            )}
            <label className="ml-auto inline-flex h-8 items-center gap-1.5 text-[11px] text-slate-400">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="accent-emerald-400" /> Enable
            </label>
          </div>
        </div>
      )}

      {saved && <p className="mt-2 inline-flex items-center gap-1 font-mono text-[10px] text-accent"><CheckCircle2 className="size-3" /> Saved. New investigations use this setting.</p>}
      <ErrorNote message={error} />
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[9px] text-slate-600">
        <span>{destinationsNote ?? ""}</span>
        <a href={provider.homepage} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline"><ExternalLink className="size-3" /> Provider / key page</a>
      </div>
    </div>
  );
}

function DestinationRow({ destKey, dest, abuseTypes, canAdmin }: { destKey: string; dest: IntelDestinationsResponse["destinations"][number]; abuseTypes: Record<string, string>; canAdmin: boolean }) {
  const queryClient = useQueryClient();
  const [urlInput, setUrlInput] = useState(dest.url ?? "");
  const [noteInput, setNoteInput] = useState(dest.note_override ?? "");
  const [enabled, setEnabled] = useState(dest.enabled);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    setUrlInput(dest.url ?? "");
    setNoteInput(dest.note_override ?? "");
    setEnabled(dest.enabled);
  }, [dest.url, dest.note_override, dest.enabled]);

  const saveMutation = useMutation({
    mutationFn: async () => (await apiClient.put(`/website-intel/destinations/${destKey}`, { url: urlInput.trim() || null, note: noteInput.trim() || null, enabled })).data,
    onSuccess: () => {
      setError(null); setSaved(true); window.setTimeout(() => setSaved(false), 2500);
      void queryClient.invalidateQueries({ queryKey: ["website-intel-destinations"] });
    },
    onError: (err) => setError(apiErrorMessage(err, "Could not update the destination.")),
  });

  return (
    <div className="rounded-lg border border-border bg-surface-base p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2 text-xs font-semibold text-slate-100">
            <span>{dest.region === "RS" ? "🇷🇸" : "🌍"}</span> {dest.name}
            <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-500">{dest.region} · {destKey}</span>
            {dest.is_overridden && <span className="rounded border border-severity-medium/50 bg-severity-medium/10 px-1.5 py-0.5 font-mono text-[9px] uppercase text-severity-medium">org override</span>}
            <span className={cn("inline-flex rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider", dest.enabled ? "border-accent/50 bg-accent/10 text-accent" : "border-border bg-surface-overlay text-slate-500")}>{dest.enabled ? "enabled" : "disabled"}</span>
          </p>
          <p className="mt-1 text-[11px] text-slate-400">{dest.description}</p>
          <p className="mt-1 text-[10.5px] text-slate-500"><span className="font-mono text-[9px] uppercase tracking-wider text-slate-600">Handles:</span> {dest.handles}</p>
          <p className="mt-1 flex flex-wrap gap-1">
            {dest.types.map((t) => <span key={t} className="rounded border border-border px-1.5 py-0.5 font-mono text-[9px] text-slate-400">{abuseTypes[t] ?? t}</span>)}
          </p>
          {dest.url ? (
            <a href={dest.url} target="_blank" rel="noopener noreferrer" className="mt-1.5 inline-flex items-center gap-1 break-all font-mono text-[10px] text-accent hover:underline"><ExternalLink className="size-3 shrink-0" /> {dest.url}</a>
          ) : <p className="mt-1.5 font-mono text-[10px] text-slate-500">No official URL in registry. {dest.contact ? `Contact: ${dest.contact}` : "Contact your hosting provider manually."}</p>}
        </div>
      </div>

      {canAdmin && (
        <div className="mt-3 grid gap-2 border-t border-border pt-3 sm:grid-cols-2">
          <Field label="Official URL (override)" hint="Must start with https:// (or http://). Leave empty to keep the verified default.">
            <Input value={urlInput} onChange={(e) => setUrlInput(e.target.value)} placeholder={dest.url ?? "No URL"} className="h-8 font-mono text-[10.5px]" />
          </Field>
          <Field label="Note shown in the report editor">
            <Input value={noteInput} onChange={(e) => setNoteInput(e.target.value)} placeholder="Optional note for analysts" className="h-8 text-[11px]" />
          </Field>
          <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-400"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="accent-emerald-400" /> Enabled for new report drafts</label>
            <ActionButton variant="primary" className="ml-auto h-8" disabled={saveMutation.isPending} onClick={() => saveMutation.mutate()}><Save className="size-3.5" /> Save destination</ActionButton>
            {dest.is_overridden && (
              <ActionButton variant="ghost" className="h-8 text-severity-critical" disabled={saveMutation.isPending} onClick={() => { setUrlInput(""); setNoteInput(""); setEnabled(true); saveMutation.mutate(); }}><Trash2 className="size-3.5" /> Reset to official default</ActionButton>
            )}
          </div>
        </div>
      )}
      {saved && <p className="mt-2 inline-flex items-center gap-1 font-mono text-[10px] text-accent"><CheckCircle2 className="size-3" /> Saved.</p>}
      <ErrorNote message={error} />
    </div>
  );
}

export function WebsiteIntelSettingsPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const canAdmin = hasPermission("website_intel:admin");
  const [region, setRegion] = useState("all");

  const providersQuery = useQuery({
    queryKey: ["website-intel-providers"],
    queryFn: async () => (await apiClient.get<IntelProvidersResponse>("/website-intel/providers")).data,
  });
  const destinationsQuery = useQuery({
    queryKey: ["website-intel-destinations"],
    queryFn: async () => (await apiClient.get<IntelDestinationsResponse>("/website-intel/destinations")).data,
  });

  const providers = providersQuery.data?.providers ?? [];
  const destinations = destinationsQuery.data?.destinations ?? [];
  const abuseTypes = destinationsQuery.data?.abuse_types ?? {};
  const visibleDestinations = destinations.filter((d) => region === "all" || d.region === region);

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Website intel · Configuration</p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-semibold tracking-tight text-slate-100"><PlugZap className="size-6 text-accent" /> Threat Intelligence Providers &amp; Reporting Destinations</h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Connect optional external threat-intelligence services and review the official abuse reporting channels. Providers without a key show <span className="font-mono">NOT CONFIGURED</span> and never break other sources.
          </p>
        </div>
      </header>

      {!canAdmin && (
        <div className="flex items-start gap-2 rounded-md border border-border bg-surface-raised px-3 py-2 text-[11px] text-slate-400">
          <Lock className="mt-0.5 size-3.5 shrink-0" /> You can view these settings. Only owners and admins can change provider keys or destination overrides.
        </div>
      )}

      <Panel title="External intelligence providers" subtitle={providersQuery.data?.note ?? "API keys are stored encrypted on the server and are never returned to the browser."}>
        {providersQuery.isPending && <LoadingBlock label="Loading providers..." />}
        {providersQuery.isError && <ErrorNote message="Could not load provider settings." />}
        {providersQuery.data?.key_storage && (
          <div className="mb-3 flex items-start gap-2 rounded border border-accent/25 bg-accent/5 px-3 py-2 font-mono text-[10px] text-slate-400">
            <KeyRound className="mt-0.5 size-3.5 shrink-0 text-accent" /> {providersQuery.data.key_storage}
          </div>
        )}
        <div className="space-y-3">
          {providers.map((provider) => <ProviderRow key={provider.key} provider={provider} canAdmin={canAdmin} />)}
        </div>
      </Panel>

      <Panel
        title="Official abuse reporting destinations"
        subtitle={destinationsQuery.data?.note ?? "Official links only. Serbian channels are listed first for abuse types they handle."}
        actions={
          <Select value={region} onChange={(e) => setRegion(e.target.value)} className="h-8 w-40 text-[11px]" aria-label="Filter destinations by region">
            <option value="all">All regions</option>
            <option value="RS">Serbia (RS)</option>
            <option value="INTL">International</option>
          </Select>
        }
      >
        {destinationsQuery.isPending && <LoadingBlock label="Loading destinations..." />}
        {destinationsQuery.isError && <ErrorNote message="Could not load reporting destinations." />}
        {!destinationsQuery.isPending && visibleDestinations.length === 0 && <EmptyState title="No destinations" body="Change the region filter." />}
        <div className="space-y-3">
          {visibleDestinations.map((dest) => <DestinationRow key={dest.key} destKey={dest.key} dest={dest} abuseTypes={abuseTypes} canAdmin={canAdmin} />)}
        </div>
      </Panel>
    </div>
  );
}
