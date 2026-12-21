import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { Plus, Search, Trash2 } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { Asset, Paged } from "@/types/api";
import { Panel, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Modal, Pagination, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";

interface AssetForm {
  hostname: string;
  asset_type: string;
  ip_address: string;
  os: string;
  environment: string;
  criticality: string;
  status: string;
  owner_team: string;
  is_internet_facing: boolean;
}

export function AssetsPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const queryClient = useQueryClient();
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [criticality, setCriticality] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const form = useForm<AssetForm>({
    defaultValues: {
      hostname: "",
      asset_type: "server",
      ip_address: "",
      os: "",
      environment: "prod",
      criticality: "medium",
      status: "active",
      owner_team: "",
      is_internet_facing: false,
    },
  });

  const params: Record<string, string | number> = { page, page_size: 25 };
  if (search) params.q = search;
  if (status) params.status = status;
  if (criticality) params.criticality = criticality;

  const query = useQuery({
    queryKey: ["assets", params],
    queryFn: async () => (await apiClient.get<Paged<Asset>>("/assets", { params })).data,
  });

  const createMutation = useMutation({
    mutationFn: async (values: AssetForm) => {
      const payload = {
        ...values,
        ip_address: values.ip_address || null,
        os: values.os || null,
        environment: values.environment || null,
        owner_team: values.owner_team || null,
      };
      return (await apiClient.post<Asset>("/assets", payload)).data;
    },
    onSuccess: () => {
      setOpen(false);
      setError(null);
      form.reset();
      void queryClient.invalidateQueries({ queryKey: ["assets"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
      void queryClient.invalidateQueries({ queryKey: ["threat-map"] });
    },
    onError: (err) => setError(apiErrorMessage(err, "Could not create asset.")),
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => (await apiClient.delete(`/assets/${id}`)).data,
    onSuccess: () => {
      setDeleteError(null);
      void queryClient.invalidateQueries({ queryKey: ["assets"] });
      void queryClient.invalidateQueries({ queryKey: ["threat-map"] });
    },
    onError: (err) => setDeleteError(apiErrorMessage(err, "Could not delete asset.")),
  });

  const openCreate = () => {
    form.reset();
    setError(null);
    setOpen(true);
  };

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Asset inventory</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Assets</h1>
          <p className="mt-1 text-xs text-slate-500">Recorded inventory for your organization only. Software inventory drives vulnerability correlation.</p>
        </div>
        {hasPermission("assets:write") && (
          <ActionButton variant="primary" onClick={openCreate}>
            <Plus className="size-3.5" /> Add asset
          </ActionButton>
        )}
      </header>

      <ErrorNote message={deleteError} />

      <Panel>
        <form
          onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(q.trim()); }}
          className="mb-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4"
        >
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-slate-600" aria-hidden="true" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search hostname, IP, owner team" className="pl-8" aria-label="Search assets" />
          </div>
          <Select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} aria-label="Filter asset status">
            <option value="">All statuses</option>
            {["active", "degraded", "inactive", "maintenance", "retired"].map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
          <Select value={criticality} onChange={(e) => { setCriticality(e.target.value); setPage(1); }} aria-label="Filter criticality">
            <option value="">All criticalities</option>
            {["critical", "high", "medium", "low"].map((c) => <option key={c} value={c}>{c}</option>)}
          </Select>
        </form>

        {query.isError && <ErrorNote message="Could not load assets." />}
        {query.isPending && <LoadingBlock />}
        {query.data && query.data.items.length === 0 && (
          <EmptyState title="No assets recorded" body="Add an asset to start inventory, correlation and threat mapping." />
        )}
        {query.data && query.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Hostname</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Environment</th>
                  <th className="py-2 pr-3">Criticality</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Internet-facing</th>
                  <th className="py-2 pr-3">Updated</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {query.data.items.map((asset) => (
                  <tr key={asset.id} className="border-b border-border/60 hover:bg-surface-overlay/40">
                    <td className="py-2.5 pr-3 font-mono">
                      <Link to={`/assets/${asset.id}`} className="text-slate-100 hover:text-accent">{asset.hostname}</Link>
                      {asset.ip_address && <span className="ml-2 text-[10px] text-slate-500">{asset.ip_address}</span>}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400">{asset.asset_type}</td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">{asset.environment ?? "—"}</td>
                    <td className="py-2.5 pr-3"><StatusPill status={asset.criticality} /></td>
                    <td className="py-2.5 pr-3"><StatusPill status={asset.status} /></td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">{asset.is_internet_facing ? "YES" : "no"}</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-500">{formatDateTime(asset.updated_at)}</td>
                    <td className="py-2.5 text-right">
                      {hasPermission("assets:delete") && (
                        <button
                          type="button"
                          aria-label={`Delete ${asset.hostname}`}
                          className="rounded p-1 text-slate-500 hover:bg-severity-critical/10 hover:text-severity-critical"
                          onClick={() => {
                            if (window.confirm(`Delete ${asset.hostname}? This is a soft delete.`)) deleteMutation.mutate(asset.id);
                          }}
                        >
                          <Trash2 className="size-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {query.data && <div className="mt-4"><Pagination page={query.data.page} pages={query.data.pages} total={query.data.total} onPage={setPage} /></div>}
      </Panel>

      <Modal open={open} onClose={() => setOpen(false)} title="Add asset" width="max-w-xl">
        <form onSubmit={form.handleSubmit((values) => createMutation.mutate(values))} className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Hostname"><Input required {...form.register("hostname", { required: true })} /></Field>
            <Field label="Asset type">
              <Select {...form.register("asset_type")}>
                {["server", "workstation", "database", "network", "cloud", "iot", "other"].map((t) => <option key={t} value={t}>{t}</option>)}
              </Select>
            </Field>
            <Field label="IP address"><Input {...form.register("ip_address")} placeholder="10.0.0.15" /></Field>
            <Field label="OS"><Input {...form.register("os")} placeholder="Ubuntu 22.04" /></Field>
            <Field label="Environment">
              <Select {...form.register("environment")}>
                {["prod", "staging", "dev", "corp", "other"].map((e) => <option key={e} value={e}>{e}</option>)}
              </Select>
            </Field>
            <Field label="Criticality">
              <Select {...form.register("criticality")}>
                {["critical", "high", "medium", "low"].map((c) => <option key={c} value={c}>{c}</option>)}
              </Select>
            </Field>
            <Field label="Owner team"><Input {...form.register("owner_team")} /></Field>
            <label className="mt-6 flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" {...form.register("is_internet_facing")} className="size-4 accent-[#00FF9C]" />
              Internet-facing
            </label>
          </div>
          <ErrorNote message={error} />
          <div className="flex justify-end gap-2">
            <ActionButton onClick={() => setOpen(false)}>Cancel</ActionButton>
            <ActionButton type="submit" variant="primary" disabled={createMutation.isPending}>
              {createMutation.isPending ? "Creating..." : "Create asset"}
            </ActionButton>
          </div>
        </form>
      </Modal>
    </div>
  );
}
