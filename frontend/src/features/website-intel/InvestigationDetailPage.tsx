import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  ExternalLink,
  FileText,
  Globe,
  Radar,
  Server,
  Shield,
  XCircle,
} from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { AbuseReportDetail, IntelClassification, IntelInvestigationDetail } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, LoadingBlock, Modal, Select } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Meter, RiskTag, ScoreRing, StatusTag, StrengthTag, riskColor } from "@/features/website-intel/shared";

function KeyValue({ label, value, mono = true }: { label: string; value: string | number | null | undefined; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-border/60 py-1.5 last:border-b-0">
      <span className="shrink-0 font-mono text-[9.5px] uppercase tracking-wider text-slate-500">{label}</span>
      <span className={cn("break-all text-right text-[11px] text-slate-300", mono && "font-mono text-[10.5px]")}>{value === null || value === undefined || value === "" ? "Not available" : String(value)}</span>
    </div>
  );
}

function ClassificationCard({ item }: { item: IntelClassification }) {
  const [open, setOpen] = useState(false);
  const color = riskColor(item.risk_level);
  const hasEvidence = item.evidence.length > 0;
  return (
    <div className="rounded-lg border bg-surface-base p-3" style={{ borderColor: hasEvidence ? `${color}44` : undefined }}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-xs font-semibold text-slate-100">{item.label}</p>
          <p className="mt-0.5 font-mono text-[9px] uppercase tracking-wider text-slate-600">{item.key}</p>
        </div>
        <StatusTag status={item.status} />
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        <RiskTag level={item.risk_level} />
        <span className="font-mono text-[10px] text-slate-500">confidence {item.confidence}%</span>
        <span className="font-mono text-[10px] text-slate-600">score {item.score}</span>
      </div>
      <div className="mt-2">
        <Meter value={item.confidence} color={color} />
      </div>
      <p className="mt-2 text-[11px] leading-relaxed text-slate-400">{item.summary}</p>
      {hasEvidence && (
        <div className="mt-2">
          <button type="button" onClick={() => setOpen((v) => !v)} className="font-mono text-[10px] uppercase tracking-wider text-accent hover:underline">
            {open ? "Hide evidence" : `Why? ${item.evidence.length} evidence item(s)`}
          </button>
          {open && (
            <div className="mt-2 space-y-2">
              {item.evidence.map((ev, idx) => (
                <div key={`${ev.title}-${idx}`} className="rounded border border-border px-2.5 py-2">
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-[11px] font-medium text-slate-200">{ev.title}</p>
                    <StrengthTag strength={ev.strength} />
                  </div>
                  <p className="mt-1 text-[10.5px] leading-relaxed text-slate-500">{ev.detail}</p>
                  <p className="mt-1 font-mono text-[9px] text-slate-600">
                    source {ev.source}{ev.source_url ? <> · <a href={ev.source_url} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">{ev.source_url}</a></> : null} · {ev.observed_at ? formatDateTime(ev.observed_at) : ""}
                  </p>
                </div>
              ))}
              {item.recommended_actions.length > 0 && (
                <div className="rounded border border-accent/25 bg-accent/5 px-2.5 py-2">
                  <p className="font-mono text-[9px] uppercase tracking-wider text-accent">Recommended actions</p>
                  <ul className="mt-1 list-inside list-disc space-y-0.5 text-[10.5px] text-slate-400">
                    {item.recommended_actions.map((a) => <li key={a}>{a}</li>)}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function InvestigationDetailPage() {
  const { investigationId } = useParams<{ investigationId: string }>();
  const navigate = useNavigate();
  const hasPermission = useAuth((state) => state.hasPermission);
  const canWrite = hasPermission("website_intel:write");
  const [prepareOpen, setPrepareOpen] = useState(false);
  const [abuseType, setAbuseType] = useState("");
  const [destinationKey, setDestinationKey] = useState("");
  const [error, setError] = useState<string | null>(null);

  const detailQuery = useQuery({
    queryKey: ["website-intel-investigation", investigationId],
    queryFn: async () => (await apiClient.get<IntelInvestigationDetail>(`/website-intel/investigations/${investigationId}`)).data,
    enabled: Boolean(investigationId),
    retry: false,
  });

  const prepareMutation = useMutation({
    mutationFn: async () => {
      const { data } = await apiClient.post<AbuseReportDetail>(`/website-intel/investigations/${investigationId}/reports/prepare`, {
        abuse_type: abuseType || undefined,
        destination_key: destinationKey || undefined,
      });
      return data;
    },
    onSuccess: (data) => {
      setPrepareOpen(false);
      navigate(`/website-intel/reports/${data.id}`);
    },
    onError: (err) => setError(apiErrorMessage(err, "Could not prepare the report.")),
  });

  const data = detailQuery.data;
  const result = data?.result;
  const overall = result?.overall;
  const availableTypes = overall?.abuse_types ?? [];
  const destinationsForType = useMemo(() => {
    const all = result?.reporting.all_destinations ?? [];
    if (!abuseType) return [];
    return all.filter((d) => d.enabled && (d.types.includes(abuseType) || d.key === "hosting_provider"));
  }, [result, abuseType]);

  const openPrepare = () => {
    if (availableTypes.length === 0) return;
    setAbuseType(availableTypes[0]);
    const first = result?.reporting.all_destinations.find((d) => d.enabled && d.types.includes(availableTypes[0]));
    setDestinationKey(first?.key ?? "");
    setError(null);
    setPrepareOpen(true);
  };

  if (detailQuery.isPending) return <LoadingBlock label="Loading investigation..." />;
  if (detailQuery.isError || !data || !result || !overall) {
    return (
      <div className="space-y-3">
        <Link to="/website-intel/investigations" className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-500 hover:text-accent"><ArrowLeft className="size-3" /> Investigation history</Link>
        <ErrorNote message="This investigation could not be loaded or belongs to another organization." />
        <EmptyState title="Investigation unavailable" body="Pick another investigation from the history." />
      </div>
    );
  }

  const domain = result.technical.domain || {};
  const dns = result.technical.dns || {};
  const hosting = result.technical.hosting || [];
  const tls = result.technical.tls || {};
  const http = result.technical.http;
  const ct = result.technical.certificate_transparency || {};
  const content = result.technical.content || {};
  const providers = result.intelligence.providers;
  const positive = result.classifications.filter((c) => c.score > 0).length;
  const color = riskColor(overall.risk_level);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link to="/website-intel/investigations" className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-500 hover:text-accent">
          <ArrowLeft className="size-3" /> Investigation history
        </Link>
        <div className="flex flex-wrap gap-2">
          <ActionButton onClick={() => void downloadAuthenticatedFile(`/website-intel/investigations/${data.id}/pdf`, `blacktrace-website-investigation-${data.hostname}.pdf`)}>
            <Download className="size-3.5" /> Download investigation PDF
          </ActionButton>
          {canWrite && (
            <ActionButton variant="primary" disabled={availableTypes.length === 0} onClick={openPrepare} title={availableTypes.length === 0 ? "No abuse indicators were detected" : "Prepare an abuse report draft"}>
              <FileText className="size-3.5" /> Prepare official report
            </ActionButton>
          )}
        </div>
      </div>

      {availableTypes.length === 0 && canWrite && (
        <div className="rounded-md border border-border bg-surface-raised px-3 py-2 font-mono text-[10px] text-slate-500">
          No abuse type was assigned because no indicators were detected in the checked sources. A report button appears only when evidence supports a category.
        </div>
      )}

      <header className="relative overflow-hidden rounded-xl border border-border bg-surface-raised p-4 sm:p-5">
        <div className="pointer-events-none absolute inset-y-0 left-0 w-1" style={{ backgroundColor: color }} />
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.2em] text-accent">
              <Radar className="size-3" /> Website investigation report
              <span className="rounded border border-severity-info/40 bg-severity-info/10 px-1.5 py-0.5 text-[9px] text-severity-info">REAL · PASSIVE OBSERVATIONS</span>
              {!data.external_intel_consent && <span className="rounded border border-border px-1.5 py-0.5 text-[9px] text-slate-400">EXTERNAL LOOKUPS SKIPPED</span>}
            </p>
            <h1 className="mt-1.5 break-all font-mono text-lg font-semibold text-slate-100 sm:text-xl">{data.hostname}</h1>
            <p className="mt-0.5 break-all text-[11px] text-slate-500">{data.url}{data.final_url && data.final_url !== data.url ? ` → ${data.final_url}` : ""}</p>
            <p className="mt-1 font-mono text-[10px] text-slate-600">investigated {formatDateTime(result.investigated_at)} · {overall.positive_category_count} categor{overall.positive_category_count === 1 ? "y" : "ies"} with indicators</p>
          </div>
        </div>
      </header>

      {/* A. Overall threat assessment */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="A · Overall threat assessment" subtitle="Evidence-based indicator assessment, not a legal finding" className="lg:col-span-1">
          <div className="flex flex-col items-center gap-3">
            <ScoreRing score={overall.risk_score} level={overall.risk_level} />
            <div className="flex flex-wrap items-center justify-center gap-2">
              <RiskTag level={overall.risk_level} />
              <StatusTag status={overall.status} />
            </div>
            <div className="w-full space-y-2">
              <div>
                <div className="mb-1 flex justify-between font-mono text-[9.5px] uppercase tracking-wider text-slate-500"><span>Confidence</span><span className="text-slate-300">{overall.confidence}%</span></div>
                <Meter value={overall.confidence} color={color} />
              </div>
              <KeyValue label="Top classification" value={overall.top_category_label} mono={false} />
              <KeyValue label="Investigation status" value={data.status} />
            </div>
            <p className="w-full rounded border border-border bg-surface-base px-3 py-2 text-[11px] leading-relaxed text-slate-400">{overall.assessment}</p>
            <p className="font-mono text-[9px] leading-relaxed text-slate-600">{overall.note}</p>
          </div>
        </Panel>

        <Panel title="Investigation timeline" subtitle="Stages actually performed or skipped" className="lg:col-span-2">
          <ol className="relative space-y-2 border-l border-border pl-4">
            {result.stages.map((stage, index) => (
              <li key={stage.key} className="relative">
                <span className="absolute -left-[21px] top-1.5 size-2 rounded-full" style={{ backgroundColor: stage.status === "completed" ? "#00FF9C" : stage.status === "skipped" ? "#475569" : "#FF8A3D" }} />
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[9px] text-slate-600">{String(index + 1).padStart(2, "0")}</span>
                  <p className="text-xs font-medium text-slate-200">{stage.label}</p>
                  <span className={cn("rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider", stage.status === "completed" ? "border-accent/40 bg-accent/10 text-accent" : stage.status === "skipped" ? "border-border bg-surface-overlay text-slate-500" : "border-severity-high/40 bg-severity-high/10 text-severity-high")}>{stage.status}</span>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-500">{stage.detail}</p>
              </li>
            ))}
          </ol>
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-border pt-3">
            {overall.abuse_types.length > 0 ? (
              <>
                <span className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Possible abuse types:</span>
                {overall.abuse_types.map((t) => <span key={t} className="rounded border border-severity-high/40 bg-severity-high/10 px-2 py-0.5 font-mono text-[9.5px] uppercase text-severity-high">{t.replace(/_/g, " ")}</span>)}
              </>
            ) : <span className="font-mono text-[9.5px] text-slate-600">No abuse type assigned.</span>}
          </div>
        </Panel>
      </div>

      {/* B. Technical information */}
      <div>
        <h2 className="mb-2 font-mono text-[10px] uppercase tracking-[0.22em] text-slate-500">B · Technical information</h2>
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel title="Domain and registration" subtitle={domain.availability === "available" ? `Source: ${domain.source}` : "RDAP registration"}>
            {domain.availability === "available" ? (
              <div>
                <KeyValue label="Domain" value={domain.domain} />
                <KeyValue label="Registrar" value={domain.registrar} />
                <KeyValue label="Created" value={domain.created_at} />
                <KeyValue label="Expires" value={domain.expires_at} />
                <KeyValue label="Domain age" value={domain.age_days !== null && domain.age_days !== undefined ? `${domain.age_days} day(s)` : "Not available"} />
                <KeyValue label="Registrant org" value={domain.registrant_org} />
                <KeyValue label="Registrar abuse" value={domain.registrar_abuse} />
                <KeyValue label="Statuses" value={(domain.statuses || []).join(", ")} />
                <KeyValue label="Nameservers" value={(domain.nameservers || []).join(", ")} />
              </div>
            ) : (
              <p className="text-[11px] text-slate-500">{domain.error || "Not available."}</p>
            )}
          </Panel>

          <Panel title="DNS records" subtitle={dns.availability === "available" ? `Resolver: ${dns.resolver}` : "DNS-over-HTTPS lookup"}>
            {dns.availability === "available" ? (
              <div>
                {(["a", "aaaa", "mx", "ns", "txt", "cname", "caa"] as const).map((key) => (
                  <KeyValue key={key} label={key.toUpperCase()} value={(dns[key] || []).join(", ")} />
                ))}
                {dns.warning && <p className="mt-2 font-mono text-[9px] text-severity-medium">{dns.warning}</p>}
              </div>
            ) : (
              <p className="text-[11px] text-slate-500">{dns.error || (dns.availability === "skipped_no_consent" ? "Skipped: external lookup consent was not given." : "Not available.")}</p>
            )}
          </Panel>

          <Panel title="IP, ASN and hosting" subtitle="Approximate hosting geolocation, not the physical location of the operator">
            {hosting.length === 0 ? (
              <p className="text-[11px] text-slate-500">{result.external_intel_consent ? "No public IP address or hosting data was available." : "Skipped: external lookup consent was not given."}</p>
            ) : (
              <div className="space-y-2">
                {hosting.map((host) => (
                  <div key={String(host.ip)} className="rounded border border-border px-3 py-2">
                    {host.availability === "available" ? (
                      <>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-xs text-slate-200">{host.ip}</span>
                          <span className="font-mono text-[10px] text-accent">{host.asn || "ASN unknown"}</span>
                        </div>
                        <p className="mt-1 text-[11px] text-slate-400">{host.org || "Organization unknown"}</p>
                        <p className="mt-0.5 font-mono text-[10px] text-slate-500">{[host.city, host.region, host.country].filter(Boolean).join(", ") || "Location unknown"}{typeof host.lat === "number" ? ` · approx ${host.lat.toFixed(2)}, ${host.lon.toFixed(2)}` : ""}</p>
                        <p className="mt-1 font-mono text-[9px] text-slate-600">source {host.source}</p>
                      </>
                    ) : (
                      <p className="font-mono text-[10px] text-slate-500">{host.ip}: {host.error || "geolocation unavailable"}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="SSL / TLS certificate" subtitle="Direct TLS probe of the final host">
            {tls.available ? (
              <div>
                <KeyValue label="Protocol" value={tls.version} />
                <KeyValue label="Cipher" value={tls.cipher} />
                <KeyValue label="Issuer" value={tls.issuer} />
                <KeyValue label="Subject" value={tls.subject} />
                <KeyValue label="Expires" value={tls.expires_at} />
                <KeyValue label="Days until expiry" value={tls.days_until_expiry !== null && tls.days_until_expiry !== undefined ? `${tls.days_until_expiry} day(s)` : "Not available"} />
              </div>
            ) : (
              <p className="flex items-start gap-2 text-[11px] text-slate-500"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-severity-medium" /> {tls.error || "TLS not available."}</p>
            )}
            <div className="mt-3 border-t border-border pt-3">
              <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Certificate transparency (crt.sh)</p>
              {ct.availability === "available" ? (
                <div className="mt-1">
                  <KeyValue label="Log entries" value={ct.certificate_count} />
                  <KeyValue label="Unique names" value={ct.unique_names} />
                  <KeyValue label="Earliest notBefore" value={ct.earliest_not_before} />
                  <KeyValue label="Latest notBefore" value={ct.latest_not_before} />
                </div>
              ) : <p className="mt-1 text-[11px] text-slate-500">{ct.error || (ct.availability === "skipped_no_consent" ? "Skipped: external lookup consent was not given." : "Not available.")}</p>}
            </div>
          </Panel>

          <Panel title="HTTP security analysis" subtitle={`HTTP ${http.status_code ?? "—"} · HTTPS ${http.https ? "yes" : "no"} · ${http.redirect_chain.length} redirect(s)`}>
            {http.error && <p className="mb-2 font-mono text-[10px] text-severity-high">{http.error}</p>}
            {http.redirect_chain.length > 0 && (
              <div className="mb-3 rounded border border-border bg-black/40 p-2.5">
                <p className="mb-1.5 font-mono text-[9px] uppercase tracking-wider text-slate-500">Redirect chain</p>
                {http.redirect_chain.map((hop, idx) => (
                  <p key={`${hop.from}-${idx}`} className="break-all font-mono text-[10px] text-slate-400">{idx + 1}. {hop.from} <span className="text-severity-medium">[{hop.status}]</span> → {hop.to}</p>
                ))}
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[11px]">
                <thead><tr className="border-b border-border font-mono text-[9px] uppercase tracking-wider text-slate-500"><th className="py-1.5 pr-2">Security header</th><th className="py-1.5 pr-2">Status</th><th className="py-1.5">Observed value</th></tr></thead>
                <tbody>
                  {http.security_headers.map((header) => (
                    <tr key={header.header} className="border-b border-border/60 align-top">
                      <td className="py-1.5 pr-2 text-slate-300">{header.label}<span className="block font-mono text-[9px] text-slate-600">{header.header}</span></td>
                      <td className="py-1.5 pr-2">{header.present ? <span className="inline-flex items-center gap-1 font-mono text-[10px] text-accent"><CheckCircle2 className="size-3" /> present</span> : <span className="inline-flex items-center gap-1 font-mono text-[10px] text-severity-high"><XCircle className="size-3" /> missing</span>}</td>
                      <td className="max-w-48 break-all py-1.5 font-mono text-[9.5px] text-slate-500">{header.value ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {http.http_security_findings.length > 0 && (
              <div className="mt-3 border-t border-border pt-2">
                <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Passive header findings</p>
                <ul className="mt-1 space-y-1">
                  {http.http_security_findings.slice(0, 6).map((f) => (
                    <li key={f.id} className="text-[10.5px] text-slate-400"><span className="text-slate-200">{f.title}</span> — {f.detail}</li>
                  ))}
                </ul>
              </div>
            )}
          </Panel>

          <Panel title="Technologies and content indicators" subtitle="Passive HTML parsing. Scripts and files are never executed or downloaded.">
            <div className="flex flex-wrap gap-1.5">
              {http.technologies.length === 0 ? <span className="font-mono text-[10px] text-slate-600">No clear technology fingerprints observed.</span> : http.technologies.map((tech) => <span key={tech} className="rounded border border-border bg-surface-base px-2 py-0.5 font-mono text-[10px] text-slate-300">{tech}</span>)}
            </div>
            <div className="mt-3 grid gap-1.5 sm:grid-cols-2">
              <KeyValue label="Cookies observed" value={http.cookies_count} />
              <KeyValue label="Page title" value={content.title || "Not available"} mono={false} />
              <KeyValue label="Forms" value={`${content.forms?.length ?? 0} form(s)`} />
              <KeyValue label="Password form" value={content.has_password_form ? "Present" : "Not observed"} />
              <KeyValue label="External form action" value={content.password_form_external ? "Yes (strong indicator)" : "No"} />
              <KeyValue label="Scripts (external / inline flagged)" value={`${content.scripts?.filter((s) => !s.inline).length ?? 0} / ${content.scripts?.filter((s) => s.inline).length ?? 0}`} />
              <KeyValue label="External script domains" value={(content.external_script_domains || []).join(", ") || "None"} />
              <KeyValue label="Meta refresh redirects" value={(content.meta_refresh || []).join(", ") || "None"} />
            </div>
            {(content.download_links?.length ?? 0) > 0 && (
              <div className="mt-2 rounded border border-severity-high/30 bg-severity-high/5 p-2">
                <p className="font-mono text-[9px] uppercase tracking-wider text-severity-high">Download links detected ({content.download_links?.length}) — not downloaded</p>
                {content.download_links?.slice(0, 5).map((d) => <p key={d.url} className="mt-1 break-all font-mono text-[9.5px] text-slate-400">.{d.extension} · {d.url}</p>)}
              </div>
            )}
            {Object.keys(content.keyword_hits || {}).length > 0 && (
              <div className="mt-3 border-t border-border pt-2">
                <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Wording signals in page HTML</p>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {Object.entries(content.keyword_hits || {}).map(([group, words]) => (
                    <span key={group} className="rounded border border-border bg-surface-base px-2 py-0.5 font-mono text-[9.5px] text-slate-400">
                      <span className="text-severity-medium">{group}</span>: {words.slice(0, 4).join(", ")}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {((content.wallet_addresses?.btc?.length ?? 0) + (content.wallet_addresses?.eth?.length ?? 0)) > 0 && (
              <div className="mt-2 rounded border border-severity-medium/30 bg-severity-medium/5 p-2">
                <p className="font-mono text-[9px] uppercase tracking-wider text-severity-medium">Public wallet addresses observed</p>
                {[...(content.wallet_addresses?.btc || []), ...(content.wallet_addresses?.eth || [])].slice(0, 4).map((addr) => <p key={addr} className="mt-1 break-all font-mono text-[9.5px] text-slate-400">{addr}</p>)}
              </div>
            )}
          </Panel>
        </div>
      </div>

      {/* C. Threat intelligence */}
      <div>
        <h2 className="mb-2 flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.22em] text-slate-500">
          C · Threat intelligence
          {result.intelligence.contributed_sources.length > 0 && <span className="rounded border border-severity-high/40 bg-severity-high/10 px-1.5 py-0.5 text-[9px] text-severity-high">CONTRIBUTED: {result.intelligence.contributed_sources.join(", ")}</span>}
        </h2>
        <Panel title="External provider results" subtitle={result.intelligence.consent ? "Only real provider responses are shown. Unavailable sources state their status." : "External provider lookups were skipped because consent was not given."}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead>
                <tr className="border-b border-border font-mono text-[9px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Provider</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Result</th>
                  <th className="py-2 pr-3">Indicators</th>
                  <th className="py-2">References</th>
                </tr>
              </thead>
              <tbody>
                {providers.map((provider) => (
                  <tr key={provider.provider} className="border-b border-border/60 align-top">
                    <td className="py-2 pr-3 font-mono text-[10.5px] text-slate-200">{provider.provider.replace(/_/g, " ")}</td>
                    <td className="py-2 pr-3"><StatusTag status={provider.status} /></td>
                    <td className="max-w-64 py-2 pr-3 text-slate-400">{provider.summary}</td>
                    <td className="py-2 pr-3">
                      {provider.indicators.length === 0 ? <span className="font-mono text-[10px] text-slate-600">none</span> : (
                        <ul className="space-y-1">
                          {provider.indicators.map((ind) => <li key={ind.title} className="max-w-64 text-[10.5px] text-slate-300">{ind.title}<span className="block text-[10px] text-slate-500">{ind.detail}</span></li>)}
                        </ul>
                      )}
                    </td>
                    <td className="py-2">
                      {provider.references.length === 0 ? <span className="font-mono text-[10px] text-slate-600">—</span> : provider.references.map((ref) => (
                        <a key={ref.url} href={ref.url} target="_blank" rel="noopener noreferrer" className="mb-1 flex items-center gap-1 break-all font-mono text-[9.5px] text-accent hover:underline"><ExternalLink className="size-3 shrink-0" /> {ref.label}</a>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {/* D. Abuse classification */}
      <div>
        <h2 className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-[0.22em] text-slate-500">
          <span>D · Abuse classification — {positive} of {result.classifications.length} categories with indicators</span>
          <span className="normal-case tracking-normal text-slate-600">Confidence and risk come from real evidence only</span>
        </h2>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {[...result.classifications].sort((a, b) => b.score - a.score).map((item) => <ClassificationCard key={item.key} item={item} />)}
        </div>
      </div>

      {/* E. Evidence */}
      <div>
        <h2 className="mb-2 font-mono text-[10px] uppercase tracking-[0.22em] text-slate-500">E · Evidence</h2>
        <div className="grid gap-4 lg:grid-cols-5">
          <Panel title="Indicator evidence" subtitle={`${result.evidence.length} item(s)`} className="lg:col-span-3">
            {result.evidence.length === 0 ? (
              <EmptyState title="No indicator evidence" body="No indicator evidence was found in the sources checked." />
            ) : (
              <ul className="space-y-2">
                {result.evidence.map((ev, index) => (
                  <li key={`${ev.title}-${index}`} className="rounded border border-border px-3 py-2">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-[11.5px] font-medium text-slate-200">{ev.title}</p>
                      <StrengthTag strength={ev.strength} />
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">{ev.detail}</p>
                    <p className="mt-1 flex flex-wrap items-center gap-x-2 font-mono text-[9px] text-slate-600">
                      <span>source {ev.source}</span>
                      {ev.category && <span>category {ev.category}</span>}
                      {ev.observed_at && <span>observed {formatDateTime(ev.observed_at)}</span>}
                      {ev.source_url && <a href={ev.source_url} target="_blank" rel="noopener noreferrer" className="break-all text-accent hover:underline">{ev.source_url}</a>}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Collected technical evidence" subtitle="Source URLs and timestamps are preserved" className="lg:col-span-2">
            <ul className="space-y-2">
              {result.observations.map((obs, index) => (
                <li key={`${obs.title}-${index}`} className="rounded border border-border px-3 py-2">
                  <p className="flex items-center gap-1.5 text-[11.5px] font-medium text-slate-200">
                    {obs.title.includes("HTTP") ? <Globe className="size-3.5 text-accent" /> : obs.title.includes("Hosting") ? <Server className="size-3.5 text-accent" /> : <Shield className="size-3.5 text-accent" />}
                    {obs.title}
                  </p>
                  <p className="mt-1 text-[11px] text-slate-400">{obs.detail}</p>
                  <p className="mt-1 break-all font-mono text-[9px] text-slate-600">
                    {obs.source}{obs.source_url ? <> · <a href={obs.source_url} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">{obs.source_url}</a></> : null} · {obs.observed_at ? formatDateTime(obs.observed_at) : ""}
                  </p>
                </li>
              ))}
            </ul>
            <p className="mt-2 font-mono text-[9px] text-slate-600">Screenshots are not captured automatically. You can attach your own screenshots in the report editor.</p>
          </Panel>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface-raised p-4">
        <div>
          <p className="text-xs font-medium text-slate-200">Ready to report this site?</p>
          <p className="mt-0.5 text-[11px] text-slate-500">Prepare an official abuse report draft with the evidence pre-filled. You review and submit it yourself; BLACKTRACE never submits automatically.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link to="/website-intel/investigations" className="inline-flex h-8 items-center rounded-md border border-border px-3 text-xs text-slate-200 hover:bg-surface-overlay">Back to history</Link>
          {canWrite && <ActionButton variant="primary" disabled={availableTypes.length === 0} onClick={openPrepare}><FileText className="size-3.5" /> Prepare official report</ActionButton>}
        </div>
      </div>

      <Modal open={prepareOpen} onClose={() => setPrepareOpen(false)} title="Prepare official report" width="max-w-lg">
        <div className="space-y-3">
          <p className="text-xs leading-relaxed text-slate-400">
            BLACKTRACE will create a report <b className="text-slate-200">draft</b> from this investigation. Nothing is sent to any authority. You can edit the description, add evidence and screenshots, download a PDF, and then open the official reporting page yourself.
          </p>
          <Field label="Type of suspected abuse">
            <Select value={abuseType} onChange={(e) => {
              const next = e.target.value;
              setAbuseType(next);
              const dest = result.reporting.all_destinations.find((d) => d.enabled && d.types.includes(next));
              setDestinationKey(dest?.key ?? "");
            }}>
              {availableTypes.map((t) => <option key={t} value={t}>{t.replace(/_/g, " ")}</option>)}
            </Select>
          </Field>
          <Field label="Recommended reporting destination" hint="Destinations are matched to the abuse type and the target's context. Serbian channels are listed first.">
            <Select value={destinationKey} onChange={(e) => setDestinationKey(e.target.value)}>
              {destinationsForType.map((d) => <option key={d.key} value={d.key}>{d.region === "RS" ? "🇷🇸 " : "🌍 "}{d.name}{d.url ? "" : " (manual contact)"}</option>)}
            </Select>
          </Field>
          {destinationsForType.find((d) => d.key === destinationKey) && (
            <div className="rounded border border-border bg-surface-base px-3 py-2 text-[11px] text-slate-400">
              <p className="text-slate-200">{destinationsForType.find((d) => d.key === destinationKey)?.name}</p>
              <p className="mt-0.5">{destinationsForType.find((d) => d.key === destinationKey)?.description}</p>
              {destinationsForType.find((d) => d.key === destinationKey)?.url && (
                <p className="mt-1 break-all font-mono text-[10px] text-accent">{destinationsForType.find((d) => d.key === destinationKey)?.url}</p>
              )}
            </div>
          )}
          <ErrorNote message={error} />
          <div className="flex justify-end gap-2 pt-1">
            <ActionButton onClick={() => setPrepareOpen(false)}>Cancel</ActionButton>
            <ActionButton variant="primary" disabled={prepareMutation.isPending || !abuseType} onClick={() => prepareMutation.mutate()}>
              <FileText className="size-3.5" /> {prepareMutation.isPending ? "Preparing..." : "Create report draft"}
            </ActionButton>
          </div>
        </div>
      </Modal>
    </div>
  );
}
