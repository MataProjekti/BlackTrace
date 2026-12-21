import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowLeft, CheckCircle2, Copy, Download, ExternalLink, FileText, ImagePlus, Plus, Save, Trash2, X } from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { AbuseReportAttachment, AbuseReportDetail, IntelDestinationsResponse, IntelEvidence } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, Input, LoadingBlock, Modal, Select, Textarea } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { StatusTag, StrengthTag } from "@/features/website-intel/shared";

const MAX_ATTACHMENTS = 4;
const MAX_DATA_URL = 450000;
const MAX_IMAGE_BYTES = 320 * 1024;

interface ExtraEvidence {
  title: string;
  detail: string;
  source_url: string;
}

function readFileAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("Could not read the image file."));
    reader.readAsDataURL(file);
  });
}

export function AbuseReportEditorPage() {
  const { reportId } = useParams<{ reportId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const hasPermission = useAuth((state) => state.hasPermission);
  const canWrite = hasPermission("website_intel:write");

  const reportQuery = useQuery({
    queryKey: ["website-intel-report", reportId],
    queryFn: async () => (await apiClient.get<AbuseReportDetail>(`/website-intel/reports/${reportId}`)).data,
    enabled: Boolean(reportId),
    retry: false,
  });
  const destinationsQuery = useQuery({
    queryKey: ["website-intel-destinations"],
    queryFn: async () => (await apiClient.get<IntelDestinationsResponse>("/website-intel/destinations")).data,
  });

  const [description, setDescription] = useState("");
  const [comments, setComments] = useState("");
  const [destinationKey, setDestinationKey] = useState("");
  const [extra, setExtra] = useState<ExtraEvidence[]>([]);
  const [attachments, setAttachments] = useState<AbuseReportAttachment[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [reviewed, setReviewed] = useState(false);
  const [copied, setCopied] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const report = reportQuery.data;
  useEffect(() => {
    if (!report || loaded) return;
    setDescription(report.description);
    setComments(report.comments);
    setDestinationKey(report.destination_key ?? "");
    setExtra((report.report?.additional_evidence as ExtraEvidence[] | undefined) ?? []);
    setAttachments(report.attachments ?? []);
    setLoaded(true);
  }, [report, loaded]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        description,
        comments,
        destination_key: destinationKey || undefined,
        additional_evidence: extra.filter((e) => e.title.trim() || e.detail.trim() || e.source_url.trim()),
        attachments,
      };
      return (await apiClient.patch<AbuseReportDetail>(`/website-intel/reports/${reportId}`, payload)).data;
    },
    onSuccess: (data) => {
      queryClient.setQueryData(["website-intel-report", reportId], data);
      void queryClient.invalidateQueries({ queryKey: ["website-intel-reports"] });
      setError(null);
      setNotice("Report draft saved. Status is still not submitted — submission is manual.");
    },
    onError: (err) => { setNotice(null); setError(apiErrorMessage(err, "Could not save the report.")); },
  });

  const destinations = destinationsQuery.data?.destinations ?? [];
  const abuseTypes = destinationsQuery.data?.abuse_types ?? {};
  const selectedDestination = useMemo(() => destinations.find((d) => d.key === destinationKey) ?? null, [destinations, destinationKey]);
  const matchingDestinations = useMemo(() => {
    if (!report) return destinations;
    const list = destinations.filter((d) => d.types.includes(report.abuse_type) || d.key === "hosting_provider");
    return list.length > 0 ? list : destinations;
  }, [destinations, report]);

  const deleteAttachment = (index: number) => setAttachments((prev) => prev.filter((_, i) => i !== index));

  const onPickFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setError(null);
    const allowed = ["image/png", "image/jpeg", "image/webp"];
    const next = [...attachments];
    for (const file of Array.from(files)) {
      if (next.length >= MAX_ATTACHMENTS) { setError(`A maximum of ${MAX_ATTACHMENTS} screenshots is allowed.`); break; }
      if (!allowed.includes(file.type)) { setError(`${file.name}: only PNG, JPEG and WebP images are allowed.`); continue; }
      if (file.size > MAX_IMAGE_BYTES) { setError(`${file.name}: image is larger than ${Math.round(MAX_IMAGE_BYTES / 1024)} KB. Compress or crop it first.`); continue; }
      try {
        const dataUrl = await readFileAsDataUrl(file);
        if (!/^data:image\/(png|jpeg|webp);base64,/.test(dataUrl)) { setError(`${file.name}: unsupported image data.`); continue; }
        if (dataUrl.length > MAX_DATA_URL) { setError(`${file.name}: image is too large after encoding.`); continue; }
        next.push({ name: file.name.slice(0, 120), data_url: dataUrl, size_chars: dataUrl.length });
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not read the image file.");
      }
    }
    setAttachments(next);
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const buildText = () => {
    if (!report) return "";
    const snapshot = report.report ?? {};
    const lines = [
      report.title,
      `Abuse type: ${report.abuse_label}`,
      `Destination: ${selectedDestination?.name ?? report.destination_name ?? "not selected"}`,
      `Website: ${snapshot.website_url ?? report.investigation?.url ?? ""}`,
      `Domain: ${snapshot.domain ?? report.investigation?.hostname ?? ""}`,
      `Risk classification: ${typeof snapshot.risk_classification === "object" ? JSON.stringify(snapshot.risk_classification) : snapshot.risk_classification ?? ""}`,
      "",
      "DESCRIPTION OF SUSPECTED VIOLATION",
      description,
      "",
      "TECHNICAL FINDINGS",
      typeof snapshot.technical_findings === "object" ? JSON.stringify(snapshot.technical_findings, null, 2) : String(snapshot.technical_findings ?? ""),
      "",
      "EXTERNAL INTELLIGENCE",
      typeof snapshot.external_intelligence === "object" ? JSON.stringify(snapshot.external_intelligence, null, 2) : String(snapshot.external_intelligence ?? ""),
      "",
      "EVIDENCE REFERENCES",
      ...(Array.isArray(snapshot.evidence_references) ? snapshot.evidence_references.map((r: Record<string, unknown>) => `- ${r.title ?? ""}: ${r.detail ?? ""} (${r.source ?? ""}${r.source_url ? " · " + r.source_url : ""})`) : []),
      "",
      "ADDITIONAL EVIDENCE",
      ...extra.filter((e) => e.title.trim() || e.detail.trim()).map((e) => `- ${e.title}: ${e.detail}${e.source_url ? " (" + e.source_url + ")" : ""}`),
      "",
      "COMMENTS",
      comments || "(none)",
      "",
      snapshot.disclaimer ?? "BLACKTRACE does not submit reports automatically. The reporter submits this report through the official channel.",
    ];
    return lines.join("\n");
  };

  const copyReport = async () => {
    try {
      await navigator.clipboard.writeText(buildText());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      setError("Clipboard access was blocked by the browser. Select the description text and copy it manually.");
    }
  };

  const openDestination = () => {
    if (!selectedDestination) return;
    if (selectedDestination.url) {
      window.open(selectedDestination.url, "_blank", "noopener,noreferrer");
    }
    setConfirmOpen(false);
    setReviewed(false);
  };

  if (reportQuery.isPending) return <LoadingBlock label="Loading report draft..." />;
  if (reportQuery.isError || !report) {
    return (
      <div className="space-y-3">
        <Link to="/website-intel/reports" className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-500 hover:text-accent"><ArrowLeft className="size-3" /> Abuse reports</Link>
        <ErrorNote message="This report could not be loaded or belongs to another organization." />
        <EmptyState title="Report unavailable" body="Open another draft from the reports list." />
      </div>
    );
  }

  const snapshot = report.report ?? {};
  const evidence = (report.evidence ?? []) as IntelEvidence[];
  const readOnly = !canWrite;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link to="/website-intel/reports" className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-500 hover:text-accent">
          <ArrowLeft className="size-3" /> Abuse reports
        </Link>
        <div className="flex flex-wrap gap-2">
          <ActionButton onClick={() => void downloadAuthenticatedFile(`/website-intel/reports/${report.id}/pdf`, `blacktrace-abuse-report-${report.id.slice(0, 8)}.pdf`)}><Download className="size-3.5" /> Download PDF</ActionButton>
          <ActionButton onClick={() => void copyReport()}><Copy className="size-3.5" /> {copied ? "Copied" : "Copy report"}</ActionButton>
          {canWrite && (
            <ActionButton variant="primary" disabled={saveMutation.isPending} onClick={() => saveMutation.mutate()}><Save className="size-3.5" /> {saveMutation.isPending ? "Saving..." : "Save draft"}</ActionButton>
          )}
        </div>
      </div>

      <div className="rounded-lg border border-severity-medium/40 bg-severity-medium/10 px-4 py-3">
        <p className="flex items-start gap-2 text-xs text-severity-medium">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span><b>This report is a draft. It has not been submitted.</b> BLACKTRACE never sends reports to authorities or providers automatically. Review the content, download the PDF, then open the official reporting channel and submit it yourself. Status stays <span className="font-mono">prepared</span> or <span className="font-mono">edited</span>.</span>
        </p>
      </div>

      <header className="rounded-xl border border-border bg-surface-raised p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.2em] text-accent">
              <FileText className="size-3" /> Abuse report editor
              <StatusTag status={report.status} />
              <span className="rounded border border-border px-1.5 py-0.5 text-[9px] text-slate-400">REAL · NOT SUBMITTED</span>
            </p>
            <h1 className="mt-1.5 break-all text-lg font-semibold text-slate-100">{report.title}</h1>
            <p className="mt-1 font-mono text-[10px] text-slate-500">
              abuse type: <span className="text-slate-300">{report.abuse_label}</span> · prepared {formatDateTime(report.prepared_at ?? report.created_at)} · updated {formatDateTime(report.updated_at ?? report.created_at)}
            </p>
          </div>
          {report.investigation && (
            <Link to={`/website-intel/investigations/${report.investigation_id}`} className="inline-flex h-8 items-center rounded-md border border-border px-3 text-xs text-slate-200 hover:bg-surface-overlay">Open investigation</Link>
          )}
        </div>
      </header>

      <ErrorNote message={error} />
      {notice && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{notice}</div>}
      {readOnly && <div className="rounded-md border border-border bg-surface-raised px-3 py-2 font-mono text-[10px] text-slate-500">Your role can view this report but cannot edit it.</div>}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Panel title="Report content" subtitle={`Snapshot fields: ${Object.keys(snapshot).slice(0, 6).join(", ")}`}>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded border border-border bg-surface-base px-3 py-2"><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Website URL</p><p className="mt-0.5 break-all font-mono text-[11px] text-slate-300">{String(snapshot.website_url ?? report.investigation?.url ?? "—")}</p></div>
              <div className="rounded border border-border bg-surface-base px-3 py-2"><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Domain</p><p className="mt-0.5 break-all font-mono text-[11px] text-slate-300">{String(snapshot.domain ?? report.investigation?.hostname ?? "—")}</p></div>
              <div className="rounded border border-border bg-surface-base px-3 py-2"><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Risk classification</p><p className="mt-0.5 break-all font-mono text-[10.5px] text-slate-300">{typeof snapshot.risk_classification === "object" ? JSON.stringify(snapshot.risk_classification) : String(snapshot.risk_classification ?? "—")}</p></div>
              <div className="rounded border border-border bg-surface-base px-3 py-2"><p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">Destination</p><p className="mt-0.5 break-all font-mono text-[10.5px] text-slate-300">{selectedDestination?.name ?? report.destination_name ?? "Not selected"}</p></div>
            </div>

            <div className="mt-4 space-y-3">
              <Field label="Description of suspected violation" hint={`${description.length}/8000 characters. Review and edit the pre-filled description before you submit anywhere.`}>
                <Textarea value={description} onChange={(e) => setDescription(e.target.value.slice(0, 8000))} rows={9} disabled={readOnly} className="font-mono text-[11.5px] leading-relaxed" />
              </Field>
              <Field label="Comments for reviewer / additional context" hint={`${comments.length}/4000 characters.`}>
                <Textarea value={comments} onChange={(e) => setComments(e.target.value.slice(0, 4000))} rows={4} disabled={readOnly} placeholder="Optional notes, timeline, contact preferences..." className="text-[11.5px]" />
              </Field>
            </div>
            {snapshot.disclaimer && <p className="mt-3 rounded border border-border bg-surface-base px-3 py-2 font-mono text-[9.5px] leading-relaxed text-slate-600">{String(snapshot.disclaimer)}</p>}
          </Panel>

          <Panel
            title="Additional evidence"
            subtitle="Add your own observations. Source links must start with http:// or https://."
            actions={canWrite ? <ActionButton onClick={() => setExtra((prev) => [...prev, { title: "", detail: "", source_url: "" }])}><Plus className="size-3.5" /> Add entry</ActionButton> : undefined}
          >
            {extra.length === 0 && <p className="text-[11px] text-slate-500">No additional evidence entries. Collected investigation evidence is listed below and included in the PDF.</p>}
            <div className="space-y-2">
              {extra.map((item, index) => (
                <div key={index} className="grid gap-2 rounded border border-border bg-surface-base p-2.5 sm:grid-cols-2">
                  <Input value={item.title} disabled={readOnly} placeholder="Title (e.g. Screenshot of checkout page)" onChange={(e) => setExtra((prev) => prev.map((row, i) => i === index ? { ...row, title: e.target.value } : row))} className="text-[11px]" />
                  <Input value={item.source_url} disabled={readOnly} placeholder="Source URL (optional, https://...)" onChange={(e) => setExtra((prev) => prev.map((row, i) => i === index ? { ...row, source_url: e.target.value } : row))} className="text-[11px]" />
                  <Textarea value={item.detail} disabled={readOnly} placeholder="What did you observe?" onChange={(e) => setExtra((prev) => prev.map((row, i) => i === index ? { ...row, detail: e.target.value } : row))} rows={2} className="text-[11px] sm:col-span-2" />
                  {canWrite && (
                    <div className="sm:col-span-2"><ActionButton variant="ghost" className="h-7 px-2 text-severity-critical" onClick={() => setExtra((prev) => prev.filter((_, i) => i !== index))}><Trash2 className="size-3" /> Remove</ActionButton></div>
                  )}
                </div>
              ))}
            </div>
          </Panel>

          <Panel
            title="Screenshots"
            subtitle={`${attachments.length}/${MAX_ATTACHMENTS} attached · PNG, JPEG or WebP · max ${Math.round(MAX_IMAGE_BYTES / 1024)} KB each`}
            actions={canWrite ? (
              <>
                <input ref={fileInputRef} type="file" accept="image/png,image/jpeg,image/webp" multiple className="hidden" onChange={(e) => void onPickFiles(e.target.files)} />
                <ActionButton onClick={() => fileInputRef.current?.click()} disabled={attachments.length >= MAX_ATTACHMENTS}><ImagePlus className="size-3.5" /> Attach screenshot</ActionButton>
              </>
            ) : undefined}
          >
            {attachments.length === 0 ? (
              <p className="text-[11px] text-slate-500">No screenshots attached. Screenshots are stored inside this report draft only and are not sent anywhere automatically.</p>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                {attachments.map((att, index) => (
                  <div key={`${att.name}-${index}`} className="overflow-hidden rounded border border-border bg-black/40">
                    <img src={att.data_url} alt={att.name} className="max-h-48 w-full object-contain" />
                    <div className="flex items-center justify-between gap-2 border-t border-border px-2.5 py-1.5">
                      <p className="truncate font-mono text-[9.5px] text-slate-400">{att.name}</p>
                      {canWrite && <button type="button" onClick={() => deleteAttachment(index)} className="rounded p-1 text-slate-400 hover:text-severity-critical" aria-label={`Remove ${att.name}`}><X className="size-3.5" /></button>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <div className="space-y-4">
          <Panel title="Reporting destination" subtitle="Official channels only. Choose where you intend to submit.">
            <Field label="Destination" hint={selectedDestination?.note_override || selectedDestination?.description}>
              <Select value={destinationKey} disabled={readOnly} onChange={(e) => setDestinationKey(e.target.value)} className="text-[11px]">
                <option value="">— Not selected —</option>
                {destinations.map((d) => (
                  <option key={d.key} value={d.key} disabled={!d.enabled}>{d.region === "RS" ? "🇷🇸 " : "🌍 "}{d.name}{matchingDestinations.some((m) => m.key === d.key) ? " ★" : ""}{d.enabled ? "" : " (disabled)"}</option>
                ))}
              </Select>
            </Field>
            <p className="mt-1.5 font-mono text-[9px] text-slate-600">★ = matched to "{abuseTypes[report.abuse_type] ?? report.abuse_label}"</p>
            {selectedDestination && (
              <div className="mt-3 space-y-1.5 rounded border border-border bg-surface-base px-3 py-2 text-[11px] text-slate-400">
                <p className="font-medium text-slate-200">{selectedDestination.name} <span className="font-mono text-[9px] text-slate-500">{selectedDestination.region}</span></p>
                <p>{selectedDestination.description}</p>
                <p className="text-[10.5px] text-slate-500"><span className="font-mono text-[9px] uppercase tracking-wider text-slate-600">Handles:</span> {selectedDestination.handles}</p>
                {selectedDestination.url ? (
                  <a href={selectedDestination.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 break-all font-mono text-[10px] text-accent hover:underline"><ExternalLink className="size-3 shrink-0" /> {selectedDestination.url}</a>
                ) : (
                  <p className="font-mono text-[10px] text-slate-500">{selectedDestination.contact ?? "No official URL available. Submit manually using the contact above."}</p>
                )}
                {selectedDestination.note_override && <p className="font-mono text-[9.5px] text-severity-medium">Admin note: {selectedDestination.note_override}</p>}
                {!selectedDestination.enabled && <p className="font-mono text-[9.5px] text-severity-high">This destination is currently disabled by an administrator.</p>}
              </div>
            )}
            <div className="mt-3 grid gap-2">
              <ActionButton disabled={!selectedDestination?.enabled} onClick={() => void downloadAuthenticatedFile(`/website-intel/reports/${report.id}/pdf`, `blacktrace-abuse-report-${report.id.slice(0, 8)}.pdf`)}><Download className="size-3.5" /> Download report PDF</ActionButton>
              <ActionButton variant="primary" disabled={!selectedDestination?.enabled} onClick={() => { setError(null); if (!saveMutation.isPending && canWrite) saveMutation.mutate(); setReviewed(false); setConfirmOpen(true); }}>
                <ExternalLink className="size-3.5" /> {selectedDestination?.url ? "Open official reporting site" : "Show manual submission details"}
              </ActionButton>
              <p className="font-mono text-[9px] leading-relaxed text-slate-600">Saving happens before this step when you have edit rights. Opening a site never submits anything.</p>
            </div>
          </Panel>

          <Panel title="Investigation evidence" subtitle={`${evidence.length} collected item(s) included in the PDF`}>
            {evidence.length === 0 ? <p className="text-[11px] text-slate-500">No investigation evidence attached.</p> : (
              <ul className="space-y-2">
                {evidence.slice(0, 12).map((ev, index) => (
                  <li key={`${ev.title}-${index}`} className="rounded border border-border px-2.5 py-2">
                    <div className="flex items-start justify-between gap-2"><p className="text-[11px] font-medium text-slate-200">{ev.title}</p><StrengthTag strength={ev.strength} /></div>
                    <p className="mt-1 text-[10.5px] text-slate-500">{ev.detail}</p>
                    <p className="mt-1 break-all font-mono text-[9px] text-slate-600">{ev.source}{ev.source_url ? <> · <a href={ev.source_url} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">{ev.source_url}</a></> : null}</p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {canWrite && (
            <ActionButton variant="danger" className="w-full" onClick={() => { if (window.confirm("Delete this report draft? The investigation stays.")) { void (async () => { await apiClient.delete(`/website-intel/reports/${report.id}`); await queryClient.invalidateQueries({ queryKey: ["website-intel-reports"] }); navigate("/website-intel/reports"); })(); } }}>
              <Trash2 className="size-3.5" /> Delete report draft
            </ActionButton>
          )}
        </div>
      </div>

      <Modal open={confirmOpen} onClose={() => setConfirmOpen(false)} title="Confirm before opening destination" width="max-w-lg">
        <div className="space-y-3">
          <p className="text-xs leading-relaxed text-slate-400">
            BLACKTRACE will <b className="text-slate-200">not submit anything</b>. This opens the official destination in a new browser tab. Upload or paste your report there yourself, together with the downloaded PDF and screenshots.
          </p>
          <div className="rounded border border-border bg-surface-base px-3 py-2 text-[11px]">
            <p className="font-medium text-slate-200">{selectedDestination?.name ?? "No destination selected"}</p>
            {selectedDestination?.url ? <p className="mt-0.5 break-all font-mono text-[10px] text-accent">{selectedDestination.url}</p> : <p className="mt-0.5 text-slate-400">{selectedDestination?.contact ?? "No official URL. Use the contact information shown in the destination panel."}</p>}
            <p className="mt-1 font-mono text-[9.5px] text-slate-500">Draft status: {report.status} · abuse type: {report.abuse_label}</p>
          </div>
          <label className="flex items-start gap-2 text-[11px] text-slate-300">
            <input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} className="mt-0.5 accent-emerald-400" />
            I reviewed this report and understand that I must submit it myself through the official channel.
          </label>
          <ErrorNote message={error} />
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <ActionButton onClick={() => setConfirmOpen(false)}>Cancel</ActionButton>
            {selectedDestination?.url && (
              <ActionButton variant="primary" disabled={!reviewed} onClick={openDestination}><ExternalLink className="size-3.5" /> Open {selectedDestination.name}</ActionButton>
            )}
            {!selectedDestination?.url && (
              <ActionButton variant="primary" disabled={!reviewed} onClick={() => setConfirmOpen(false)}><CheckCircle2 className="size-3.5" /> I understand</ActionButton>
            )}
          </div>
        </div>
      </Modal>
    </div>
  );
}
