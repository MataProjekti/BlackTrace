import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Eye, FileText, Trash2 } from "lucide-react";
import { apiClient, apiErrorMessage, downloadAuthenticatedFile } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { AbuseReportSummary } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, LoadingBlock } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { StatusTag } from "@/features/website-intel/shared";

export function AbuseReportsPage() {
  const queryClient = useQueryClient();
  const hasPermission = useAuth((state) => state.hasPermission);
  const canWrite = hasPermission("website_intel:write");
  const reportsQuery = useQuery({
    queryKey: ["website-intel-reports"],
    queryFn: async () => (await apiClient.get<AbuseReportSummary[]>("/website-intel/reports")).data,
  });
  const deleteMutation = useMutation({
    mutationFn: async (id: string) => { await apiClient.delete(`/website-intel/reports/${id}`); },
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["website-intel-reports"] }),
  });
  const reports = reportsQuery.data ?? [];

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Website intel · Reports</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Abuse Reports</h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Report drafts generated from investigations. BLACKTRACE never submits reports automatically. Open a draft to review, edit, attach screenshots, export PDF and open the official reporting page yourself.
          </p>
        </div>
        <Link to="/website-intel/investigations" className="inline-flex h-8 items-center rounded-md border border-border px-3 text-xs text-slate-200 hover:bg-surface-overlay">Choose an investigation</Link>
      </header>

      <ErrorNote message={deleteMutation.isError ? apiErrorMessage(deleteMutation.error, "Could not delete report.") : null} />
      <div className="rounded-md border border-severity-medium/40 bg-severity-medium/10 px-3 py-2 font-mono text-[10px] text-severity-medium">
        Drafts only. Status "prepared" or "edited" means the report exists in BLACKTRACE. Submission is always manual through the official destination.
      </div>

      <Panel title="Report drafts" subtitle={`${reports.length} draft(s) in this organization`}>
        {reportsQuery.isPending && <LoadingBlock label="Loading reports..." />}
        {reportsQuery.isError && <ErrorNote message="Could not load abuse reports." />}
        {!reportsQuery.isPending && reports.length === 0 && (
          <EmptyState title="No reports prepared yet" body="Open an investigation and click Prepare official report. The report type and destination are selected from the detected evidence." />
        )}
        {reports.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[9px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">Report</th>
                  <th className="py-2 pr-3">Abuse type</th>
                  <th className="py-2 pr-3">Destination</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Evidence</th>
                  <th className="py-2 pr-3">Updated</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((report) => (
                  <tr key={report.id} className="border-b border-border/60 align-top">
                    <td className="py-2.5 pr-3">
                      <p className="text-[11.5px] font-medium text-slate-200">{report.title}</p>
                      <p className="font-mono text-[9px] text-slate-600">draft {report.id.slice(0, 8)}</p>
                    </td>
                    <td className="py-2.5 pr-3 text-[11px] text-slate-400">{report.abuse_label}</td>
                    <td className="py-2.5 pr-3 text-[11px] text-slate-400">{report.destination_name ?? "—"}<p className="break-all font-mono text-[9px] text-slate-600">{report.destination_url ?? "manual contact"}</p></td>
                    <td className="py-2.5 pr-3"><StatusTag status={report.status} /></td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-500">{report.evidence_count} item(s)<br />{report.attachments_count} image(s)</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-500">{formatDateTime(report.updated_at ?? report.created_at)}</td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1">
                        <Link to={`/website-intel/reports/${report.id}`} className="inline-flex h-7 items-center gap-1 rounded-md border border-border px-2 text-[11px] text-slate-200 hover:bg-surface-overlay"><Eye className="size-3" /> Open editor</Link>
                        <ActionButton className="h-7 px-2" onClick={() => void downloadAuthenticatedFile(`/website-intel/reports/${report.id}/pdf`, `blacktrace-abuse-report-${report.id.slice(0, 8)}.pdf`)}><Download className="size-3" /> PDF</ActionButton>
                        <Link to={`/website-intel/investigations/${report.investigation_id}`} className="inline-flex h-7 items-center gap-1 rounded-md border border-border px-2 text-[11px] text-slate-200 hover:bg-surface-overlay"><FileText className="size-3" /> Investigation</Link>
                        {canWrite && (
                          <ActionButton variant="ghost" className="h-7 px-2 text-severity-critical" onClick={() => { if (window.confirm("Delete this report draft? The investigation stays.")) deleteMutation.mutate(report.id); }}><Trash2 className="size-3" /></ActionButton>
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
    </div>
  );
}
