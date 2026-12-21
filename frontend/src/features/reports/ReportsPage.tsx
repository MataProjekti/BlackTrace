import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileText } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { GeneratedReport, ReportData } from "@/types/api";
import { Panel, SimulatedBadge, StatusPill } from "@/components/shared/badges";
import { ActionButton, EmptyState, ErrorNote, Field, LoadingBlock, Select } from "@/components/shared/ui";
import { formatDateTime, formatHours } from "@/lib/format";
import { HorizontalBars, severityData, severityColor } from "@/components/shared/charts";

const REPORT_TYPES = [
  { value: "security", label: "Security posture (weekly)" },
  { value: "vulnerability", label: "Vulnerability report" },
  { value: "asset_risk", label: "Asset risk report" },
  { value: "incident", label: "Incident report" },
];

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function ReportsPage() {
  const hasPermission = useAuth((state) => state.hasPermission);
  const queryClient = useQueryClient();
  const [reportType, setReportType] = useState("security");
  const [period, setPeriod] = useState("weekly");
  const [format, setFormat] = useState("pdf");
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const reportQuery = useQuery({
    queryKey: ["report-data", reportType, period],
    queryFn: async () => (await apiClient.get<ReportData>(`/reports/${reportType}`, { params: { type: period } })).data,
    retry: 1,
  });
  const historyQuery = useQuery({
    queryKey: ["report-history"],
    queryFn: async () => (await apiClient.get<GeneratedReport[]>("/reports/history")).data,
  });

  const generateMutation = useMutation({
    mutationFn: async () =>
      (
        await apiClient.post<GeneratedReport>("/reports/generate", {
          report_type: reportType,
          format,
          period_type: period,
        })
      ).data,
    onSuccess: (report) => {
      setError(null);
      setMessage(`Generated ${report.filename} (${report.format ?? format}, ${report.size_bytes ?? 0} bytes).`);
      void queryClient.invalidateQueries({ queryKey: ["report-history"] });
    },
    onError: (err) => { setMessage(null); setError(apiErrorMessage(err, "Report generation failed.")); },
  });

  const download = async (report: GeneratedReport) => {
    try {
      const response = await apiClient.get(`/reports/${report.id}/download`, { responseType: "blob" });
      const mime = (response.headers["content-type"] as string | undefined) ?? "application/octet-stream";
      downloadBlob(new Blob([response.data as BlobPart], { type: mime }), report.filename);
    } catch (err) {
      setError(apiErrorMessage(err, "Download failed."));
    }
  };

  const data = reportQuery.data;

  return (
    <div className="space-y-5">
      <header>
        <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Reporting</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Reports</h1>
        <p className="mt-1 text-xs text-slate-500">
          Every number is computed from recorded data at request time. Simulated activity is reported in its own labeled section.
        </p>
      </header>

      <ErrorNote message={error} />
      {message && <div className="rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">{message}</div>}

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Preview & export">
          <div className="space-y-3">
            <Field label="Report">
              <Select value={reportType} onChange={(e) => setReportType(e.target.value)}>
                {REPORT_TYPES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
              </Select>
            </Field>
            <Field label="Period">
              <Select value={period} onChange={(e) => setPeriod(e.target.value)}>
                <option value="weekly">Weekly (last 7 days)</option>
                <option value="monthly">Monthly (last 30 days)</option>
              </Select>
            </Field>
            <Field label="Format">
              <Select value={format} onChange={(e) => setFormat(e.target.value)}>
                <option value="pdf">PDF</option>
                <option value="csv">CSV</option>
              </Select>
            </Field>
            {hasPermission("reports:write") ? (
              <ActionButton variant="primary" className="w-full" disabled={generateMutation.isPending} onClick={() => generateMutation.mutate()}>
                <FileText className="size-3.5" /> {generateMutation.isPending ? "Generating..." : `Generate ${format.toUpperCase()}`}
              </ActionButton>
            ) : (
              <p className="font-mono text-[11px] text-slate-500">Your role can view and download reports, but cannot generate new ones.</p>
            )}
            <p className="font-mono text-[10px] text-slate-600">
              {data?.methodology_notes?.join(" ")}
            </p>
          </div>
        </Panel>

        <Panel title="Executive summary" subtitle={data ? `${data.period_type} · ${formatDateTime(data.period.from)} → ${formatDateTime(data.period.to)}` : undefined} className="lg:col-span-2">
          {reportQuery.isPending && <LoadingBlock />}
          {reportQuery.isError && <ErrorNote message="Could not build report preview." />}
          {data && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  { label: "Security score", value: `${data.executive_summary.security_score.toFixed(1)} (${data.executive_summary.score_band})` },
                  { label: "Open vulnerabilities", value: data.executive_summary.open_vulnerabilities },
                  { label: "KEV open", value: data.executive_summary.kev_open },
                  { label: "Active incidents", value: data.executive_summary.active_incidents },
                  { label: "Incidents in period", value: data.executive_summary.incidents_in_period },
                  { label: "Assets", value: data.executive_summary.asset_count },
                  { label: "SLA compliance", value: `${data.executive_summary.sla_compliance_percent.toFixed(1)}%` },
                  { label: "MTTR", value: formatHours(data.mttr.overall_hours) },
                ].map((item) => (
                  <div key={item.label} className="rounded border border-border px-3 py-2">
                    <p className="font-mono text-[9px] uppercase tracking-wider text-slate-500">{item.label}</p>
                    <p className="mt-1 font-mono text-base font-bold text-slate-100">{item.value}</p>
                  </div>
                ))}
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <p className="mb-2 font-mono text-[10px] uppercase tracking-wider text-slate-500">Severity distribution</p>
                  <HorizontalBars items={severityData(data.severity_distribution).map((s) => ({ label: s.label, value: s.value, color: s.color }))} />
                </div>
                <div>
                  <p className="mb-2 font-mono text-[10px] uppercase tracking-wider text-slate-500">Top CVEs by affected assets</p>
                  {(data.top_cves ?? []).length === 0 ? (
                    <p className="font-mono text-[11px] text-slate-600">No findings in this period.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {data.top_cves.slice(0, 8).map((cve) => (
                        <li key={cve.cve_id} className="flex items-center justify-between gap-2 font-mono">
                          <span className="text-accent">{cve.cve_id}</span>
                          <span className="flex items-center gap-2 text-slate-400">
                            {cve.is_kev && <span className="text-severity-critical">KEV</span>}
                            <span style={{ color: severityColor(cve.severity) }}>{cve.severity}</span>
                            <span className="tabular-nums">{cve.affected_assets} asset(s)</span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="rounded border border-severity-medium/40 bg-severity-medium/5 px-3 py-2.5">
                <p className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-severity-medium">
                  Simulated activity <SimulatedBadge />
                </p>
                <p className="mt-1 text-[11px] text-slate-400">{data.simulated_activity.note}</p>
                <p className="mt-1 font-mono text-[11px] text-slate-300">
                  events {data.simulated_activity.simulated_events} · alerts {data.simulated_activity.simulated_alerts} · incidents {data.simulated_activity.simulated_incidents}
                </p>
              </div>
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Generated report history" subtitle="Stored files for your organization; downloads are tenant-scoped">
        {historyQuery.isPending && <LoadingBlock />}
        {historyQuery.data && historyQuery.data.length === 0 && <EmptyState title="No generated reports yet" body="Generate a PDF or CSV report above." />}
        {historyQuery.data && historyQuery.data.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="py-2 pr-3">File</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Format</th>
                  <th className="py-2 pr-3">Size</th>
                  <th className="py-2 pr-3">Created</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {historyQuery.data.map((report) => (
                  <tr key={report.id} className="border-b border-border/60">
                    <td className="py-2 pr-3 font-mono text-slate-200">{report.filename}</td>
                    <td className="py-2 pr-3 text-slate-400">{report.report_type}</td>
                    <td className="py-2 pr-3"><StatusPill status={String(report.format ?? report.fmt ?? "")} /></td>
                    <td className="py-2 pr-3 font-mono text-slate-400">{report.size_bytes ?? 0} B</td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-500">{formatDateTime(report.created_at)}</td>
                    <td className="py-2 text-right">
                      <ActionButton onClick={() => void download(report)}>
                        <Download className="size-3.5" /> Download
                      </ActionButton>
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
