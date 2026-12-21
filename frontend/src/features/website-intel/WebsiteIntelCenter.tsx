import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AnimatePresence, motion } from "framer-motion";
import {
  ArrowRight,
  ClipboardList,
  FileWarning,
  Globe,
  History,
  Radar,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import type { IntelHistoryResponse, IntelInvestigationDetail } from "@/types/api";
import { Panel } from "@/components/shared/badges";
import { ActionButton, ErrorNote, Input } from "@/components/shared/ui";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { RiskTag } from "@/features/website-intel/shared";

const SCAN_STAGES: Array<{ label: string; detail: string }> = [
  { label: "URL validation and SSRF guard", detail: "Checking scheme, credentials and public DNS resolution." },
  { label: "Safe HTTP GET and redirect analysis", detail: "One bounded request per hop. Redirects are re-validated." },
  { label: "TLS certificate probe", detail: "Reading certificate issuer, subject and expiry." },
  { label: "DNS records", detail: "Resolving A, AAAA, MX, NS, TXT, CNAME and CAA when consent is given." },
  { label: "RDAP registration", detail: "Reading domain age, registrar and status from public RDAP data." },
  { label: "Certificate transparency", detail: "Querying crt.sh for publicly logged certificates." },
  { label: "IP, ASN and hosting", detail: "Resolving approximate hosting location and network owner." },
  { label: "External threat intelligence", detail: "Checking configured providers for this public URL or hostname." },
  { label: "Content indicator extraction", detail: "Parsing forms, scripts, downloads and wording. Nothing is executed." },
  { label: "Threat classification", detail: "Scoring 15 abuse categories from real evidence only." },
  { label: "Report destinations", detail: "Selecting appropriate official reporting channels." },
];

const FEATURES = [
  { icon: ShieldAlert, title: "Threat detection", body: "Phishing, malware, scam, fraud and piracy indicators with evidence strength." },
  { icon: ScanSearch, title: "Evidence collection", body: "DNS, RDAP, SSL/TLS, HTTP headers, hosting and external intelligence." },
  { icon: FileWarning, title: "Report generator", body: "One-click official abuse report drafts for Serbian and global channels." },
  { icon: History, title: "Investigation history", body: "Saved reports, evidence, comparison and PDF export per organization." },
];

export function WebsiteIntelCenter() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const hasPermission = useAuth((state) => state.hasPermission);
  const canWrite = hasPermission("website_intel:write");
  const [url, setUrl] = useState("");
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanStep, setScanStep] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const timers = useRef<number[]>([]);

  const recentQuery = useQuery({
    queryKey: ["website-intel-recent"],
    queryFn: async () => (await apiClient.get<IntelHistoryResponse>("/website-intel/investigations", { params: { limit: 5 } })).data,
  });

  const clearTimers = () => {
    timers.current.forEach((id) => window.clearInterval(id));
    timers.current = [];
  };

  useEffect(() => () => clearTimers(), []);

  const investigate = async () => {
    const target = url.trim();
    if (!target) { setError("Enter a website URL, for example https://example.com"); return; }
    setError(null);
    setBusy(true);
    setScanStep(0);
    setElapsed(0);
    clearTimers();
    timers.current.push(window.setInterval(() => setElapsed((prev) => prev + 1), 1000));
    timers.current.push(
      window.setInterval(() => {
        setScanStep((prev) => Math.min(SCAN_STAGES.length - 1, prev + 1));
      }, 700),
    );
    try {
      const { data } = await apiClient.post<IntelInvestigationDetail>("/website-intel/investigations", {
        url: target,
        external_intel_consent: consent,
      });
      clearTimers();
      void queryClient.invalidateQueries({ queryKey: ["website-intel-recent"] });
      void queryClient.invalidateQueries({ queryKey: ["website-intel-history"] });
      void queryClient.invalidateQueries({ queryKey: ["website-intel-map"] });
      navigate(`/website-intel/investigations/${data.id}`);
    } catch (err) {
      clearTimers();
      setBusy(false);
      setError(apiErrorMessage(err, "Investigation failed. Check the URL and try again."));
    }
  };

  return (
    <div className="space-y-5">
      <section className="scanline relative overflow-hidden rounded-xl border border-border bg-surface-raised p-5 sm:p-7">
        <div className="pointer-events-none absolute inset-0 opacity-40" style={{ background: "radial-gradient(600px 260px at 18% 0%, rgba(0,255,156,0.12), transparent 65%)" }} />
        <div className="relative">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.24em] text-accent">
            <Radar className="size-3.5" /> Website Threat Intelligence &amp; Abuse Reporting Center
          </div>
          <h1 className="mt-2 max-w-3xl text-2xl font-semibold tracking-tight text-slate-100 sm:text-3xl">
            Investigate a website. Understand the evidence. Prepare the right report.
          </h1>
          <p className="mt-2 max-w-3xl text-xs leading-relaxed text-slate-400">
            Real passive checks only: HTTP headers, TLS, safe content parsing, DNS, RDAP and optional threat-intelligence providers.
            BLACKTRACE never exploits the site, never submits forms, never downloads files and never files a report automatically.
          </p>

          <div className="mt-5 flex flex-col gap-2.5 lg:flex-row">
            <div className="relative flex-1">
              <Globe className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-500" />
              <Input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && !busy && canWrite) void investigate(); }}
                placeholder="https://example.com"
                aria-label="Website URL to investigate"
                className="h-12 w-full pl-10 font-mono text-sm"
                disabled={busy}
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <ActionButton variant="primary" className="h-12 px-5 text-sm" disabled={busy || !canWrite} onClick={() => void investigate()}>
              <ScanSearch className="size-4" /> {busy ? "Investigating..." : "Investigate website"}
            </ActionButton>
          </div>

          <label className="mt-3 flex max-w-3xl cursor-pointer items-start gap-2 rounded-md border border-border bg-surface-base/60 px-3 py-2 text-[11px] text-slate-400">
            <input type="checkbox" checked={consent} disabled={busy} onChange={(e) => setConsent(e.target.checked)} className="mt-0.5 accent-emerald-400" />
            <span>
              I consent to sending this public URL and hostname to third-party services for this investigation: RDAP, Cloudflare DNS-over-HTTPS, crt.sh, ipinfo.io and the configured threat-intelligence providers (Google Safe Browsing, VirusTotal, URLhaus, PhishTank, AlienVault OTX, AbuseIPDB).
              {!consent && <span className="mt-0.5 block text-slate-500">Without consent only a direct passive HTTP GET and TLS probe of the target are performed. External results show as skipped, not as data.</span>}
            </span>
          </label>
          {!canWrite && <p className="mt-2 font-mono text-[10px] text-severity-medium">Your role can read investigations but cannot start new ones.</p>}
          <ErrorNote message={error} />

          <AnimatePresence>
            {busy && (
              <motion.div initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }} className="mt-4 overflow-hidden">
                <div className="rounded-lg border border-accent/30 bg-black/60 p-4">
                  <div className="mb-3 flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.18em] text-accent">
                    <span className="flex items-center gap-2"><Sparkles className="size-3 animate-pulse" /> Live investigation pipeline</span>
                    <span className="tabular-nums text-slate-500">{elapsed}s</span>
                  </div>
                  <div className="space-y-1.5">
                    {SCAN_STAGES.map((stage, index) => {
                      const state = index < scanStep ? "done" : index === scanStep ? "active" : "pending";
                      return (
                        <div key={stage.label} className={cn("flex items-center gap-2 font-mono text-[10.5px]", state === "done" ? "text-accent/80" : state === "active" ? "text-slate-100" : "text-slate-600")}>
                          <span className="w-10 shrink-0 text-[9px]">{state === "done" ? "DONE" : state === "active" ? "SCAN" : "WAIT"}</span>
                          <span className={cn(state === "active" && "glow-accent")}>{stage.label}</span>
                          {state === "active" && <span className="truncate text-[9px] text-slate-500">— {stage.detail}</span>}
                        </div>
                      );
                    })}
                  </div>
                  <div className="mt-3 h-1 overflow-hidden rounded bg-surface-overlay">
                    <motion.div className="h-full bg-accent" animate={{ width: `${((scanStep + 1) / SCAN_STAGES.length) * 100}%` }} transition={{ duration: 0.5 }} />
                  </div>
                  <p className="mt-2 font-mono text-[9px] text-slate-600">
                    Waiting for real responses. External lookups can take up to ~15 seconds; slow providers are reported as unavailable.
                  </p>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </section>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {FEATURES.map((feature) => (
          <div key={feature.title} className="rounded-lg border border-border bg-surface-raised p-4">
            <feature.icon className="size-5 text-accent" />
            <h2 className="mt-2.5 text-sm font-semibold text-slate-100">{feature.title}</h2>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{feature.body}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Recent investigations" subtitle="Your organization only" className="lg:col-span-2" actions={<Link to="/website-intel/investigations" className="font-mono text-[10px] text-accent hover:underline">ALL INVESTIGATIONS →</Link>}>
          {recentQuery.isPending && <p className="font-mono text-[11px] text-slate-500">Loading recent investigations...</p>}
          {recentQuery.data && recentQuery.data.items.length === 0 && (
            <div className="rounded border border-dashed border-border px-4 py-6 text-center">
              <p className="font-mono text-xs uppercase tracking-wider text-slate-400">No investigations yet</p>
              <p className="mt-1 text-[11px] text-slate-500">Enter a public URL above to start the first investigation for this organization.</p>
            </div>
          )}
          {recentQuery.data && recentQuery.data.items.length > 0 && (
            <ul className="space-y-1.5">
              {recentQuery.data.items.map((item) => (
                <li key={item.id}>
                  <Link to={`/website-intel/investigations/${item.id}`} className="flex items-center justify-between gap-3 rounded border border-border px-3 py-2 transition-colors hover:border-accent/40 hover:bg-surface-overlay">
                    <div className="min-w-0">
                      <p className="truncate font-mono text-xs text-slate-200">{item.hostname}</p>
                      <p className="truncate text-[10px] text-slate-500">{item.top_category_label ?? "No indicators detected"} · {formatDateTime(item.created_at)}</p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="font-mono text-[10px] text-slate-500">{item.risk_score}/100</span>
                      <RiskTag level={item.risk_level} />
                      <ArrowRight className="size-3.5 text-slate-600" />
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="How to read a result" subtitle="No automatic accusations">
          <ul className="space-y-2 text-[11px] text-slate-400">
            <li className="flex gap-2"><ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-severity-critical" /><span><b className="text-slate-200">Confirmed malicious</b> — an external source (Safe Browsing, VirusTotal, URLhaus, PhishTank) lists the URL as malicious.</span></li>
            <li className="flex gap-2"><ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-severity-high" /><span><b className="text-slate-200">Strong indicators</b> — multiple supporting signals such as a lookalike domain with an external password form.</span></li>
            <li className="flex gap-2"><ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-severity-medium" /><span><b className="text-slate-200">Weak indicators</b> — a single signal such as a new domain or suspicious TLD. Not enough alone.</span></li>
            <li className="flex gap-2"><ClipboardList className="mt-0.5 size-3.5 shrink-0 text-slate-500" /><span><b className="text-slate-200">No indicators / insufficient evidence</b> — checked sources found nothing, or the site could not be observed. This is not proof of safety.</span></li>
          </ul>
          <p className="mt-3 border-t border-border pt-3 font-mono text-[9.5px] leading-relaxed text-slate-600">
            Piracy and copyright results are indicator assessments, not legal findings. Courts or rights holders decide infringement.
          </p>
        </Panel>
      </div>
    </div>
  );
}
