import { useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { AppShell } from "@/app/AppShell";
import { CinematicIntro } from "@/components/shared/CinematicIntro";
import { LoadingBlock } from "@/components/shared/ui";
import { Button } from "@/components/ui/button";
import { LoginPage } from "@/features/auth/LoginPage";
import { ChangePasswordGate } from "@/features/auth/ChangePasswordGate";
import { DashboardPage } from "@/features/dashboard/DashboardPage";
import { VulnerabilitiesPage } from "@/features/vulnerabilities/VulnerabilitiesPage";
import { VulnerabilityDetailPage } from "@/features/vulnerabilities/VulnerabilityDetailPage";
import { AssetsPage } from "@/features/assets/AssetsPage";
import { AssetDetailPage } from "@/features/assets/AssetDetailPage";
import { IncidentsPage } from "@/features/incidents/IncidentsPage";
import { IncidentDetailPage } from "@/features/incidents/IncidentDetailPage";
import { ThreatMapPage } from "@/features/threat-map/ThreatMapPage";
import { SimulatorPage } from "@/features/simulator/SimulatorPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { AuditPage } from "@/features/audit/AuditPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { MalwareLabPage } from "@/features/lab/MalwareLabPage";
import { MalwareSessionPage } from "@/features/lab/MalwareSessionPage";
import { WebsiteAttackPage } from "@/features/website/WebsiteAttackPage";
import { ExercisesPage } from "@/features/exercises/ExercisesPage";
import { ExerciseSessionPage } from "@/features/exercises/ExerciseSessionPage";
import { SimulationHistoryPage } from "@/features/history/SimulationHistoryPage";
import { WebsiteIntelCenter } from "@/features/website-intel/WebsiteIntelCenter";
import { InvestigationDetailPage } from "@/features/website-intel/InvestigationDetailPage";
import { InvestigationHistoryPage } from "@/features/website-intel/InvestigationHistoryPage";
import { AbuseReportsPage } from "@/features/website-intel/AbuseReportsPage";
import { AbuseReportEditorPage } from "@/features/website-intel/AbuseReportEditorPage";
import { WebsiteIntelMapPage } from "@/features/website-intel/WebsiteIntelMapPage";
import { WebsiteIntelSettingsPage } from "@/features/website-intel/WebsiteIntelSettingsPage";
import { useAuth } from "@/lib/auth/store";
import { Link } from "react-router-dom";

function NotFound() {
  return (
    <main className="grid-texture scanline flex min-h-screen flex-col items-center justify-center gap-4 px-6 text-center">
      <p className="font-mono text-xs tracking-[0.24em] text-accent">404 / NOT FOUND</p>
      <h1 className="text-2xl font-semibold text-slate-100">This route does not exist.</h1>
      <Button asChild variant="outline" size="sm">
        <Link to="/">Return to Command Center</Link>
      </Button>
    </main>
  );
}

function ProtectedLayout() {
  const status = useAuth((state) => state.status);
  const user = useAuth((state) => state.user);
  const location = useLocation();
  if (status === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-surface-base">
        <LoadingBlock label="Restoring session..." />
      </div>
    );
  }
  if (status !== "authenticated") {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  if (user?.must_change_password) {
    return <ChangePasswordGate />;
  }
  return <AppShell />;
}

function RequirePermission({ permission, children }: { permission: string; children: React.ReactNode }) {
  const hasPermission = useAuth((state) => state.hasPermission);
  if (!hasPermission(permission)) {
    return (
      <div className="rounded-lg border border-border bg-surface-raised p-8 text-center">
        <p className="font-mono text-xs uppercase tracking-[0.2em] text-severity-high">403 / FORBIDDEN</p>
        <p className="mt-2 text-sm text-slate-400">Your role does not have permission to view this page.</p>
      </div>
    );
  }
  return <>{children}</>;
}

function AppRoutes() {
  const bootstrap = useAuth((state) => state.bootstrap);

  useEffect(() => {
    const onExpired = () => {
      useAuth.setState({ status: "anonymous", user: null, accessToken: null });
    };
    window.addEventListener("blacktrace:session-expired", onExpired);
    return () => window.removeEventListener("blacktrace:session-expired", onExpired);
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<ProtectedLayout />}>
        <Route index element={<RequirePermission permission="dashboard:read"><DashboardPage /></RequirePermission>} />
        <Route path="vulnerabilities" element={<RequirePermission permission="vulnerabilities:read"><VulnerabilitiesPage /></RequirePermission>} />
        <Route path="vulnerabilities/:cveId" element={<RequirePermission permission="vulnerabilities:read"><VulnerabilityDetailPage /></RequirePermission>} />
        <Route path="assets" element={<RequirePermission permission="assets:read"><AssetsPage /></RequirePermission>} />
        <Route path="assets/:assetId" element={<RequirePermission permission="assets:read"><AssetDetailPage /></RequirePermission>} />
        <Route path="incidents" element={<RequirePermission permission="incidents:read"><IncidentsPage /></RequirePermission>} />
        <Route path="incidents/:incidentId" element={<RequirePermission permission="incidents:read"><IncidentDetailPage /></RequirePermission>} />
        <Route path="threat-map" element={<RequirePermission permission="assets:read"><ThreatMapPage /></RequirePermission>} />
        <Route path="malware-lab" element={<RequirePermission permission="simulator:read"><MalwareLabPage /></RequirePermission>} />
        <Route path="malware-lab/:malwareId" element={<RequirePermission permission="simulator:read"><MalwareSessionPage /></RequirePermission>} />
        <Route path="website-attack" element={<RequirePermission permission="simulator:read"><WebsiteAttackPage /></RequirePermission>} />
        <Route path="exercises" element={<RequirePermission permission="simulator:read"><ExercisesPage /></RequirePermission>} />
        <Route path="exercises/:exerciseId" element={<RequirePermission permission="simulator:read"><ExerciseSessionPage /></RequirePermission>} />
        <Route path="simulator" element={<RequirePermission permission="simulator:read"><SimulatorPage /></RequirePermission>} />
        <Route path="simulation-history" element={<RequirePermission permission="simulator:read"><SimulationHistoryPage /></RequirePermission>} />
        <Route path="website-intel" element={<RequirePermission permission="website_intel:read"><WebsiteIntelCenter /></RequirePermission>} />
        <Route path="website-intel/investigations" element={<RequirePermission permission="website_intel:read"><InvestigationHistoryPage /></RequirePermission>} />
        <Route path="website-intel/investigations/:investigationId" element={<RequirePermission permission="website_intel:read"><InvestigationDetailPage /></RequirePermission>} />
        <Route path="website-intel/reports" element={<RequirePermission permission="website_intel:read"><AbuseReportsPage /></RequirePermission>} />
        <Route path="website-intel/reports/:reportId" element={<RequirePermission permission="website_intel:read"><AbuseReportEditorPage /></RequirePermission>} />
        <Route path="website-intel/map" element={<RequirePermission permission="website_intel:read"><WebsiteIntelMapPage /></RequirePermission>} />
        <Route path="website-intel/settings" element={<RequirePermission permission="website_intel:read"><WebsiteIntelSettingsPage /></RequirePermission>} />
        <Route path="reports" element={<RequirePermission permission="reports:read"><ReportsPage /></RequirePermission>} />
        <Route path="audit" element={<RequirePermission permission="audit:read"><AuditPage /></RequirePermission>} />
        <Route path="settings" element={<RequirePermission permission="settings:read"><SettingsPage /></RequirePermission>} />
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}

export function App() {
  const [introDone, setIntroDone] = useState(false);
  return (
    <BrowserRouter>
      {!introDone && <CinematicIntro onDone={() => setIntroDone(true)} />}
      <AppRoutes />
    </BrowserRouter>
  );
}
