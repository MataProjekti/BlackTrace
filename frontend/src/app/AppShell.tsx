import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Biohazard,
  Bug,
  Crosshair,
  FileBarChart2,
  FileWarning,
  FlaskConical,
  Globe,
  History,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Map,
  PlugZap,
  Radar,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  Wifi,
  WifiOff,
} from "lucide-react";
import { apiClient } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import { useRealtime } from "@/hooks/useWebSocket";
import { cn } from "@/lib/utils";
import type { OrgSettings, RealtimeEvent } from "@/types/api";
import { Modal } from "@/components/shared/ui";
import { ChangePasswordForm } from "@/features/auth/ChangePasswordGate";

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ to: string; label: string; icon: typeof Bug; permission: string; end?: boolean }>;
}> = [
  {
    label: "Command",
    items: [
      { to: "/", label: "Command Center", icon: LayoutDashboard, permission: "dashboard:read", end: true },
    ],
  },
  {
    label: "Threat intelligence",
    items: [
      { to: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, permission: "vulnerabilities:read" },
      { to: "/assets", label: "Assets", icon: Server, permission: "assets:read" },
      { to: "/incidents", label: "Incidents", icon: ShieldAlert, permission: "incidents:read" },
      { to: "/threat-map", label: "Threat Map", icon: Map, permission: "assets:read" },
    ],
  },
  {
    label: "Website intel",
    items: [
      { to: "/website-intel", label: "Intel Center", icon: Radar, permission: "website_intel:read", end: true },
      { to: "/website-intel/investigations", label: "Investigations", icon: History, permission: "website_intel:read" },
      { to: "/website-intel/reports", label: "Abuse Reports", icon: FileWarning, permission: "website_intel:read" },
      { to: "/website-intel/map", label: "Intel Map", icon: Globe, permission: "website_intel:read" },
      { to: "/website-intel/settings", label: "Intel Providers", icon: PlugZap, permission: "website_intel:read" },
    ],
  },
  {
    label: "Simulation range",
    items: [
      { to: "/malware-lab", label: "Malware Lab", icon: Biohazard, permission: "simulator:read" },
      { to: "/website-attack", label: "Website Attack", icon: Globe, permission: "simulator:read" },
      { to: "/exercises", label: "Exercises", icon: Crosshair, permission: "simulator:read" },
      { to: "/simulator", label: "Event Simulator", icon: FlaskConical, permission: "simulator:read" },
    ],
  },
  {
    label: "Operations",
    items: [
      { to: "/simulation-history", label: "Simulation History", icon: History, permission: "simulator:read" },
      { to: "/reports", label: "Reports", icon: FileBarChart2, permission: "reports:read" },
      { to: "/audit", label: "Audit", icon: ScrollText, permission: "audit:read" },
      { to: "/settings", label: "Settings", icon: Settings, permission: "settings:read" },
    ],
  },
];

export function AppShell() {
  const user = useAuth((state) => state.user);
  const logout = useAuth((state) => state.logout);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [passwordModal, setPasswordModal] = useState(false);
  const [passwordSaved, setPasswordSaved] = useState(false);
  const idleTimer = useRef<number | null>(null);

  const settingsQuery = useQuery({
    queryKey: ["org-settings"],
    queryFn: async () => (await apiClient.get<OrgSettings>("/settings/org")).data,
    enabled: Boolean(user),
  });
  const idleMinutes = settingsQuery.data?.security_settings?.session_timeout_minutes ?? 30;

  useEffect(() => {
    const reset = () => {
      if (idleTimer.current) window.clearTimeout(idleTimer.current);
      idleTimer.current = window.setTimeout(() => {
        void (async () => {
          await logout();
          navigate("/login", { replace: true, state: { idle: true } });
        })();
      }, Math.max(5, idleMinutes) * 60_000);
    };
    const events = ["mousemove", "mousedown", "keydown", "scroll", "touchstart"];
    events.forEach((event) => window.addEventListener(event, reset, { passive: true }));
    reset();
    return () => {
      events.forEach((event) => window.removeEventListener(event, reset));
      if (idleTimer.current) window.clearTimeout(idleTimer.current);
    };
  }, [idleMinutes, logout, navigate]);

  const onRealtimeEvent = (event: RealtimeEvent) => {
    const keysByChannel: Record<string, string[]> = {
      alerts: ["overview", "alerts"],
      incidents: ["overview", "incidents", "alerts"],
      score: ["overview"],
      assets: ["assets", "threat-map", "overview"],
      events: ["overview", "alerts", "simulator", "lab-sessions"],
      sync: ["vulnerabilities", "overview", "sync-status"],
    };
    const keys = keysByChannel[event.channel] ?? ["overview"];
    for (const key of keys) {
      void queryClient.invalidateQueries({ queryKey: [key] });
    }
    if (event.channel === "incidents" || event.channel === "alerts") {
      void queryClient.invalidateQueries({ queryKey: ["simulator-runs"] });
    }
  };

  const { status } = useRealtime(onRealtimeEvent);

  const handleLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  const groups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => user?.permissions.includes(item.permission)),
  })).filter((group) => group.items.length > 0);
  const allItems = groups.flatMap((group) => group.items);

  return (
    <div className="min-h-screen bg-surface-base text-slate-300">
      <div className="flex min-h-screen">
        <aside className="hidden w-60 shrink-0 border-r border-border bg-surface-raised/70 lg:flex lg:flex-col">
          <div className="flex items-center gap-2.5 border-b border-border px-4 py-4">
            {user?.organization_logo_url ? (
              <img src={user.organization_logo_url} alt="" className="size-7 rounded object-contain" />
            ) : (
              <Activity className="size-5 text-accent" aria-hidden="true" />
            )}
            <span className="glow-accent font-mono text-sm font-bold tracking-[0.24em]">BLACKTRACE</span>
          </div>
          <nav className="flex-1 space-y-4 overflow-y-auto p-2" aria-label="Main navigation">
            {groups.map((group) => (
              <div key={group.label}>
                <p className="px-3 pb-1 font-mono text-[9px] uppercase tracking-[0.2em] text-slate-600">{group.label}</p>
                <div className="space-y-0.5">
                  {group.items.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.end}
                      className={({ isActive }) =>
                        cn(
                          "flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium transition-colors",
                          isActive
                            ? "bg-accent/10 text-accent"
                            : "text-slate-400 hover:bg-surface-overlay hover:text-slate-100",
                        )
                      }
                    >
                      <item.icon className="size-4" aria-hidden="true" />
                      {item.label}
                    </NavLink>
                  ))}
                </div>
              </div>
            ))}
          </nav>
          <div className="border-t border-border p-3">
            <p className="truncate text-xs font-medium text-slate-200">{user?.full_name}</p>
            <p className="truncate font-mono text-[10px] text-slate-500">{user?.email}</p>
            <p className="mt-1 inline-flex rounded border border-accent/30 bg-accent/5 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-accent">
              {user?.role}
            </p>
            <button
              type="button"
              onClick={() => { setPasswordSaved(false); setPasswordModal(true); }}
              className="mt-2 flex w-full items-center gap-1.5 rounded px-1.5 py-1 text-left font-mono text-[10px] text-slate-500 hover:bg-surface-overlay hover:text-slate-200"
            >
              <KeyRound className="size-3" /> Change password
            </button>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-border bg-surface-base/90 px-4 py-2.5 backdrop-blur">
            <div className="flex min-w-0 items-center gap-3">
              <span className="font-mono text-xs font-bold tracking-[0.24em] text-accent lg:hidden">BLACKTRACE</span>
              <span className="truncate text-xs text-slate-400">{user?.organization_name}</span>
              <span className="hidden truncate font-mono text-[9px] uppercase tracking-wider text-slate-600 sm:inline">{user?.role}</span>
            </div>
            <div className="flex items-center gap-2">
              <span
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.14em]",
                  status === "live"
                    ? "border-accent/40 bg-accent/10 text-accent"
                    : status === "connecting"
                      ? "border-border bg-surface-overlay text-slate-400"
                      : "border-severity-high/40 bg-severity-high/10 text-severity-high",
                )}
                title="Realtime channel status (tenant-scoped WebSocket)"
              >
                {status === "offline" ? <WifiOff className="size-3" /> : <Wifi className="size-3" />}
                {status === "live" ? "LIVE" : status === "connecting" ? "LINKING" : "OFFLINE"}
              </span>
              <button
                type="button"
                onClick={() => void handleLogout()}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border px-2.5 text-xs text-slate-300 hover:bg-surface-overlay"
              >
                <LogOut className="size-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Sign out</span>
              </button>
            </div>
          </header>

          <nav className="flex gap-1 overflow-x-auto border-b border-border px-3 py-1.5 lg:hidden" aria-label="Mobile navigation">
            {allItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  cn(
                    "whitespace-nowrap rounded px-2.5 py-1.5 font-mono text-[10px] uppercase tracking-wider",
                    isActive ? "bg-accent/10 text-accent" : "text-slate-400 hover:text-slate-100",
                  )
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          <main className="flex-1 p-4 sm:p-6">
            <Outlet />
          </main>
        </div>
      </div>

      <Modal
        open={passwordModal}
        onClose={() => setPasswordModal(false)}
        title="Change password"
      >
        {passwordSaved ? (
          <div className="space-y-3">
            <p className="text-xs text-accent">Password updated successfully.</p>
            <button type="button" className="rounded border border-border px-3 py-1.5 text-xs text-slate-200 hover:bg-surface-overlay" onClick={() => setPasswordModal(false)}>Close</button>
          </div>
        ) : (
          <ChangePasswordForm onDone={() => setPasswordSaved(true)} />
        )}
      </Modal>
    </div>
  );
}
