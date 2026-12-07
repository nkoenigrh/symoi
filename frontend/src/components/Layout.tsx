import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { Activity, AlertTriangle, Compass, KeyRound, ListChecks, LogOut, Menu, Network, Radio, Search, Server, Settings, Share2, UserRound, X } from "lucide-react";
import { api } from "../api/client";
import { useAsync } from "../lib/useAsync";
import { backendOutdated, versionLabel } from "../lib/versionCheck";
import { StatusPollProvider, useServerStatus } from "../lib/statusPoll";
import { healthColors, healthLabel, overallHealth, setFavicon, type OverallHealth } from "../lib/favicon";
import { ROLE_LABELS } from "../lib/auth";
import type { Role } from "../api/types";
import { ChangePasswordForm, useAuth } from "./Auth";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

const NAV = [
  { to: "/", label: "Status", icon: Activity, end: true },
  { to: "/servers", label: "Devices", icon: Server, end: false },
  { to: "/tasks", label: "Tasks", icon: ListChecks, end: false },
];

/** Grouped navigation items (rendered below the main navigation). */
const NAV_SECTIONS: { label: string; items: { to: string; label: string; icon: typeof Radio; end: boolean; minRole: Role }[] }[] = [
  {
    label: "Network",
    items: [
      { to: "/mac-trace", label: "MAC trace", icon: Search, end: false, minRole: "viewer" },
      { to: "/network-analysis", label: "Network Analysis", icon: Radio, end: false, minRole: "operator" }, // packet capture
      { to: "/topology", label: "Topology", icon: Share2, end: false, minRole: "viewer" }, // LLDP graph
      { to: "/discover", label: "Discover", icon: Compass, end: false, minRole: "operator" }, // topology discovery
    ],
  },
];

/** Rendered below everything else. */
const NAV_FOOTER = [{ to: "/settings", label: "Settings", icon: Settings, end: false }];

function navLink({ to, label, icon: Icon, end }: { to: string; label: string; icon: typeof Radio; end: boolean }, onNavigate?: () => void) {
  return (
    <NavLink
      key={to}
      to={to}
      end={end}
      onClick={onNavigate}
      className={({ isActive }) =>
        `flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
          isActive
            ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900"
            : "text-zinc-600 hover:bg-zinc-200/60 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-100"
        }`
      }
    >
      <Icon className="size-4" />
      {label}
    </NavLink>
  );
}

function NavItems({ onNavigate }: { onNavigate?: () => void }) {
  const { can } = useAuth();
  return (
    <nav className="flex flex-col gap-1">
      {NAV.map((item) => navLink(item, onNavigate))}
      {NAV_SECTIONS.map((s) => ({ ...s, items: s.items.filter((i) => can(i.minRole)) })).filter((s) => s.items.length > 0).map((section) => (
        <div key={section.label} className="mt-3">
          <div className="flex items-center gap-2 px-3 pb-1 pt-2 text-[11px] font-semibold tracking-wide text-zinc-400 uppercase">
            <Network className="size-3" />
            {section.label}
          </div>
          {section.items.map((item) => navLink(item, onNavigate))}
        </div>
      ))}
      <div className="mt-3">{NAV_FOOTER.map((item) => navLink(item, onNavigate))}</div>
    </nav>
  );
}

/** Logged-in user: name, role, change password, log out. */
function UserMenu() {
  const { me, logout, setMe } = useAuth();
  const toast = useToast();
  const [changing, setChanging] = useState(false);
  return (
    <div className="px-3 text-sm">
      <div className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300" data-testid="current-user">
        <UserRound className="size-4 shrink-0" />
        <span className="truncate font-medium">{me.username}</span>
        <span className="rounded bg-zinc-200 px-1.5 py-0.5 text-[11px] text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">{ROLE_LABELS[me.role]}</span>
      </div>
      <div className="mt-1 flex gap-1">
        <button className="btn-ghost px-2 py-1 text-xs" onClick={() => setChanging(true)}>
          <KeyRound className="size-3.5" /> Password
        </button>
        <button className="btn-ghost px-2 py-1 text-xs" onClick={() => void logout()}>
          <LogOut className="size-3.5" /> Log out
        </button>
      </div>
      <Modal open={changing} onClose={() => setChanging(false)} title="Change password" size="sm">
        <ChangePasswordForm
          username={me.username}
          onDone={(m) => {
            setMe(m);
            setChanging(false);
            toast.success("Password changed – your other sessions were logged out");
          }}
        />
      </Modal>
    </div>
  );
}

/** Symoi logo in the color of the overall health (same colors as the favicon). */
function Brand({ health }: { health: OverallHealth }) {
  const c = healthColors(health);
  return (
    <div className="flex items-center gap-2 px-3 py-1" title={healthLabel(health)}>
      <span
        className="inline-flex size-7 items-center justify-center rounded-lg transition-colors"
        style={{ backgroundColor: c.background, color: c.foreground }}
        aria-label={healthLabel(health)}
        role="img"
      >
        <Activity className="size-4" strokeWidth={2.5} />
      </span>
      <span className="text-lg font-semibold tracking-tight">Symoi</span>
    </div>
  );
}

/** UI version (build time) and backend version (from /api/version). */
function VersionInfo() {
  const backend = useAsync(() => api.version(), []);
  const { text, title } = versionLabel({ version: __APP_VERSION__, commit: __APP_COMMIT__ }, backend.data);
  return (
    <span title={title} className="font-mono">
      {text}
    </span>
  );
}

/**
 * Warning when the backend runs an older build than the UI (dev mode after a
 * pull: Vite serves the new UI, the old backend lacks new endpoints).
 * Re-checked every minute, so it disappears after the restart.
 */
function OutdatedBackendBanner() {
  const backend = useAsync(() => api.version(), [], { refreshMs: 60_000 });
  const v = backend.data?.version;
  if (!backendOutdated(__APP_VERSION__, v)) return null;
  return (
    <div role="alert" className="mb-4 flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700/60 dark:bg-amber-900/20 dark:text-amber-200">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" />
      <span>
        The backend runs version <strong>{v}</strong>, the UI is <strong>{__APP_VERSION__}</strong> – newer features (e.g. configuration export) fail
        until the backend is restarted: <code className="font-mono text-xs">scripts/run.sh stop && scripts/run.sh start</code>
      </span>
    </div>
  );
}

/** Favicon in the color of the overall health of all servers (shared status poll). */
function useHealthFavicon(): OverallHealth {
  const status = useServerStatus();
  const health = status.error ? null : status.data ? overallHealth(status.data.map((s) => s.status)) : undefined;
  useEffect(() => {
    // undefined = still loading: keep the static logo
    if (health !== undefined) setFavicon(health);
  }, [health]);
  return health ?? null;
}

export function Layout() {
  return (
    <StatusPollProvider>
      <LayoutShell />
    </StatusPollProvider>
  );
}

function LayoutShell() {
  const health = useHealthFavicon();
  const [open, setOpen] = useState(false);
  return (
    <div className="min-h-screen md:flex">
      {/* desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-56 shrink-0 flex-col gap-6 border-r border-zinc-200 bg-zinc-100/60 p-4 md:flex dark:border-zinc-800 dark:bg-zinc-900/60">
        <Brand health={health} />
        <NavItems />
        <div className="mt-auto space-y-3">
          <UserMenu />
          <div className="px-3 text-xs text-zinc-400">
            <VersionInfo />
          </div>
        </div>
      </aside>
      {/* mobile top bar */}
      <header className="sticky top-0 z-40 flex items-center justify-between border-b border-zinc-200 bg-white/90 px-3 py-2 backdrop-blur md:hidden dark:border-zinc-800 dark:bg-zinc-900/90">
        <Brand health={health} />
        <button className="btn-ghost p-2" onClick={() => setOpen((o) => !o)} aria-label="Toggle navigation">
          {open ? <X className="size-5" /> : <Menu className="size-5" />}
        </button>
      </header>
      {open && (
        <div className="border-b border-zinc-200 bg-white p-3 md:hidden dark:border-zinc-800 dark:bg-zinc-900">
          <NavItems onNavigate={() => setOpen(false)} />
          <div className="mt-3">
            <UserMenu />
          </div>
          <div className="mt-3 px-3 text-xs text-zinc-400">
            <VersionInfo />
          </div>
        </div>
      )}
      <main className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-7xl">
          <OutdatedBackendBanner />
          <Outlet />
        </div>
      </main>
    </div>
  );
}
