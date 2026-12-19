import React, { useEffect, useState } from 'react';
import { NavLink, Link, useLocation } from 'react-router-dom';
import {
  LayoutDashboard, Layers, Bell, FileText, Activity, ShieldCheck, BarChart3,
  Shield, LogOut, Moon, Sun, Menu, X,
} from 'lucide-react';
import { useAuth } from '../services/authContext';
import { useLive, useLiveAlerts } from '../services/live';
import { useTheme } from '../services/theme';
import { Severity } from './ui';

const NAV = [
  { group: 'Overview', items: [{ name: 'Dashboard', path: '/', icon: LayoutDashboard }] },
  { group: 'Investigate', items: [
    { name: 'Incidents', path: '/incidents', icon: Layers },
    { name: 'Alerts', path: '/alerts', icon: Bell },
  ] },
  { group: 'Data', items: [
    { name: 'Logs', path: '/logs', icon: FileText },
    { name: 'Live monitor', path: '/monitor', icon: Activity },
  ] },
  { group: 'Configure', items: [
    { name: 'Detection rules', path: '/rules', icon: ShieldCheck },
    { name: 'Reports', path: '/reports', icon: BarChart3 },
  ] },
];

function Brand() {
  return (
    <Link to="/" className="flex items-center gap-2.5 px-2">
      <div className="grid h-8 w-8 place-items-center rounded-lg bg-accent text-accent-fg">
        <Shield className="h-4 w-4" />
      </div>
      <div className="leading-tight">
        <div className="text-[15px] font-semibold">Aether</div>
        <div className="text-[11px] text-muted">Security monitoring</div>
      </div>
    </Link>
  );
}

function Sidebar({ onNavigate }) {
  const { user, logout } = useAuth();
  const { connected } = useLive();
  const [theme, toggleTheme] = useTheme();

  return (
    <div className="flex h-full flex-col gap-6 p-4">
      <Brand />
      <nav className="flex-1 space-y-5 overflow-y-auto">
        {NAV.map((section) => (
          <div key={section.group}>
            <div className="px-2 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-faint">{section.group}</div>
            {section.items.map(({ name, path, icon: Icon }) => (
              <NavLink
                key={path}
                to={path}
                end={path === '/'}
                onClick={onNavigate}
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-2 py-1.5 text-sm font-medium transition-colors ${
                    isActive ? 'bg-accent/10 text-accent' : 'text-muted hover:bg-subtle hover:text-fg'
                  }`
                }
              >
                <Icon className="h-4 w-4" />
                {name}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      <div className="space-y-3">
        <div className="flex items-center gap-2 px-2 text-xs text-muted" title="Live alert stream">
          <span className={`h-2 w-2 rounded-full ${connected ? 'bg-ok' : 'bg-faint'}`} />
          {connected ? 'Live updates on' : 'Live updates offline'}
        </div>
        <div className="flex items-center gap-2 rounded-xl border border-line p-2">
          <div className="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-subtle text-sm font-semibold uppercase">
            {user?.username?.[0] || '?'}
          </div>
          <div className="min-w-0 flex-1 leading-tight">
            <div className="truncate text-sm font-medium">{user?.username}</div>
            <div className="text-xs text-muted">{user?.role || 'Analyst'}</div>
          </div>
          <button className="btn-icon h-8 w-8" onClick={toggleTheme} title={theme === 'dark' ? 'Light mode' : 'Dark mode'}>
            {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          <button className="btn-icon h-8 w-8" onClick={logout} title="Sign out">
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );
}

// Small toast in the corner when new alerts arrive.
function LiveToasts() {
  const [toasts, setToasts] = useState([]);
  useLiveAlerts((msg) => {
    const id = Math.random().toString(36).slice(2);
    setToasts((t) => [...t.slice(-2), { id, msg }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  });
  if (!toasts.length) return null;
  return (
    <div className="fixed bottom-4 right-4 z-40 w-80 space-y-2">
      {toasts.map(({ id, msg }) => {
        const first = msg.alerts?.[0];
        return (
          <Link key={id} to="/alerts" className="card block p-3.5 shadow-pop animate-fade-up hover:border-accent/50">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold">{msg.count} new alert{msg.count === 1 ? '' : 's'}</span>
              <span className="text-xs text-faint">{msg.filename}</span>
            </div>
            {first && (
              <div className="mt-1.5 flex items-center gap-2 text-sm text-muted">
                <Severity value={first.severity} />
                <span className="truncate">{first.attack_type}</span>
              </div>
            )}
          </Link>
        );
      })}
    </div>
  );
}

export default function Layout({ children }) {
  const [open, setOpen] = useState(false);
  const location = useLocation();
  useEffect(() => setOpen(false), [location.pathname]);

  return (
    <div className="min-h-screen">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-line bg-surface lg:block">
        <Sidebar />
      </aside>

      {/* Mobile */}
      <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-line bg-surface/90 px-4 backdrop-blur lg:hidden">
        <Brand />
        <button className="btn-icon" onClick={() => setOpen(true)} aria-label="Open menu"><Menu className="h-5 w-5" /></button>
      </header>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/40" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-line bg-surface animate-fade-up">
            <button className="btn-icon absolute right-3 top-3" onClick={() => setOpen(false)} aria-label="Close menu"><X className="h-4 w-4" /></button>
            <Sidebar onNavigate={() => setOpen(false)} />
          </aside>
        </div>
      )}

      <main className="lg:pl-60">
        <div className="mx-auto max-w-7xl space-y-6 p-4 sm:p-6 lg:p-8">{children}</div>
      </main>
      <LiveToasts />
    </div>
  );
}
