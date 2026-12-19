import React, { useEffect, useState, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { Layers, Bell, AlertOctagon, FileText, Play, RefreshCw, ArrowRight, Globe } from 'lucide-react';
import API from '../services/api';
import { useLiveAlerts } from '../services/live';
import { useAuth } from '../services/authContext';
import { useIntel } from '../components/IntelModal';
import AttackPanel from '../components/AttackPanel';
import { useDemo } from '../services/demo';
import { PageHeader, Severity, SigmaTag, Empty, Spinner, SEVERITIES, SEVERITY_COLOR, fmtTime } from '../components/ui';

function Stat({ label, value, hint, icon: Icon, to }) {
  const body = (
    <div className="card card-pad h-full transition-colors hover:border-accent/40">
      <div className="flex items-center justify-between text-sm text-muted">
        {label}
        <Icon className="h-4 w-4 text-faint" />
      </div>
      <div className="mt-3 text-2xl font-semibold tabular-nums tracking-tight sm:text-3xl">{value}</div>
      {hint && <div className="mt-1 text-sm text-muted">{hint}</div>}
    </div>
  );
  return to ? <Link to={to} className="block">{body}</Link> : body;
}

// Stacked bar with 2px gaps; the legend below names every segment with its count.
function SeverityBreakdown({ stats }) {
  const counts = { CRITICAL: stats.critical || 0, HIGH: stats.high || 0, MEDIUM: stats.medium || 0, LOW: stats.low || 0 };
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return (
    <div className="card card-pad space-y-5">
      <div className="flex items-baseline justify-between">
        <h2 className="section-title">Alerts by severity</h2>
        <span className="text-sm text-muted">{total} total</span>
      </div>
      {total === 0 ? (
        <div className="h-3 rounded-full bg-subtle" />
      ) : (
        <div className="flex h-3 gap-[2px] overflow-hidden rounded-full">
          {SEVERITIES.filter((s) => counts[s]).map((s) => (
            <div key={s} className={`${SEVERITY_COLOR[s]} h-full`} style={{ width: `${(counts[s] / total) * 100}%` }}
                 title={`${s.toLowerCase()}: ${counts[s]}`} />
          ))}
        </div>
      )}
      <div className="space-y-1">
        {SEVERITIES.map((s) => (
          <Link key={s} to={`/alerts?severity=${s}`} className="-mx-2 flex items-center justify-between rounded-lg px-2 py-1.5 hover:bg-subtle">
            <Severity value={s} />
            <span className="text-sm tabular-nums">
              {counts[s]}
              <span className="ml-1.5 text-faint">{total ? Math.round((counts[s] / total) * 100) : 0}%</span>
            </span>
          </Link>
        ))}
      </div>
    </div>
  );
}

// One series, one colour: bar length is the count, value labelled at the end.
function TopAttackTypes({ categories }) {
  const top = [...categories].sort((a, b) => b.count - a.count || a.type.localeCompare(b.type)).slice(0, 7);
  const max = Math.max(1, ...top.map((c) => c.count));
  return (
    <div className="card card-pad space-y-4 lg:col-span-2">
      <h2 className="section-title">Most common attacks</h2>
      {top.length === 0 ? (
        <Empty title="No detections yet" />
      ) : (
        <div className="space-y-2.5">
          {top.map((c) => (
            <Link key={c.type} to={`/alerts?search=${encodeURIComponent(c.type)}`}
                  className="group grid grid-cols-[minmax(0,11rem)_1fr_2.5rem] items-center gap-3 text-sm" title={`${c.type}: ${c.count}`}>
              <span className="truncate text-muted group-hover:text-fg">{c.type}</span>
              <span className="h-2.5 rounded-r bg-subtle">
                <span className="block h-full rounded-r bg-series" style={{ width: `${(c.count / max) * 100}%` }} />
              </span>
              <span className="text-right tabular-nums">{c.count}</span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}

export default function Dashboard() {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const { inspect, modal } = useIntel();
  const demo = useDemo();

  const fetchData = useCallback(async () => {
    try {
      const res = await API.get('/dashboard');
      setData(res.data);
    } catch (err) {
      console.error(err);
    }
  }, []);

  useEffect(() => { fetchData(); }, [fetchData]);
  useLiveAlerts(fetchData);

  const loadDemo = async () => {
    setLoading(true);
    try {
      await API.post('/logs/analyze');
      await fetchData();
    } finally {
      setLoading(false);
    }
  };

  if (!data) return <Spinner label="Loading dashboard…" />;

  const stats = data.stats || {};
  const recent = data.recent_alerts || [];
  const ips = data.top_ips || [];
  const maxIp = Math.max(1, ...ips.map((i) => i.count));

  return (
    <>
      <PageHeader
        title={`Hello, ${user?.username || 'analyst'}`}
        subtitle="Here's what is happening across your logs."
        actions={
          <>
            <button className="btn-secondary" onClick={loadDemo} disabled={loading}>
              <Play className="h-4 w-4" /> {loading ? 'Analyzing…' : 'Load demo logs'}
            </button>
            <button className="btn-icon" onClick={fetchData} title="Refresh"><RefreshCw className="h-4 w-4" /></button>
          </>
        }
      />

      {demo?.enabled && <AttackPanel scenarios={demo.scenarios} />}

      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <Stat label="Active incidents" value={stats.incidents_active || 0} icon={Layers} to="/incidents"
              hint={`${stats.incidents_critical || 0} critical`} />
        <Stat label="Open alerts" value={stats.open || 0} icon={Bell} to="/alerts?status=OPEN"
              hint={`of ${stats.total || 0} total`} />
        <Stat label="Critical alerts" value={stats.critical || 0} icon={AlertOctagon} to="/alerts?severity=CRITICAL"
              hint="Need a response first" />
        <Stat label="Log events stored" value={(stats.total_logs || 0).toLocaleString()} icon={FileText} to="/logs"
              hint={stats.monitor_active ? 'Live monitor running' : 'Live monitor stopped'} />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <SeverityBreakdown stats={stats} />
        <TopAttackTypes categories={data.event_categories || []} />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <div className="flex items-center justify-between px-5 pt-5">
            <h2 className="section-title">Latest alerts</h2>
            <Link to="/alerts" className="flex items-center gap-1 text-sm font-medium text-accent hover:underline">
              View all <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
          {recent.length === 0 ? (
            <Empty icon={Bell} title="No alerts yet">Load the demo logs or start the live monitor to see detections here.</Empty>
          ) : (
            <ul className="mt-3 divide-y divide-line">
              {recent.slice(0, 7).map((a) => (
                <li key={a.id} className="flex items-start gap-3 px-5 py-3">
                  <div className="pt-0.5"><Severity value={a.severity} /></div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium">{a.attack_type}</span>
                      <SigmaTag ruleId={a.rule_id} />
                    </div>
                    <p className="truncate text-sm text-muted">{a.description}</p>
                  </div>
                  <div className="hidden shrink-0 text-right text-xs text-faint sm:block">
                    <div className="font-mono">{a.source_ip}</div>
                    <div>{fmtTime(a.timestamp).slice(11)}</div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="card card-pad space-y-4">
          <h2 className="section-title">Top attacker IPs</h2>
          {ips.length === 0 ? (
            <Empty icon={Globe} title="No attackers seen" />
          ) : (
            <ul className="space-y-3">
              {ips.map((ip) => (
                <li key={ip.ip}>
                  <button onClick={() => inspect(ip.ip)} className="group w-full space-y-1.5 text-left" title="Show threat intel">
                    <div className="flex items-center justify-between text-sm">
                      <span className="font-mono group-hover:text-accent">{ip.ip}</span>
                      <span className="tabular-nums text-muted">{ip.count} alert{ip.count === 1 ? '' : 's'}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-subtle">
                      <div className="h-full rounded-full bg-series" style={{ width: `${(ip.count / maxIp) * 100}%` }} />
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <p className="text-xs text-faint">Click an IP for its reputation and location.</p>
        </div>
      </div>
      {modal}
    </>
  );
}
