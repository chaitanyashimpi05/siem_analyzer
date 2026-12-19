import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { X, ChevronLeft, ChevronRight, ExternalLink, Loader2 } from 'lucide-react';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const SEVERITY_COLOR = { CRITICAL: 'bg-crit', HIGH: 'bg-high', MEDIUM: 'bg-med', LOW: 'bg-low' };
const SEVERITY_LABEL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };

export const fmtTime = (ts) => (ts ? String(ts).replace('T', ' ').slice(0, 19) : '');

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

// Colour is never the only cue: a dot plus the severity's name in text ink.
export function Severity({ value }) {
  const v = (value || '').toUpperCase();
  return (
    <span className="chip bg-subtle text-fg">
      <span className={`h-2 w-2 rounded-full ${SEVERITY_COLOR[v] || 'bg-faint'}`} />
      {SEVERITY_LABEL[v] || value}
    </span>
  );
}

const STATUS = {
  OPEN: ['Open', 'bg-crit/10 text-crit'],
  INVESTIGATING: ['Investigating', 'bg-med/15 text-fg'],
  RESOLVED: ['Resolved', 'bg-ok/10 text-ok'],
  FALSE_POSITIVE: ['False positive', 'bg-subtle text-muted'],
};
export function Status({ value }) {
  const [label, cls] = STATUS[value] || [value, 'bg-subtle text-muted'];
  return <span className={`chip ${cls}`}>{label}</span>;
}

export function SigmaTag({ ruleId }) {
  if (!ruleId?.startsWith('sigma:')) return null;
  return <span className="chip bg-sigma/10 text-sigma" title={`Sigma rule ${ruleId.slice(6)}`}>Sigma</span>;
}

export function Mitre({ id, name }) {
  if (!id) return null;
  return (
    <a
      href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`}
      target="_blank" rel="noopener noreferrer"
      className="chip bg-subtle text-muted hover:text-fg font-mono"
      title={name ? `${name} on MITRE ATT&CK` : 'MITRE ATT&CK'}
    >
      {id}{name && <span className="font-sans hidden md:inline">· {name}</span>}
      <ExternalLink className="h-3 w-3" />
    </a>
  );
}

export function Empty({ icon: Icon, title, children }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-14 text-center">
      {Icon && <div className="rounded-full bg-subtle p-3 text-faint"><Icon className="h-5 w-5" /></div>}
      <p className="text-sm font-medium">{title}</p>
      {children && <p className="max-w-sm text-sm text-muted">{children}</p>}
    </div>
  );
}

export function Spinner({ label = 'Loading…' }) {
  return (
    <div className="flex items-center justify-center gap-2 py-14 text-sm text-muted">
      <Loader2 className="h-4 w-4 animate-spin" /> {label}
    </div>
  );
}

export function Modal({ open, onClose, title, children, footer, width = 'max-w-lg' }) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  // Portal to <body> so page layout (e.g. space-y margins) can't offset the overlay.
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4 backdrop-blur-sm" onMouseDown={onClose}>
      <div className={`card w-full ${width} shadow-pop animate-fade-up`} onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="flex items-center justify-between border-b border-line px-5 py-4">
          <h2 className="font-semibold">{title}</h2>
          <button className="btn-icon h-8 w-8" onClick={onClose} aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        <div className="p-5">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

export function Pagination({ page, totalPages, total, noun = 'items', onPage }) {
  return (
    <div className="flex items-center justify-between border-t border-line px-4 py-3 text-sm text-muted">
      <span>{total} {noun}</span>
      <div className="flex items-center gap-2">
        <span>Page {page} of {Math.max(totalPages, 1)}</span>
        <button className="btn-icon h-8 w-8" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page">
          <ChevronLeft className="h-4 w-4" />
        </button>
        <button className="btn-icon h-8 w-8" disabled={page >= totalPages} onClick={() => onPage(page + 1)} aria-label="Next page">
          <ChevronRight className="h-4 w-4" />
        </button>
      </div>
    </div>
  );
}

export function Tabs({ value, onChange, options }) {
  return (
    <div className="inline-flex rounded-lg bg-subtle p-1">
      {options.map((o) => (
        <button
          key={o.value}
          onClick={() => onChange(o.value)}
          className={`h-7 rounded-md px-3 text-sm font-medium transition-colors ${
            value === o.value ? 'bg-surface text-fg shadow-card' : 'text-muted hover:text-fg'
          }`}
        >
          {o.label}{o.count !== undefined && <span className="ml-1.5 text-faint">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

// Save a file fetched with the auth header (a plain link can't send it).
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
