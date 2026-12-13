import React, { useState, useEffect } from 'react';

export const inputCls = 'w-full bg-[#0f172a] border border-[#334155] rounded-lg px-3 py-2 text-white text-xs focus:outline-none focus:border-teal-500';

const TONES = {
  teal: 'bg-teal-950 text-teal-300 border-teal-800',
  green: 'bg-emerald-950 text-emerald-400 border-emerald-800',
  red: 'bg-red-950 text-red-400 border-red-800',
  amber: 'bg-amber-950 text-amber-300 border-amber-800',
  slate: 'bg-slate-800 text-slate-300 border-slate-600',
};
const BTN = {
  teal: 'bg-teal-600 hover:bg-teal-500 text-white border-transparent',
  slate: 'bg-[#1e293b] hover:bg-[#334155] text-slate-200 border-[#374151]',
  red: 'bg-red-950 hover:bg-red-900 text-red-300 border-red-800',
  green: 'bg-emerald-950 hover:bg-emerald-900 text-emerald-300 border-emerald-800',
  amber: 'bg-amber-950 hover:bg-amber-900 text-amber-300 border-amber-800',
};

export function Badge({ tone = 'slate', children }) {
  return <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${TONES[tone]}`}>{children}</span>;
}

export function Btn({ tone = 'slate', small = true, className = '', ...props }) {
  return (
    <button
      type="button"
      {...props}
      className={`${small ? 'text-xs px-2.5 py-1.5' : 'text-sm px-4 py-2'} rounded-lg border transition disabled:opacity-40 disabled:cursor-not-allowed ${BTN[tone]} ${className}`}
    />
  );
}

// A destructive button that asks "sure?" first, without a browser dialog.
export function ConfirmBtn({ label, confirmLabel = 'Click again to confirm', onConfirm, tone = 'red', ...rest }) {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    if (!armed) return undefined;
    const t = setTimeout(() => setArmed(false), 4000);
    return () => clearTimeout(t);
  }, [armed]);
  return (
    <Btn
      tone={armed ? 'red' : tone}
      onClick={() => { if (armed) { setArmed(false); onConfirm(); } else setArmed(true); }}
      {...rest}
    >
      {armed ? confirmLabel : label}
    </Btn>
  );
}

export function Card({ title, icon, right, children, className = '' }) {
  return (
    <div className={`bg-[#131d31] border border-[#1e293b] rounded-2xl overflow-hidden ${className}`}>
      {(title || right) && (
        <div className="px-4 py-3 border-b border-[#1e293b] bg-[#0f172a]/50 flex items-center justify-between gap-3 flex-wrap">
          <h3 className="font-semibold text-white text-sm flex items-center gap-2">{icon}{title}</h3>
          {right}
        </div>
      )}
      <div className="p-4">{children}</div>
    </div>
  );
}

export function Stat({ label, value, sub, tone = 'slate' }) {
  const color = { slate: 'text-white', red: 'text-red-400', amber: 'text-amber-300', green: 'text-emerald-400' }[tone];
  return (
    <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-3">
      <div className="text-[11px] uppercase tracking-wide text-slate-400">{label}</div>
      <div className={`text-2xl font-bold mt-1 ${color}`}>{value}</div>
      {sub && <div className="text-[11px] text-slate-400 mt-0.5">{sub}</div>}
    </div>
  );
}

export function Toggle({ checked, onChange, disabled }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative w-10 h-5 rounded-full transition disabled:opacity-40 ${checked ? 'bg-teal-600' : 'bg-slate-600'}`}
    >
      <span className={`absolute top-0.5 w-4 h-4 bg-white rounded-full transition-all ${checked ? 'left-5' : 'left-0.5'}`} />
    </button>
  );
}

export function Notice({ tone = 'amber', children }) {
  const cls = { amber: 'border-amber-800 bg-amber-950/40 text-amber-200', red: 'border-red-800 bg-red-950/40 text-red-200',
    teal: 'border-teal-800 bg-teal-950/40 text-teal-100' }[tone];
  return <div className={`text-xs border rounded-lg p-3 ${cls}`}>{children}</div>;
}

export const fmt = (iso) => (iso ? new Date(iso).toLocaleString() : '—');

export function ago(iso) {
  if (!iso) return '—';
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

// "Chrome on Windows" from a user-agent string, enough to tell two browsers apart.
export function browserName(ua) {
  if (!ua || ua === '-') return 'Unknown device';
  const b = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const o = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return o ? `${b} on ${o}` : b;
}

// Loads data on mount and whenever `deps` change; returns [data, reload, error, loading].
export function useLoad(loader, deps, everyMs) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setLoading(true);
    Promise.resolve()
      .then(loader)
      .then((d) => { if (live) { setData(d); setError(''); } })
      .catch((e) => { if (live) setError(e); })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  useEffect(() => {
    if (!everyMs) return undefined;
    const t = setInterval(() => setTick((n) => n + 1), everyMs);
    return () => clearInterval(t);
  }, [everyMs]);
  return [data, () => setTick((n) => n + 1), error, loading];
}
