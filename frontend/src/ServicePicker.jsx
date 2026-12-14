import React, { useEffect, useMemo, useState } from 'react';

const PAGE = 10;

// Lists the services a host reported, 10 at a time, so a name can be picked instead of typed.
export default function ServicePicker({ services, selected, onPick }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [state, setState] = useState('all');
  const [page, setPage] = useState(0);

  const all = services?.items || [];
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return all.filter((x) => {
      const running = !x.status || x.status === 'running';
      if (state === 'running' && !running) return false;
      if (state === 'stopped' && running) return false;
      if (!needle) return true;
      return ((x.name || '') + ' ' + (x.display_name || '')).toLowerCase().includes(needle);
    });
  }, [all, q, state]);

  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  useEffect(() => { setPage(0); }, [q, state]);
  useEffect(() => { if (page > pages - 1) setPage(pages - 1); }, [page, pages]);
  const shown = rows.slice(page * PAGE, page * PAGE + PAGE);

  const btn = 'px-2 py-1 rounded border border-[#334155] text-[11px] disabled:opacity-40';
  return (
    <div className="space-y-2">
      <button type="button" onClick={() => setOpen(!open)} className="text-[11px] text-teal-400 hover:text-teal-300">
        {open ? 'Hide service list' : `Browse services (${services?.total ?? all.length})`}
      </button>
      {open && (
        <div className="bg-[#0f172a] border border-[#1e293b] rounded-lg p-3 space-y-2">
          {!all.length ? (
            <p className="text-[11px] text-slate-500">
              This host has not reported its services yet. Type the name above, or wait a minute for the next report
              (older agents report only the first 50 running services; update the agent to see all).
            </p>
          ) : (
            <>
              <div className="flex flex-wrap gap-2 items-center">
                <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name or description…"
                  className="flex-1 min-w-[140px] bg-[#131d31] border border-[#334155] rounded px-2 py-1 text-xs text-white focus:outline-none focus:border-teal-500" />
                {['all', 'running', 'stopped'].map((k) => (
                  <button key={k} type="button" onClick={() => setState(k)}
                    className={`${btn} ${state === k ? 'bg-teal-700 text-white' : 'text-slate-300'}`}>{k}</button>
                ))}
              </div>
              <div className="divide-y divide-[#1e293b]">
                {shown.map((sv, i) => {
                  const running = !sv.status || sv.status === 'running';
                  return (
                    <button key={(sv.name || '') + i} type="button" onClick={() => onPick(sv.name || '')}
                      className={`w-full text-left py-1.5 px-2 flex items-center gap-2 hover:bg-[#1e293b] ${selected === sv.name ? 'bg-[#1e293b]' : ''}`}>
                      <span className={`w-2 h-2 rounded-full shrink-0 ${running ? 'bg-emerald-400' : 'bg-slate-500'}`} />
                      <span className="font-mono text-xs text-white truncate">{sv.name}</span>
                      <span className="text-[11px] text-slate-400 truncate flex-1">{sv.display_name}</span>
                      <span className="text-[10px] text-slate-500 shrink-0">{sv.status || 'running'}{sv.start_type ? ` · ${sv.start_type}` : ''}</span>
                    </button>
                  );
                })}
                {!shown.length && <p className="text-[11px] text-slate-500 py-2">No service matches.</p>}
              </div>
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>{rows.length ? `${page * PAGE + 1}–${Math.min(rows.length, page * PAGE + PAGE)} of ${rows.length}` : '0'}</span>
                <span className="flex items-center gap-2">
                  <button type="button" className={btn} disabled={page === 0} onClick={() => setPage(page - 1)}>Prev 10</button>
                  <span>Page {page + 1} / {pages}</span>
                  <button type="button" className={btn} disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next 10</button>
                </span>
              </div>
              {services?.total > all.length && (
                <p className="text-[10px] text-slate-500">Showing the first {all.length} of {services.total} services.</p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
