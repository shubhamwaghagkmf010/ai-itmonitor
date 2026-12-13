import React, { useState } from 'react';
import { FileText, AlertTriangle, Download } from 'lucide-react';
import { Card, Badge, Btn, inputCls, ago, useLoad } from './ui';
import { errText, saveBlob } from './api';

const SEV = { high: 'red', medium: 'amber', low: 'slate' };
const PAGE = 100;
const EMPTY = { q: '', action: '', result: '', actor: '', date_from: '', date_to: '' };

export default function AuditTab({ api, toast }) {
  const [hours, setHours] = useState(24);
  const [filters, setFilters] = useState(EMPTY);
  const [applied, setApplied] = useState(EMPTY);
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState(null);
  const clean = (f) => Object.fromEntries(Object.entries(f).filter(([, v]) => v));

  const [alerts] = useLoad(() => api.get('/admin/alerts', { hours }), [hours], 30000);
  const [actions] = useLoad(() => api.get('/admin/audit-logs/actions'), []);
  const [rows, , err] = useLoad(() => api.get('/admin/audit-logs', { ...clean(applied), limit: PAGE, offset: page * PAGE }), [applied, page], 15000);

  const exportCsv = async () => {
    try { saveBlob(await api.blob('/admin/audit-logs/export', clean(applied)), 'audit-log.csv'); } catch (e) { toast(errText(e)); }
  };
  const set = (k) => (e) => setFilters({ ...filters, [k]: e.target.value });

  return (
    <div className="space-y-4">
      <Card title="Alerts" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />}
        right={<select value={hours} onChange={(e) => setHours(+e.target.value)} className={`${inputCls} !w-auto`}>
          <option value={24}>Last 24 hours</option><option value={72}>Last 3 days</option><option value={168}>Last 7 days</option></select>}>
        {alerts && alerts.alerts.length === 0 && <div className="text-xs text-emerald-400">No suspicious activity found.</div>}
        <ul className="space-y-2">
          {(alerts?.alerts || []).map((a, i) => (
            <li key={i} className="flex items-start gap-3 text-xs">
              <Badge tone={SEV[a.severity]}>{a.severity.toUpperCase()}</Badge>
              <div><div className="text-white">{a.title}</div><div className="text-slate-400">{a.detail}</div></div>
              <span className="ml-auto text-slate-500 whitespace-nowrap">{ago(a.last_seen)}</span>
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Audit log" icon={<FileText className="w-4 h-4 text-teal-400" />}
        right={<Btn onClick={exportCsv}><Download className="w-3.5 h-3.5 inline mr-1" />Export CSV</Btn>}>
        <form className="grid grid-cols-2 md:grid-cols-6 gap-2 mb-3 text-xs"
          onSubmit={(e) => { e.preventDefault(); setPage(0); setApplied(filters); }}>
          <input placeholder="Search text" value={filters.q} onChange={set('q')} className={`${inputCls} md:col-span-2`} />
          <select value={filters.action} onChange={set('action')} className={inputCls}>
            <option value="">Any action</option>{(actions || []).map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <select value={filters.result} onChange={set('result')} className={inputCls}>
            <option value="">Any result</option><option>SUCCESS</option><option>FAILED</option><option>DENIED</option>
          </select>
          <input placeholder="Person (email)" value={filters.actor} onChange={set('actor')} className={inputCls} />
          <div className="flex gap-1">
            <input type="date" value={filters.date_from} onChange={set('date_from')} className={inputCls} title="From" />
            <input type="date" value={filters.date_to} onChange={set('date_to')} className={inputCls} title="To" />
          </div>
          <div className="col-span-2 md:col-span-6 flex gap-2">
            <Btn tone="teal" type="submit">Apply</Btn>
            <Btn onClick={() => { setFilters(EMPTY); setApplied(EMPTY); setPage(0); }}>Clear</Btn>
          </div>
        </form>
        {err && <div className="text-xs text-red-300 mb-2">{errText(err)}</div>}
        <div className="overflow-x-auto max-h-[28rem] overflow-y-auto">
          <table className="w-full text-left text-xs text-slate-300 font-mono">
            <thead className="bg-[#0b0f19] text-slate-400 uppercase sticky top-0">
              <tr><th className="px-3 py-2">Time</th><th className="px-3">Person</th><th className="px-3">Action</th><th className="px-3">Target</th><th className="px-3">Result</th><th className="px-3">Address</th></tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {(rows || []).map((l) => (
                <React.Fragment key={l.id}>
                  <tr className="hover:bg-[#1e293b]/40 cursor-pointer" onClick={() => setOpen(open === l.id ? null : l.id)}>
                    <td className="px-3 py-1.5 text-slate-400 whitespace-nowrap">{l.timestamp}</td>
                    <td className="px-3 text-teal-300">{l.actor}</td>
                    <td className="px-3 text-white">{l.action}</td>
                    <td className="px-3">{l.target}</td>
                    <td className="px-3"><span className={`px-1.5 py-0.5 rounded ${l.result === 'SUCCESS' ? 'text-emerald-400 bg-emerald-950' : 'text-red-400 bg-red-950'}`}>{l.result}</span></td>
                    <td className="px-3 text-slate-400">{l.ip}</td>
                  </tr>
                  {open === l.id && (
                    <tr><td colSpan={6} className="px-3 py-2 bg-[#0b0f19] text-slate-400 whitespace-pre-wrap break-all">{JSON.stringify(l.details, null, 2)}</td></tr>
                  )}
                </React.Fragment>
              ))}
              {rows && rows.length === 0 && <tr><td colSpan={6} className="py-6 text-center text-slate-500">Nothing matches.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="flex items-center gap-2 mt-3 text-xs text-slate-400">
          <Btn disabled={page === 0} onClick={() => setPage(page - 1)}>Newer</Btn>
          <span>Page {page + 1}</span>
          <Btn disabled={!rows || rows.length < PAGE} onClick={() => setPage(page + 1)}>Older</Btn>
        </div>
      </Card>
    </div>
  );
}
