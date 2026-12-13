import React, { useEffect, useMemo, useState } from 'react';
import { Card, Badge, Btn, ConfirmBtn, Notice, inputCls, useLoad } from './ui';
import { errText } from './api';

export default function RolesTab({ api, isAdmin, toast, onChanged }) {
  const [data, reload] = useLoad(() => api.get('/admin/roles'), []);
  const [drafts, setDrafts] = useState({});          // role name -> Set of permissions being edited
  const [form, setForm] = useState({ name: '', description: '', clone_from: 'VIEWER' });
  const [busy, setBusy] = useState(false);

  useEffect(() => { setDrafts({}); }, [data]);
  const groups = useMemo(() => {
    const g = {};
    (data?.permissions || []).forEach((p) => { (g[p.group] = g[p.group] || []).push(p); });
    return g;
  }, [data]);
  if (!data) return <div className="text-xs text-slate-400">Loading...</div>;

  const current = (r) => drafts[r.name] || new Set(r.permissions);
  const dirty = (r) => drafts[r.name] && (drafts[r.name].size !== r.permissions.length || r.permissions.some((p) => !drafts[r.name].has(p)));
  const flip = (r, perm) => {
    const s = new Set(current(r));
    if (s.has(perm)) s.delete(perm); else s.add(perm);
    setDrafts({ ...drafts, [r.name]: s });
  };
  const act = async (fn, msg) => {
    setBusy(true);
    try { const res = await fn(); toast(typeof msg === 'function' ? msg(res) : msg); reload(); onChanged?.(); } catch (e) { toast(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      {!isAdmin && <Notice>Only an administrator can create or change roles. You can see what each role allows.</Notice>}
      <Card title="Permission matrix" right={<span className="text-[11px] text-slate-400">Built-in roles are fixed. Tick boxes on a custom role, then Save.</span>}>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="border-b border-[#1e293b]">
                <th className="py-2 pr-4 text-slate-400 font-normal">Permission</th>
                {data.roles.map((r) => (
                  <th key={r.name} className="py-2 px-2 text-center align-bottom">
                    <div className="text-white font-semibold">{r.name}</div>
                    <div className="mb-1">{r.builtin ? <Badge tone="slate">built-in</Badge> : <Badge tone="teal">custom</Badge>}</div>
                    <div className="text-[11px] text-slate-500">{r.users} user(s)</div>
                    {!r.builtin && isAdmin && (
                      <div className="flex flex-col gap-1 mt-1">
                        <Btn tone="teal" disabled={!dirty(r) || busy}
                          onClick={() => act(() => api.put(`/admin/roles/${r.name}`, { permissions: [...current(r)] }),
                            (x) => `${r.name} saved; ${x.users_affected} user(s) updated and signed in again.`)}>Save</Btn>
                        <ConfirmBtn label="Delete" disabled={busy || r.users > 0} title={r.users > 0 ? 'Move its users to another role first' : ''}
                          onConfirm={() => act(() => api.del(`/admin/roles/${r.name}`), `${r.name} deleted.`)} />
                      </div>
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {Object.entries(groups).map(([group, perms]) => (
                <React.Fragment key={group}>
                  <tr><td colSpan={data.roles.length + 1} className="pt-3 pb-1 text-[11px] uppercase tracking-wider text-teal-400 font-semibold">{group}</td></tr>
                  {perms.map((p) => (
                    <tr key={p.key} className="border-b border-[#1e293b]/50">
                      <td className="py-1.5 pr-4"><div className="text-slate-200">{p.description}</div><div className="font-mono text-[10px] text-slate-500">{p.key}</div></td>
                      {data.roles.map((r) => (
                        <td key={r.name} className="text-center">
                          <input type="checkbox" checked={current(r).has(p.key)} disabled={r.builtin || !isAdmin}
                            onChange={() => flip(r, p.key)} className="w-4 h-4 accent-teal-500" />
                        </td>
                      ))}
                    </tr>
                  ))}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {isAdmin && (
        <Card title="Create a role">
          <form className="grid md:grid-cols-4 gap-3 items-end text-xs"
            onSubmit={(e) => { e.preventDefault(); act(() => api.post('/admin/roles', form), `Role ${form.name.toUpperCase()} created.`).then(() => setForm({ name: '', description: '', clone_from: 'VIEWER' })); }}>
            <label>Name<input required minLength={2} maxLength={30} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className={inputCls} placeholder="HELPDESK" /></label>
            <label className="md:col-span-2">Description<input maxLength={255} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className={inputCls} placeholder="What this role is for" /></label>
            <label>Start from a copy of
              <select value={form.clone_from} onChange={(e) => setForm({ ...form, clone_from: e.target.value })} className={inputCls}>
                {data.roles.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
              </select></label>
            <div className="md:col-span-4"><Btn tone="teal" disabled={busy} type="submit">Create role</Btn>
              <span className="text-slate-500 ml-3">Then tick its permissions above and Save. Assign it from Users &rarr; Edit.</span></div>
          </form>
        </Card>
      )}
    </div>
  );
}
