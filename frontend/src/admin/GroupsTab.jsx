import React, { useEffect, useState } from 'react';
import { Layers } from 'lucide-react';
import { Card, Badge, Btn, ConfirmBtn, Notice, inputCls, useLoad } from './ui';
import { errText } from './api';

export default function GroupsTab({ api, isAdmin, users, roles, toast }) {
  const [data, reload] = useLoad(() => api.get('/admin/groups'), []);
  const [sel, setSel] = useState(null);
  const [name, setName] = useState('');
  const [members, setMembers] = useState(new Set());
  const [rules, setRules] = useState([]);
  const [find, setFind] = useState('');
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState(null);
  const [previewUser, setPreviewUser] = useState('');

  const group = data?.groups.find((g) => g.id === sel) || null;
  useEffect(() => {
    if (group) { setMembers(new Set(group.machine_ids)); setRules(group.access.map((a) => ({ ...a }))); }
  }, [group?.id, data]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!data) return <div className="text-xs text-slate-400">Loading...</div>;

  const act = async (fn, msg) => {
    setBusy(true);
    try { const r = await fn(); toast(msg); reload(); return r; } catch (e) { toast(errText(e)); return null; } finally { setBusy(false); }
  };
  const machines = data.machines.filter((m) => m.hostname.toLowerCase().includes(find.toLowerCase()));
  const setRule = (i, patch) => setRules(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  return (
    <div className="space-y-4">
      <Notice tone="teal">
        Groups decide which machines a person sees. <b>Until a group is shared with someone, they see every machine</b> (as before). Once at least one
        group is shared with a person (or their role), they see only the machines in their groups, and each share says whether they may wake,
        kill processes on, or remove them. Administrators always see everything.
      </Notice>
      <div className="grid md:grid-cols-3 gap-4">
        <Card title="Groups" icon={<Layers className="w-4 h-4 text-teal-400" />}>
          <ul className="space-y-1 mb-3">
            {data.groups.map((g) => (
              <li key={g.id}>
                <button onClick={() => setSel(g.id)} className={`w-full text-left px-3 py-2 rounded-lg text-xs border ${sel === g.id ? 'bg-teal-950 border-teal-700 text-white' : 'bg-[#0f172a] border-[#1e293b] text-slate-300 hover:border-slate-600'}`}>
                  <span className="font-semibold">{g.name}</span>
                  <span className="text-slate-500 ml-2">{g.machine_ids.length} machine(s), {g.access.length} share(s)</span>
                </button>
              </li>
            ))}
            {data.groups.length === 0 && <li className="text-xs text-slate-500">No groups yet.</li>}
          </ul>
          {isAdmin && (
            <form className="flex gap-2" onSubmit={async (e) => { e.preventDefault(); const r = await act(() => api.post('/admin/groups', { name }), `Group ${name} created.`); if (r) { setName(''); setSel(r.id); } }}>
              <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="New group, e.g. Office" className={inputCls} />
              <Btn tone="teal" type="submit" disabled={busy}>Add</Btn>
            </form>
          )}
        </Card>

        <div className="md:col-span-2 space-y-4">
          {!group && <Card><div className="text-xs text-slate-400">Pick a group on the left.</div></Card>}
          {group && (
            <>
              <Card title={`Machines in "${group.name}"`}
                right={isAdmin && <div className="flex gap-2">
                  <Btn tone="teal" disabled={busy} onClick={() => act(() => api.put(`/admin/groups/${group.id}`, { machine_ids: [...members] }), 'Machines saved.')}>Save machines</Btn>
                  <ConfirmBtn label="Delete group" disabled={busy} onConfirm={async () => { await act(() => api.del(`/admin/groups/${group.id}`), 'Group deleted.'); setSel(null); }} />
                </div>}>
                <input value={find} onChange={(e) => setFind(e.target.value)} placeholder="Filter machines" className={`${inputCls} mb-2`} />
                <div className="max-h-56 overflow-y-auto grid sm:grid-cols-2 gap-1">
                  {machines.map((m) => (
                    <label key={m.id} className="flex items-center gap-2 text-xs text-slate-200 bg-[#0f172a] rounded px-2 py-1.5 border border-[#1e293b]">
                      <input type="checkbox" disabled={!isAdmin} checked={members.has(m.id)} className="accent-teal-500"
                        onChange={() => { const s = new Set(members); if (s.has(m.id)) s.delete(m.id); else s.add(m.id); setMembers(s); }} />
                      {m.hostname}
                    </label>
                  ))}
                </div>
              </Card>

              <Card title={`Who can use "${group.name}"`}
                right={isAdmin && <Btn tone="teal" disabled={busy} onClick={() => act(() => api.put(`/admin/groups/${group.id}/access`, { rules }), 'Access saved.')}>Save access</Btn>}>
                <table className="w-full text-xs">
                  <thead className="text-[11px] text-slate-400 uppercase"><tr><th className="text-left py-1">Person or role</th><th>Wake</th><th>Kill process</th><th>Remove</th><th /></tr></thead>
                  <tbody>
                    {rules.map((r, i) => (
                      <tr key={i} className="border-t border-[#1e293b]/60">
                        <td className="py-1.5"><Badge tone={r.subject_type === 'role' ? 'teal' : 'slate'}>{r.subject_type}</Badge> <span className="text-slate-200 ml-1">{r.subject}</span></td>
                        {['can_wake', 'can_kill', 'can_remove'].map((k) => (
                          <td key={k} className="text-center"><input type="checkbox" disabled={!isAdmin} checked={r[k]} onChange={(e) => setRule(i, { [k]: e.target.checked })} className="accent-teal-500" /></td>
                        ))}
                        <td className="text-right">{isAdmin && <Btn onClick={() => setRules(rules.filter((_, j) => j !== i))}>Remove</Btn>}</td>
                      </tr>
                    ))}
                    {rules.length === 0 && <tr><td colSpan={5} className="py-3 text-slate-500">Not shared with anyone yet.</td></tr>}
                  </tbody>
                </table>
                {isAdmin && (
                  <div className="flex flex-wrap gap-2 mt-3 pt-3 border-t border-[#1e293b]">
                    <select id="addsubject" className={`${inputCls} !w-auto`} defaultValue="">
                      <option value="" disabled>Add a person or role...</option>
                      <optgroup label="Roles">{roles.map((r) => <option key={r} value={`role|${r}`}>{r}</option>)}</optgroup>
                      <optgroup label="People">{users.map((u) => <option key={u.id} value={`user|${u.email}`}>{u.email}</option>)}</optgroup>
                    </select>
                    <Btn onClick={() => {
                      const el = document.getElementById('addsubject');
                      if (!el.value) return;
                      const [subject_type, subject] = el.value.split('|');
                      if (!rules.some((r) => r.subject_type === subject_type && r.subject.toLowerCase() === subject.toLowerCase())) {
                        setRules([...rules, { subject_type, subject, can_wake: true, can_kill: true, can_remove: true }]);
                      }
                      el.value = '';
                    }}>Add</Btn>
                  </div>
                )}
              </Card>
            </>
          )}

          <Card title="Check what a person can see">
            <div className="flex gap-2">
              <select value={previewUser} onChange={(e) => setPreviewUser(e.target.value)} className={inputCls}>
                <option value="">Choose a person...</option>
                {users.map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </select>
              <Btn disabled={!previewUser} onClick={async () => { try { setPreview(await api.get(`/admin/users/${previewUser}/machine-access`)); } catch (e) { toast(errText(e)); } }}>Check</Btn>
            </div>
            {preview && (
              <div className="mt-3 text-xs">
                <div className="text-slate-300 mb-2">{preview.restricted ? 'Restricted to the machines below.' : 'Not restricted: sees every machine.'}</div>
                {preview.restricted && (
                  <table className="w-full"><tbody>
                    {preview.machines.map((m) => (
                      <tr key={m.id} className="border-t border-[#1e293b]/60"><td className="py-1 text-slate-200">{m.hostname}</td>
                        {['wake', 'kill', 'remove'].map((k) => <td key={k} className={m[k] ? 'text-emerald-400' : 'text-slate-600'}>{m[k] ? k : `no ${k}`}</td>)}</tr>
                    ))}
                    {preview.machines.length === 0 && <tr><td className="text-amber-300 py-1">No machines: this person sees nothing.</td></tr>}
                  </tbody></table>
                )}
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}
