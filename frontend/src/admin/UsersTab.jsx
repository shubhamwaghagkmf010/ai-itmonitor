import React, { useMemo, useState } from 'react';
import { UserPlus, Search } from 'lucide-react';
import { Card, Badge, Btn, ConfirmBtn, Notice, fmt, inputCls } from './ui';
import { errText } from './api';

export default function UsersTab({ api, users, roles, currentUser, onCreate, onEdit, refresh, toast }) {
  const [q, setQ] = useState('');
  const [role, setRole] = useState('ALL');
  const [state, setState] = useState('ALL');
  const [picked, setPicked] = useState(new Set());
  const [busy, setBusy] = useState(false);

  const shown = useMemo(() => users.filter((u) => {
    const text = `${u.email} ${u.full_name}`.toLowerCase();
    if (q && !text.includes(q.toLowerCase())) return false;
    if (role !== 'ALL' && u.role !== role) return false;
    if (state === 'ACTIVE' && !(u.is_active && !u.locked)) return false;
    if (state === 'DISABLED' && u.is_active) return false;
    if (state === 'LOCKED' && !u.locked) return false;
    if (state === 'NO2FA' && u.totp_enabled) return false;
    return true;
  }), [users, q, role, state]);

  const run = async (fn, okMsg) => {
    setBusy(true);
    try { await fn(); toast(okMsg); await refresh(); } catch (e) { toast(errText(e)); } finally { setBusy(false); }
  };
  const one = (u, action) => {
    if (action === 'disable') return run(() => api.patch(`/admin/users/${u.id}`, { is_active: false }), `${u.email} disabled and signed out.`);
    if (action === 'enable') return run(() => api.patch(`/admin/users/${u.id}`, { is_active: true }), `${u.email} enabled.`);
    if (action === 'unlock') return run(() => api.post(`/admin/users/${u.id}/unlock`), `${u.email} unlocked.`);
    if (action === 'logout') return run(() => api.post(`/admin/users/${u.id}/force-logout`), `${u.email} signed out everywhere.`);
    if (action === 'reset2fa') return run(() => api.post(`/admin/users/${u.id}/reset-2fa`), `Two-factor reset for ${u.email}.`);
    if (action === 'delete') return run(() => api.del(`/admin/users/${u.id}`), `${u.email} deleted.`);
    return null;
  };
  const bulk = (action, label) => run(async () => {
    await api.post('/admin/users/bulk', { ids: [...picked], action });
    setPicked(new Set());
  }, `${label}: ${picked.size} user(s).`);

  const toggle = (id) => setPicked((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const allShown = shown.length > 0 && shown.every((u) => picked.has(u.id));

  return (
    <div className="space-y-4">
      <Card title={`Users (${shown.length}${shown.length !== users.length ? ` of ${users.length}` : ''})`}
        right={<button onClick={onCreate} className="bg-teal-600 hover:bg-teal-500 text-white px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5"><UserPlus className="w-4 h-4" /> New user</button>}>
        <div className="flex flex-wrap gap-2 mb-3">
          <div className="relative flex-1 min-w-[12rem]">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name or email" className={`${inputCls} pl-8`} />
          </div>
          <select value={role} onChange={(e) => setRole(e.target.value)} className={`${inputCls} !w-auto`}>
            <option value="ALL">All roles</option>
            {roles.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <select value={state} onChange={(e) => setState(e.target.value)} className={`${inputCls} !w-auto`}>
            <option value="ALL">Any status</option><option value="ACTIVE">Active</option><option value="DISABLED">Disabled</option>
            <option value="LOCKED">Locked</option><option value="NO2FA">No two-factor</option>
          </select>
        </div>

        {picked.size > 0 && (
          <div className="flex flex-wrap items-center gap-2 mb-3 p-2 rounded-lg bg-[#0f172a] border border-teal-900">
            <span className="text-xs text-teal-300 mr-2">{picked.size} selected</span>
            <Btn disabled={busy} onClick={() => bulk('enable', 'Enabled')} tone="green">Enable</Btn>
            <ConfirmBtn disabled={busy} label="Disable" onConfirm={() => bulk('disable', 'Disabled')} tone="amber" />
            <Btn disabled={busy} onClick={() => bulk('unlock', 'Unlocked')}>Unlock</Btn>
            <Btn disabled={busy} onClick={() => bulk('force_logout', 'Signed out')}>Sign out</Btn>
            <ConfirmBtn disabled={busy} label="Delete" onConfirm={() => bulk('delete', 'Deleted')} />
            <Btn onClick={() => setPicked(new Set())} className="ml-auto">Clear</Btn>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="text-[11px] text-slate-400 uppercase border-b border-[#1e293b]">
              <tr>
                <th className="py-2 pr-2 w-6"><input type="checkbox" checked={allShown} onChange={() => setPicked(allShown ? new Set() : new Set(shown.map((u) => u.id)))} /></th>
                <th className="py-2 pr-3">User</th><th className="py-2 pr-3">Role</th><th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">2FA</th><th className="py-2 pr-3">Last sign-in</th><th className="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {shown.map((u) => {
                const me = u.id === currentUser?.id;
                return (
                  <tr key={u.id} className="hover:bg-[#1e293b]/40">
                    <td className="py-2.5 pr-2"><input type="checkbox" checked={picked.has(u.id)} disabled={me} onChange={() => toggle(u.id)} /></td>
                    <td className="py-2.5 pr-3"><div className="text-white font-medium">{u.full_name || 'System user'}{me && <span className="text-teal-400 ml-1">(you)</span>}</div>
                      <div className="font-mono text-slate-400">{u.email}</div></td>
                    <td className="py-2.5 pr-3"><Badge tone="teal">{u.role}</Badge></td>
                    <td className="py-2.5 pr-3 space-x-1">
                      <Badge tone={u.is_active ? 'green' : 'red'}>{u.is_active ? 'ACTIVE' : 'DISABLED'}</Badge>
                      {u.locked && <Badge tone="amber">LOCKED</Badge>}
                      {u.must_change_password && <Badge tone="slate">NEW PASSWORD</Badge>}
                    </td>
                    <td className="py-2.5 pr-3">{u.totp_enabled ? <Badge tone="green">ON</Badge> : <span className="text-slate-500">off</span>}</td>
                    <td className="py-2.5 pr-3 text-slate-400">{u.last_login ? fmt(u.last_login) : 'Never'}</td>
                    <td className="py-2.5 text-right whitespace-nowrap space-x-1">
                      <Btn onClick={() => onEdit(u)}>Edit</Btn>
                      {u.locked && <Btn tone="amber" disabled={busy} onClick={() => one(u, 'unlock')}>Unlock</Btn>}
                      {!me && (u.is_active
                        ? <ConfirmBtn label="Disable" tone="amber" disabled={busy} onConfirm={() => one(u, 'disable')} />
                        : <Btn tone="green" disabled={busy} onClick={() => one(u, 'enable')}>Enable</Btn>)}
                      <Btn disabled={busy} onClick={() => one(u, 'logout')}>Sign out</Btn>
                      {u.totp_enabled && <ConfirmBtn label="Reset 2FA" tone="slate" disabled={busy} onConfirm={() => one(u, 'reset2fa')} />}
                      {!me && <ConfirmBtn label="Delete" disabled={busy} onConfirm={() => one(u, 'delete')} />}
                    </td>
                  </tr>
                );
              })}
              {shown.length === 0 && <tr><td colSpan={7} className="py-6 text-center text-slate-500">No users match.</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
      <Notice tone="teal">The last active administrator cannot be disabled, demoted or deleted, and nobody can do those to their own account. "Edit" also resets a password.</Notice>
    </div>
  );
}
