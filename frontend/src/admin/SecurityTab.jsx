import React from 'react';
import { Monitor, Lock, KeyRound } from 'lucide-react';
import { Card, Badge, Btn, ConfirmBtn, Notice, fmt, ago, browserName, useLoad } from './ui';
import { errText } from './api';
import SettingsForm from './SettingsForm';
import TwoFactorPanel from './TwoFactorPanel';

export default function SecurityTab({ api, isAdmin, toast }) {
  const [sessions, reloadSessions] = useLoad(() => api.get('/admin/sessions'), [], 20000);
  const [settings, reloadSettings] = useLoad(() => api.get('/admin/settings'), []);

  const revoke = async (s) => {
    try { await api.post(`/admin/sessions/${s.id}/revoke`); toast('Session ended.'); reloadSessions(); } catch (e) { toast(errText(e)); }
  };

  return (
    <div className="space-y-4">
      <Card title="Active sessions" icon={<Monitor className="w-4 h-4 text-teal-400" />}
        right={<Btn onClick={reloadSessions}>Refresh</Btn>}>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left text-slate-300">
            <thead className="text-[11px] text-slate-400 uppercase border-b border-[#1e293b]">
              <tr><th className="py-2 pr-3">Person</th><th className="pr-3">Device</th><th className="pr-3">Address</th><th className="pr-3">Signed in</th><th className="pr-3">Last active</th><th /></tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {(sessions || []).map((s) => (
                <tr key={s.id}>
                  <td className="py-2 pr-3"><div className="text-white">{s.email}</div><div className="text-slate-500">{s.role}</div></td>
                  <td className="pr-3" title={s.user_agent}>{browserName(s.user_agent)}</td>
                  <td className="pr-3 font-mono">{s.ip}</td>
                  <td className="pr-3">{fmt(s.created_at)}</td>
                  <td className="pr-3">{ago(s.last_seen)}</td>
                  <td className="text-right">{s.current ? <Badge tone="teal">this browser</Badge> : <ConfirmBtn label="End session" confirmLabel="Sure?" onConfirm={() => revoke(s)} />}</td>
                </tr>
              ))}
              {sessions && sessions.length === 0 && <tr><td colSpan={6} className="py-4 text-slate-500">No active sessions.</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="text-[11px] text-slate-500 mt-3">Ending a session signs that browser out at once. To sign a person out everywhere use Users &rarr; Sign out.</p>
      </Card>

      <div className="grid md:grid-cols-2 gap-4">
        <Card title="Sign-in security policy" icon={<Lock className="w-4 h-4 text-teal-400" />}>
          {!isAdmin && <div className="mb-3"><Notice>Only an administrator can change these.</Notice></div>}
          {settings ? <SettingsForm api={api} group="security" data={settings} reload={reloadSettings} toast={toast} canEdit={isAdmin} />
            : <div className="text-xs text-slate-400">Loading...</div>}
        </Card>
        <Card title="Your two-factor sign-in" icon={<KeyRound className="w-4 h-4 text-teal-400" />}>
          <TwoFactorPanel api={api} toast={toast} onChanged={reloadSettings} />
        </Card>
      </div>
    </div>
  );
}
