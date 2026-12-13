import React from 'react';
import { Activity, AlertTriangle, ShieldCheck, Server, Users, HardDrive } from 'lucide-react';
import { Card, Stat, Badge, Notice, useLoad, ago } from './ui';
import { errText } from './api';

const SEV = { high: 'red', medium: 'amber', low: 'slate' };

export default function OverviewTab({ api, hasPerm, go }) {
  const [o, , err] = useLoad(() => api.get('/admin/overview'), [], 30000);
  const [alerts] = useLoad(() => (hasPerm('admin.audit_view') ? api.get('/admin/alerts', { hours: 24 }) : { alerts: [] }), [], 30000);
  if (err && !o) return <Notice tone="red">{errText(err, 'Could not load the overview.')}</Notice>;
  if (!o) return <div className="text-xs text-slate-400">Loading...</div>;
  const { users, sessions, security, fleet, system } = o;
  const open = (tab) => () => go(tab);
  const list = alerts?.alerts || [];
  const backup = system.backup;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Stat label="Active users" value={`${users.active} / ${users.total}`} sub={`${users.disabled} disabled`} />
        <Stat label="Locked out now" value={users.locked} tone={users.locked ? 'amber' : 'slate'} sub={`${users.must_change_password} must change password`} />
        <Stat label="Signed in now" value={sessions.active} sub={`${sessions.people} people`} />
        <Stat label="Failed sign-ins (24 h)" value={security.failed_logins_24h} tone={security.failed_logins_24h > 20 ? 'red' : 'slate'}
          sub={`${security.refused_24h} refused actions`} />
        <Stat label="Machines online" value={`${fleet.online} / ${fleet.machines}`} tone={fleet.offline ? 'amber' : 'green'} sub={`${fleet.offline} offline`} />
        <Stat label="Outdated agents" value={fleet.outdated_agents} tone={fleet.outdated_agents ? 'amber' : 'slate'}
          sub={system.agent_min_version ? `below ${system.agent_min_version}` : 'no minimum set'} />
        <Stat label="Two-factor" value={`${users.with_2fa} / ${users.total}`} tone={users.admins_without_2fa ? 'amber' : 'green'}
          sub={users.admins_without_2fa ? `${users.admins_without_2fa} admin(s) without it` : 'all admins covered'} />
        <Stat label="Removals pending" value={fleet.removal_pending} sub="waiting for the agent" />
      </div>

      <div className="grid md:grid-cols-3 gap-4">
        <Card title="Alerts (last 24 h)" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />} className="md:col-span-2"
          right={<button onClick={open('audit')} className="text-xs text-teal-400 hover:underline">Open audit & alerts</button>}>
          {list.length === 0 ? (
            <div className="text-xs text-emerald-400 flex items-center gap-2"><ShieldCheck className="w-4 h-4" /> Nothing suspicious in the last 24 hours.</div>
          ) : (
            <ul className="space-y-2">
              {list.slice(0, 6).map((a, i) => (
                <li key={i} className="flex items-start gap-3 text-xs">
                  <Badge tone={SEV[a.severity]}>{a.severity.toUpperCase()}</Badge>
                  <div><div className="text-white">{a.title}</div><div className="text-slate-400">{a.detail}</div></div>
                  <span className="ml-auto text-slate-500 whitespace-nowrap">{ago(a.last_seen)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="System" icon={<Activity className="w-4 h-4 text-teal-400" />}>
          <dl className="text-xs space-y-2">
            <div className="flex justify-between"><dt className="text-slate-400">Telemetry kept for</dt><dd className="text-white">{system.retention_days} days</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">Newest agent</dt><dd className="text-white">v{system.agent_latest_version}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">Agent self-update</dt><dd className="text-white">{system.agent_auto_update ? 'On' : 'Off'}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">AI assistant</dt><dd className="text-white">{system.ai_enabled ? 'On' : 'Off'}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400"><HardDrive className="w-3 h-3 inline mr-1" />Last backup</dt>
              <dd className={`text-right ${backup.found ? (backup.age_hours > 48 ? 'text-amber-300' : 'text-emerald-400') : 'text-slate-400'}`}>
                {!backup.configured ? 'not set up' : backup.found ? `${backup.age_hours} h ago (${backup.size_mb} MB)` : 'none found'}
              </dd></div>
          </dl>
          {!backup.configured && <p className="text-[11px] text-slate-500 mt-3">Set BACKUP_DIR in backend/.env to show backup age here.</p>}
        </Card>
      </div>

      <Card title="Agent versions in the fleet" icon={<Server className="w-4 h-4 text-teal-400" />}>
        <div className="flex flex-wrap gap-2">
          {fleet.agent_versions.length === 0 && <span className="text-xs text-slate-400">No machines yet.</span>}
          {fleet.agent_versions.map((v) => (
            <span key={v.version} className="text-xs bg-[#0f172a] border border-[#1e293b] rounded-lg px-3 py-1.5 text-slate-200">
              <Users className="w-3 h-3 inline mr-1 text-slate-500" />v{v.version} <b className="text-white ml-1">{v.count}</b>
            </span>
          ))}
        </div>
      </Card>
    </div>
  );
}
