import React, { useEffect, useMemo, useState } from 'react';
import { Shield } from 'lucide-react';
import { makeApi, errText } from './api';
import { useLoad, Notice } from './ui';
import OverviewTab from './OverviewTab';
import UsersTab from './UsersTab';
import RolesTab from './RolesTab';
import GroupsTab from './GroupsTab';
import SecurityTab from './SecurityTab';
import AuditTab from './AuditTab';
import SystemTab from './SystemTab';
import TwoFactorPanel from './TwoFactorPanel';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'users', label: 'Users' },
  { id: 'roles', label: 'Roles & Permissions' },
  { id: 'groups', label: 'Machine Access' },
  { id: 'security', label: 'Sessions & Security' },
  { id: 'audit', label: 'Audit & Alerts', needs: 'admin.audit_view' },
  { id: 'system', label: 'System Settings' },
];

export default function AdminConsole({ token, API_BASE, currentUser, hasPerm, showToast, users, onCreateUser, onEditUser, refreshUsers, onRolesChanged }) {
  const [tab, setTab] = useState(() => { try { return localStorage.getItem('admin_tab') || 'overview'; } catch { return 'overview'; } });
  const api = useMemo(() => makeApi(API_BASE, token), [API_BASE, token]);
  const isAdmin = currentUser?.role === 'ADMIN';
  const tabs = TABS.filter((t) => !t.needs || hasPerm(t.needs));
  const active = tabs.some((t) => t.id === tab) ? tab : 'overview';
  useEffect(() => { try { localStorage.setItem('admin_tab', active); } catch { /* storage may be blocked */ } }, [active]);

  const [roleData, reloadRoles, , ] = useLoad(() => api.get('/admin/roles'), []);
  const roleNames = (roleData?.roles || []).map((r) => r.name);
  // A probe that tells us if the server wants two-factor set up before the console can be used.
  const [, , probeError] = useLoad(() => api.get('/admin/overview'), []);
  const needs2fa = probeError?.response?.status === 403 && /two-factor/i.test(errText(probeError, ''));

  if (needs2fa) {
    return (
      <main className="p-6 flex-1 max-w-3xl mx-auto w-full space-y-4">
        <Notice tone="red">The administrator policy requires two-factor sign-in. Set it up below, then sign in again to open the console.</Notice>
        <div className="bg-[#131d31] border border-[#1e293b] rounded-2xl p-5"><TwoFactorPanel api={api} toast={showToast} /></div>
      </main>
    );
  }

  return (
    <main className="p-6 flex-1 space-y-5 max-w-7xl mx-auto w-full mb-16">
      <div className="bg-[#131d31] p-5 rounded-2xl border border-[#1e293b]">
        <h2 className="text-lg font-bold text-white flex items-center gap-2"><Shield className="w-5 h-5 text-teal-400" /> Administration Console</h2>
        <p className="text-xs text-slate-400 mt-0.5">Users, roles, machine access, sessions, security policy, audit trail and system settings.</p>
        <div className="flex flex-wrap gap-1 mt-4 border-b border-[#1e293b]">
          {tabs.map((t) => (
            <button key={t.id} onClick={() => setTab(t.id)}
              className={`px-3 py-2 text-xs font-medium rounded-t-lg -mb-px border-b-2 transition ${active === t.id ? 'text-white border-teal-500 bg-[#0f172a]' : 'text-slate-400 border-transparent hover:text-white'}`}>
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {active === 'overview' && <OverviewTab api={api} hasPerm={hasPerm} go={setTab} />}
      {active === 'users' && <UsersTab api={api} users={users} roles={roleNames} currentUser={currentUser} onCreate={onCreateUser} onEdit={onEditUser} refresh={refreshUsers} toast={showToast} />}
      {active === 'roles' && <RolesTab api={api} isAdmin={isAdmin} toast={showToast} onChanged={() => { reloadRoles(); onRolesChanged?.(); refreshUsers(); }} />}
      {active === 'groups' && <GroupsTab api={api} isAdmin={isAdmin} users={users} roles={roleNames} toast={showToast} />}
      {active === 'security' && <SecurityTab api={api} isAdmin={isAdmin} toast={showToast} />}
      {active === 'audit' && <AuditTab api={api} toast={showToast} />}
      {active === 'system' && <SystemTab api={api} isAdmin={isAdmin} toast={showToast} />}
    </main>
  );
}
