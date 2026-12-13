import React, { useState } from 'react';
import { Settings, Database } from 'lucide-react';
import { Card, Notice, ConfirmBtn, useLoad } from './ui';
import { errText } from './api';
import SettingsForm from './SettingsForm';

export default function SystemTab({ api, isAdmin, toast }) {
  const [settings, reload] = useLoad(() => api.get('/admin/settings'), []);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);

  const runCleanup = async () => {
    setBusy(true);
    try { setResult(await api.post('/admin/retention/run')); toast('Cleanup finished.'); } catch (e) { toast(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-4">
      {!isAdmin && <Notice>Only an administrator can change these.</Notice>}
      <div className="grid md:grid-cols-2 gap-4">
        <Card title="System settings" icon={<Settings className="w-4 h-4 text-teal-400" />}>
          {settings ? <SettingsForm api={api} group="system" data={settings} reload={reload} toast={toast} canEdit={isAdmin} />
            : <div className="text-xs text-slate-400">Loading...</div>}
        </Card>
        <Card title="Data cleanup" icon={<Database className="w-4 h-4 text-teal-400" />}>
          <p className="text-xs text-slate-400 mb-3">Telemetry, process snapshots, logs and finished commands older than the retention period are removed automatically once a day.
            The audit log is never removed. You can run the cleanup now.</p>
          <ConfirmBtn tone="amber" label="Run cleanup now" confirmLabel="Delete old data now?" disabled={!isAdmin || busy} onConfirm={runCleanup} />
          {result && (
            <div className="mt-3 text-xs text-slate-300">
              {result.skipped ? 'Retention is switched off.' : (
                <>Keeping {result.retention_days} days. Removed: {Object.entries(result.deleted || {}).map(([t, n]) => `${t} ${n}`).join(', ')}.</>
              )}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
