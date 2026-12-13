import React, { useEffect, useState } from 'react';
import { Btn, Toggle, inputCls } from './ui';
import { errText } from './api';

// Renders every setting of one group from the server's description, and saves only what changed.
export default function SettingsForm({ api, group, data, reload, toast, canEdit, skip = [] }) {
  const [draft, setDraft] = useState({});
  const [busy, setBusy] = useState(false);
  useEffect(() => { setDraft({}); }, [data]);
  const specs = data.spec.filter((s) => s.group === group && !skip.includes(s.key));
  const value = (k) => (k in draft ? draft[k] : data.values[k]);
  const changed = Object.keys(draft).filter((k) => JSON.stringify(draft[k]) !== JSON.stringify(data.values[k]));

  const save = async () => {
    setBusy(true);
    try {
      const body = {};
      changed.forEach((k) => { body[k] = draft[k]; });
      await api.put('/admin/settings', body);
      toast('Settings saved.');
      reload();
    } catch (e) { toast(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-3">
      {specs.map((s) => (
        <div key={s.key} className="flex items-center justify-between gap-4 py-2 border-b border-[#1e293b]/60 text-xs">
          <div className="text-slate-200">{s.label}{s.type === 'int' && <span className="text-slate-500"> ({s.min}&ndash;{s.max})</span>}</div>
          <div className="w-48 shrink-0 flex justify-end">
            {s.type === 'bool' && <Toggle disabled={!canEdit} checked={!!value(s.key)} onChange={(v) => setDraft({ ...draft, [s.key]: v })} />}
            {s.type === 'int' && (
              <input type="number" disabled={!canEdit} min={s.min} max={s.max} value={value(s.key)} className={inputCls}
                onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value === '' ? '' : parseInt(e.target.value, 10) })} />
            )}
            {s.type === 'version' && (
              <input type="text" disabled={!canEdit} value={value(s.key)} placeholder="1.2.3" className={inputCls}
                onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })} />
            )}
            {s.type === 'iplist' && (
              <textarea disabled={!canEdit} rows={3} value={(value(s.key) || []).join('\n')} placeholder={'10.0.0.0/24\n192.168.1.5'} className={inputCls}
                onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value.split('\n').map((x) => x.trim()).filter(Boolean) })} />
            )}
          </div>
        </div>
      ))}
      {canEdit && (
        <div className="flex items-center gap-3 pt-1">
          <Btn tone="teal" small={false} disabled={busy || changed.length === 0} onClick={save}>Save {changed.length ? `(${changed.length})` : ''}</Btn>
          {changed.length > 0 && <Btn onClick={() => setDraft({})}>Discard</Btn>}
        </div>
      )}
    </div>
  );
}
