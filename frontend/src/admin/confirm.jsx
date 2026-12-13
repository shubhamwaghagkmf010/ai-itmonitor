import React, { useEffect, useState } from 'react';
import axios from 'axios';
import { ShieldAlert } from 'lucide-react';
import { inputCls, Btn } from './ui';

// When the server asks for a password and a reason before a dangerous action (HTTP 428, or 403 after a wrong
// password), ask the person in a dialog and send the original request again with what they typed.
let ask = null;

axios.interceptors.response.use(
  (r) => r,
  async (error) => {
    const res = error.response;
    const d = res?.data?.detail;
    const code = d && typeof d === 'object' ? d.code : null;
    const cfg = error.config;
    if (!cfg || !ask || (code !== 'confirmation_required' && code !== 'confirmation_failed')) throw error;
    const tries = (cfg.__confirmTries || 0) + 1;
    if (tries > 4) {
      if (d && d.message) error.response.data = { detail: d.message };
      throw error;
    }
    const answer = await ask(code === 'confirmation_failed' ? d.message : '', cfg);
    if (!answer) {
      error.response.data = { detail: 'Cancelled: the action was not confirmed.' };
      throw error;
    }
    cfg.__confirmTries = tries;
    cfg.headers = cfg.headers || {};
    cfg.headers['X-Confirm-Password'] = answer.password;
    cfg.headers['X-Action-Reason'] = answer.reason;
    return axios.request(cfg);
  },
);

function describe(cfg) {
  const url = (cfg?.url || '').replace(/^.*\/agents\//, '');
  const m = (cfg?.method || '').toLowerCase();
  if (m === 'delete') return 'remove this machine';
  if (url.includes('kill-process')) return 'kill this process';
  if (url.includes('remote-action')) return 'run this remote action';
  return 'do this';
}

export function ConfirmHost() {
  const [req, setReq] = useState(null);
  const [password, setPassword] = useState('');
  const [reason, setReason] = useState('');

  useEffect(() => {
    ask = (problem, cfg) => new Promise((resolve) => {
      setPassword('');
      setReq({ problem, cfg, resolve });
    });
    return () => { ask = null; };
  }, []);

  if (!req) return null;
  const finish = (value) => { req.resolve(value); setReq(null); };
  return (
    <div className="fixed inset-0 bg-black/80 z-[60] flex items-center justify-center p-4">
      <form
        onSubmit={(e) => { e.preventDefault(); finish({ password, reason: reason.trim() }); }}
        className="bg-[#1e293b] border border-amber-700/60 rounded-2xl p-6 max-w-md w-full space-y-3 shadow-2xl"
      >
        <h3 className="text-white font-bold flex items-center gap-2"><ShieldAlert className="w-5 h-5 text-amber-400" /> Confirm to {describe(req.cfg)}</h3>
        <p className="text-xs text-slate-400">Enter your own password and a short reason. The reason is saved in the audit log.</p>
        {req.problem && <div className="text-xs text-red-300 bg-red-950/60 border border-red-500/40 rounded p-2">{req.problem}</div>}
        <input type="password" autoFocus required placeholder="Your password" value={password} onChange={(e) => setPassword(e.target.value)} className={inputCls} />
        <input type="text" required minLength={3} maxLength={200} placeholder="Reason (for example: PC retired)" value={reason} onChange={(e) => setReason(e.target.value)} className={inputCls} />
        <div className="flex justify-end gap-2 pt-1">
          <Btn onClick={() => finish(null)}>Cancel</Btn>
          <button type="submit" className="text-xs px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white">Confirm</button>
        </div>
      </form>
    </div>
  );
}
