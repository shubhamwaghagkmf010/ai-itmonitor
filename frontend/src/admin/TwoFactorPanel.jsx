import React, { useState } from 'react';
import { Badge, Btn, Notice, inputCls, useLoad } from './ui';
import { errText } from './api';

// Turn two-factor sign-in on or off for your own account.
export default function TwoFactorPanel({ api, toast, onChanged }) {
  const [me, reload] = useLoad(() => api.get('/auth/me'), []);
  const [step, setStep] = useState('idle');           // idle | password | code | codes | disabling
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState(null);
  const [recovery, setRecovery] = useState([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  if (!me) return <div className="text-xs text-slate-400">Loading...</div>;

  const go = async (fn) => {
    setBusy(true); setErr('');
    try { await fn(); } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  const done = () => { setStep('idle'); setPassword(''); setCode(''); setSetup(null); reload(); onChanged?.(); };

  return (
    <div className="space-y-3 text-xs">
      <div className="flex items-center gap-3">
        <span className="text-slate-200">Two-factor sign-in (authenticator app)</span>
        {me.totp_enabled ? <Badge tone="green">ON</Badge> : <Badge tone="slate">OFF</Badge>}
      </div>
      {err && <Notice tone="red">{err}</Notice>}

      {step === 'idle' && !me.totp_enabled && <Btn tone="teal" onClick={() => setStep('password')}>Set up two-factor</Btn>}
      {step === 'idle' && me.totp_enabled && <Btn tone="red" onClick={() => setStep('disabling')}>Turn off</Btn>}

      {step === 'password' && (
        <form className="space-y-2 max-w-sm" onSubmit={(e) => { e.preventDefault(); go(async () => { setSetup(await api.post('/auth/2fa/setup', { password })); setPassword(''); setStep('code'); }); }}>
          <p className="text-slate-400">Confirm your password to start.</p>
          <input type="password" required autoFocus value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Your password" className={inputCls} />
          <div className="flex gap-2"><Btn tone="teal" type="submit" disabled={busy}>Continue</Btn><Btn onClick={done}>Cancel</Btn></div>
        </form>
      )}

      {step === 'code' && setup && (
        <form className="space-y-2 max-w-md" onSubmit={(e) => { e.preventDefault(); go(async () => { const r = await api.post('/auth/2fa/enable', { code }); setRecovery(r.recovery_codes); setStep('codes'); }); }}>
          <p className="text-slate-300">In your authenticator app (Google Authenticator, Microsoft Authenticator, Authy...) add an account with this key:</p>
          <div className="font-mono text-sm bg-[#0f172a] border border-[#334155] rounded p-2 tracking-widest break-all select-all">{setup.secret}</div>
          <p className="text-slate-500">Type of key: time-based. Or open this link on the phone: <span className="break-all select-all text-slate-400">{setup.otpauth_uri}</span></p>
          <input inputMode="numeric" autoComplete="one-time-code" required maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} placeholder="6-digit code from the app" className={inputCls} />
          <div className="flex gap-2"><Btn tone="teal" type="submit" disabled={busy}>Turn on</Btn><Btn onClick={done}>Cancel</Btn></div>
        </form>
      )}

      {step === 'codes' && (
        <div className="space-y-2 max-w-md">
          <Notice>Save these recovery codes somewhere safe. Each works once if you lose your phone. They are shown only now.</Notice>
          <div className="grid grid-cols-2 gap-1 font-mono text-sm bg-[#0f172a] border border-[#334155] rounded p-3 select-all">
            {recovery.map((c) => <span key={c}>{c}</span>)}
          </div>
          <Btn tone="teal" onClick={() => { toast('Two-factor sign-in is on.'); done(); }}>I have saved them</Btn>
        </div>
      )}

      {step === 'disabling' && (
        <form className="space-y-2 max-w-sm" onSubmit={(e) => { e.preventDefault(); go(async () => { await api.post('/auth/2fa/disable', { password, code }); toast('Two-factor sign-in is off.'); done(); }); }}>
          <input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Your password" className={inputCls} />
          <input required value={code} onChange={(e) => setCode(e.target.value)} placeholder="Code from the app, or a recovery code" className={inputCls} />
          <div className="flex gap-2"><Btn tone="red" type="submit" disabled={busy}>Turn off</Btn><Btn onClick={done}>Cancel</Btn></div>
        </form>
      )}
    </div>
  );
}
