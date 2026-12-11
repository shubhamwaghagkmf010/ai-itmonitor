import React, { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import { 
  Activity, Server, AlertTriangle, ShieldCheck, 
  Cpu, Terminal, CheckCircle2, Sparkles, X, Check, ArrowRight,
  Send, Bot, Search, Filter, Monitor, Trash2, Layers, AlertCircle,
  HardDrive, FileDown, Play, Power, CheckCircle, RefreshCw,
  User as UserIcon, Sliders, Eye, EyeOff, ShieldAlert, Clock,
  Users, UserPlus, Lock, Key, Shield, FileText, ToggleLeft, ToggleRight,
  Zap, Radio, WifiOff, Wifi, Code, Copy, CheckSquare, ChevronDown, ChevronUp
} from 'lucide-react';
import { 
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid 
} from 'recharts';

// Same-origin by default: nginx proxies /api/ to the backend on whichever
// address the page was loaded from (IP or, once configured, a real domain) -
// no code change is ever needed when the access URL changes.
const API_BASE = import.meta.env.VITE_API_URL || '/api/v1';

const WIDGET_LABELS = {
  kpiCards: "Top Summary KPI Cards",
  wolController: "Interactive Remote WOL Terminal Station",
  telemetryChart: "Real-Time Telemetry Line Chart",
  storageBreakdown: "Storage & System Drive Breakdown",
  remoteHub: "Remote Maintenance & Command Console",
  systemHealth: "System Health (Services / Containers / Sensors / GPU)",
  taskManager: "Live Process Task Manager",
  nodeInventory: "Infrastructure Node Inventory Table",
  incidentsTable: "Operational Incidents & AI RCA Diagnostic"
};

const SEV_STYLE = {
  CRITICAL: 'bg-red-950 text-red-300 border-red-700',
  HIGH: 'bg-orange-950 text-orange-300 border-orange-700',
  MEDIUM: 'bg-amber-950 text-amber-300 border-amber-800',
  LOW: 'bg-slate-800 text-slate-300 border-slate-600',
};

function inlineFmt(line) {
  const nodes = [];
  const re = /(\*\*([^*]+)\*\*|`([^`]+)`)/g;
  let last = 0, m, k = 0;
  while ((m = re.exec(line)) !== null) {
    if (m.index > last) nodes.push(line.slice(last, m.index));
    if (m[2] !== undefined) nodes.push(<strong key={k++} className="text-white">{m[2]}</strong>);
    else nodes.push(<code key={k++} className="bg-black/40 text-emerald-300 px-1 rounded font-mono">{m[3]}</code>);
    last = re.lastIndex;
  }
  if (last < line.length) nodes.push(line.slice(last));
  return nodes;
}

function ChatCodeBlock({ code }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(code); }
    catch (e) {
      const ta = document.createElement('textarea'); ta.value = code;
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } catch (err) {}
      document.body.removeChild(ta);
    }
    setCopied(true); setTimeout(() => setCopied(false), 1500);
  };
  return (
    <div className="relative bg-[#0b0f19] border border-[#1e293b] rounded-lg my-1.5">
      <button onClick={copy} className="absolute top-1.5 right-1.5 text-[10px] bg-[#1e293b] hover:bg-[#334155] text-slate-200 px-2 py-0.5 rounded">
        {copied ? 'Copied' : 'Copy'}
      </button>
      <pre className="p-3 pt-6 overflow-x-auto text-[11px] text-emerald-300 font-mono whitespace-pre-wrap break-words">{code}</pre>
    </div>
  );
}

function ChatMessage({ text }) {
  const parts = [];
  const re = /```[\w+-]*\n?([\s\S]*?)```/g;
  let last = 0, m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parts.push({ t: 'text', c: text.slice(last, m.index) });
    parts.push({ t: 'code', c: m[1].replace(/\n$/, '') });
    last = re.lastIndex;
  }
  if (last < text.length) parts.push({ t: 'text', c: text.slice(last) });
  return (
    <div className="space-y-1">
      {parts.map((p, i) => p.t === 'code'
        ? <ChatCodeBlock key={i} code={p.c} />
        : <div key={i} className="whitespace-pre-wrap break-words">{p.c.split('\n').map((ln, j) => (<div key={j}>{inlineFmt(ln)}</div>))}</div>)}
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem('token') || '');
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const saved = localStorage.getItem('user_profile');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [isLoggingIn, setIsLoggingIn] = useState(false);
  const [showPwModal, setShowPwModal] = useState(false);
  
  const [machines, setMachines] = useState([]);
  const [wolDevices, setWolDevices] = useState([]);
  const [selectedMachine, setSelectedMachine] = useState(null);
  const [metricsHistory, setMetricsHistory] = useState([]);
  const [liveProcesses, setLiveProcesses] = useState([]);
  const [extendedMetrics, setExtendedMetrics] = useState(null);
  const [appMonitor, setAppMonitor] = useState(null);
  const [appMonSearch, setAppMonSearch] = useState('');
  const [appMonState, setAppMonState] = useState('all');
  const [appAnalysis, setAppAnalysis] = useState(null);
  const [analyzingApp, setAnalyzingApp] = useState(false);
  const [diagnosis, setDiagnosis] = useState(null);
  const [diagnosing, setDiagnosing] = useState(false);
  const [pushingUpdate, setPushingUpdate] = useState(false);
  const [chartRange, setChartRange] = useState('live');
  const [historyData, setHistoryData] = useState([]);
  const [networkDevices, setNetworkDevices] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanSubnet, setScanSubnet] = useState('');
  const [scanMsg, setScanMsg] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('ALL');
  const [rangeFilter, setRangeFilter] = useState('ALL');
  const [savedRanges, setSavedRanges] = useState([]);
  const [newRangeName, setNewRangeName] = useState('');
  const [inventory, setInventory] = useState(null);
  const [invMachineId, setInvMachineId] = useState('');
  const [swFilter, setSwFilter] = useState('');
  const [softwareQuery, setSoftwareQuery] = useState('');
  const [softwareResults, setSoftwareResults] = useState([]);
  const [assets, setAssets] = useState([]);
  const [assetCoverage, setAssetCoverage] = useState(null);
  const [assetModal, setAssetModal] = useState(null);
  const [invAssetTab, setInvAssetTab] = useState('BOTH');
  const [assetAutoSync, setAssetAutoSync] = useState(() => { try { return localStorage.getItem('assetAutoSync') === '1'; } catch (e) { return false; } });
  const [unregFilter, setUnregFilter] = useState('ALL');
  const [storageDrives, setStorageDrives] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [error, setError] = useState('');
  const [notification, setNotification] = useState('');

  const [activeView, setActiveView] = useState('MONITORING');
  const [nodeSectionTab, setNodeSectionTab] = useState('ALL');
  const [isWolSectionOpen, setIsWolSectionOpen] = useState(false);

  // Interactive WOL Console States
  const [selectedWolTarget, setSelectedWolTarget] = useState(null);
  const [macInput, setMacInput] = useState("");
  const [serviceName, setServiceName] = useState("");
  const [svcShow, setSvcShow] = useState(10);
  const [ctnShow, setCtnShow] = useState(10);
  const [healthSearch, setHealthSearch] = useState("");
  const [wolGeneratedCmd, setWolGeneratedCmd] = useState('');
  const [wolConsoleLogs, setWolConsoleLogs] = useState([]);
  const [isExecutingWol, setIsExecutingWol] = useState(false);
  const [globalSearchQuery, setGlobalSearchQuery] = useState('');

  // Admin Console States
  const [usersList, setUsersList] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [isAdminUserModalOpen, setIsAdminUserModalOpen] = useState(false);
  const [editingUserId, setEditingUserId] = useState(null);
  const [userFormData, setUserFormData] = useState({
    email: '', full_name: '', password: '', role: 'OPERATOR',
    widget_permissions: {
      kpiCards: true, wolController: true, telemetryChart: true,
      storageBreakdown: true, remoteHub: true, taskManager: true, 
      nodeInventory: true, incidentsTable: true
    }
  });

  // Remote Shell Console Terminal State
  const [remoteCommand, setRemoteCommand] = useState('');
  const [isExecutingCmd, setIsExecutingCmd] = useState(false);
  const [consoleOutput, setConsoleOutput] = useState('');

  // Search & Filter States
  const [procSearch, setProcSearch] = useState('');
  const [procSortKey, setProcSortKey] = useState('cpu');
  const [procSortOrder, setProcSortOrder] = useState('desc');
  const [incidentStatusFilter, setIncidentStatusFilter] = useState('ALL');
  const [resolvingIncident, setResolvingIncident] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanReport, setScanReport] = useState(null);
  const [resolutionText, setResolutionText] = useState('');

  // Floating AI Chat State
  const [isChatOpen, setIsChatOpen] = useState(false);
  const [chatMessages, setChatMessages] = useState([
    { sender: 'bot', text: 'Hello! I am your AI SRE Assistant. Ask me anything regarding node metrics, hanging processes, incident root causes, or power maintenance.' }
  ]);
  const [inputMsg, setInputMsg] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const chatEndRef = useRef(null);

  const showToast = (msg) => {
    setNotification(msg);
    setTimeout(() => setNotification(''), 4500);
  };

  const hasPerm = (permName) => {
    if (!currentUser) return false;
    if (currentUser.role === 'ADMIN') return true;
    return currentUser.permissions?.includes(permName);
  };

  const isWidgetAllowed = (widgetKey) => {
    if (!currentUser) return true;
    if (currentUser.role === 'ADMIN') return true;
    return currentUser.widget_permissions?.[widgetKey] !== false;
  };

  const handleLogin = async (e) => {
    if (e) e.preventDefault();
    setError('');
    setIsLoggingIn(true);
    try {
      const params = new URLSearchParams();
      params.append('username', email.trim());
      params.append('password', password.trim());
      
      const res = await axios.post(`${API_BASE}/auth/login`, params, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });

      const newToken = res.data.access_token;
      const userProfile = res.data.user;

      if (newToken) {
        localStorage.setItem('token', newToken);
        localStorage.setItem('user_profile', JSON.stringify(userProfile));
        setToken(newToken);
        setCurrentUser(userProfile);
        setActiveView('MONITORING');
        showToast(`Welcome, ${userProfile.full_name || userProfile.email}!`);
        fetchData(newToken);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Authentication failed.');
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handlePasswordChanged = (newToken) => {
    // Changing the password ends the other sessions; this one continues on the token the server just issued.
    if (newToken) { try { localStorage.setItem('token', newToken); } catch (e) {} setToken(newToken); }
    const u = { ...(currentUser || {}), must_change_password: false };
    setCurrentUser(u);
    try { localStorage.setItem('user_profile', JSON.stringify(u)); } catch (e) {}
    showToast('Password updated. Other sessions were signed out.');
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    localStorage.removeItem('user_profile');
    setToken('');
    setCurrentUser(null);
  };

  const fetchData = async (activeToken = token) => {
    if (!activeToken) return;
    try {
      const [machRes, wolRes] = await Promise.all([
        axios.get(`${API_BASE}/agents/machines`, { headers: { Authorization: `Bearer ${activeToken}` } }),
        axios.get(`${API_BASE}/wol/devices`, { headers: { Authorization: `Bearer ${activeToken}` } }).catch(() => ({ data: [] }))
      ]);
      
      const fetchedMachines = machRes.data || [];
      const fetchedWol = wolRes.data || [];
      setMachines(fetchedMachines);
      setWolDevices(fetchedWol);
      
      // Never pick a node on the user's behalf: keep the one they chose (refreshed with the latest status),
      // or none until they choose.
      setSelectedMachine((prev) => (prev ? (fetchedMachines.find(m => m.id === prev.id) || null) : null));
      setSelectedWolTarget((prev) => (prev ? (fetchedWol.find(w => w.id === prev.id) || null) : null));
      
      fetchIncidents(activeToken);
    } catch (err) {
      if (err.response?.status === 401) handleLogout();
    }
  };

  useEffect(() => {
    if (selectedWolTarget) {
      const mac = selectedWolTarget.mac_address || "70:5A:0F:4C:47:D5";
      const bcast = selectedWolTarget.subnet_broadcast || "255.255.255.255";
      const cmd = `$mac="${mac}";$m=($mac -split '[:-]'|%{[Convert]::ToByte($_,16)});$p=[byte[]]((0..5|%{255})+(1..16|%{$m}));$c=New-Object Net.Sockets.UdpClient;$c.EnableBroadcast=$true;$c.Send($p,$p.Length,"${bcast}",9);$c.Close();Write-Host "WoL Magic Packet successfully sent to $mac via ${bcast}"`;
      setWolGeneratedCmd(cmd);
    }
  }, [selectedWolTarget]);

  const fetchIncidents = async (activeToken = token) => {
    if (!activeToken || !hasPerm('incidents.view')) return;
    try {
      const res = await axios.get(`${API_BASE}/incidents/`, { headers: { Authorization: `Bearer ${activeToken}` } });
      setIncidents(res.data || []);
    } catch (err) {
      console.error(err);
    }
  };

  const RANGE_HOURS = { '24h': 24, '7d': 168, '30d': 720 };

  const fetchHistory = async (machineId, hours, activeToken = token) => {
    if (!activeToken || !machineId) return;
    try {
      const res = await axios.get(`${API_BASE}/agents/machines/${machineId}/history?hours=${hours}`, { headers: { Authorization: `Bearer ${activeToken}` } });
      setHistoryData(res.data || []);
    } catch (e) { setHistoryData([]); }
  };

  const fetchNetworkDevices = async (activeToken = token) => {
    if (!activeToken) return;
    try {
      const res = await axios.get(`${API_BASE}/network/devices`, { headers: { Authorization: `Bearer ${activeToken}` } });
      setNetworkDevices(res.data || []);
    } catch (e) { setNetworkDevices([]); }
  };

  useEffect(() => {
    if (!token) return;
    axios.get(`${API_BASE}/network/subnet`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => { if (r.data && r.data.subnet) setScanSubnet((prev) => prev || r.data.subnet); })
      .catch(() => {});
  }, [token]);

  const runNetworkScan = async (targetOverride) => {
    const target = (targetOverride !== undefined ? targetOverride : scanSubnet) || null;
    setIsScanning(true);
    setScanMsg('Scanning the network — this can take a few seconds...');
    try {
      const res = await axios.post(`${API_BASE}/network/scan`, { subnet: target }, { headers: { Authorization: `Bearer ${token}` } });
      setScanMsg(`Found ${res.data.count} device(s) on ${res.data.subnet}.`);
      await fetchNetworkDevices();
    } catch (e) {
      setScanMsg('Scan failed: ' + (e.response?.data?.detail || e.message));
    } finally {
      setIsScanning(false);
    }
  };

  const fetchRanges = async (activeToken = token) => {
    if (!activeToken) return;
    try {
      const res = await axios.get(`${API_BASE}/network/ranges`, { headers: { Authorization: `Bearer ${activeToken}` } });
      setSavedRanges(res.data || []);
    } catch (e) { setSavedRanges([]); }
  };

  const saveRange = async () => {
    if (!newRangeName.trim() || !scanSubnet.trim()) { setScanMsg('Type a range in the box and a name, then click Save.'); return; }
    try {
      await axios.post(`${API_BASE}/network/ranges`, { name: newRangeName, target: scanSubnet }, { headers: { Authorization: `Bearer ${token}` } });
      setNewRangeName('');
      await fetchRanges();
      setScanMsg('Range saved.');
    } catch (e) { setScanMsg('Could not save range: ' + (e.response?.data?.detail || e.message)); }
  };

  const deleteRange = async (id) => {
    try { await axios.delete(`${API_BASE}/network/ranges/${id}`, { headers: { Authorization: `Bearer ${token}` } }); await fetchRanges(); } catch (e) {}
  };

  const scanRange = (target) => { setScanSubnet(target); runNetworkScan(target); };

  const exportCSV = async () => {
    try {
      const res = await axios.get(`${API_BASE}/network/devices/export`, { headers: { Authorization: `Bearer ${token}` }, responseType: 'blob' });
      const url = URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }));
      const a = document.createElement('a');
      a.href = url; a.download = 'asset-inventory.csv';
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } catch (e) { setScanMsg('Export failed: ' + (e.response?.data?.detail || e.message)); }
  };

  const fetchInventory = async (machineId) => {
    if (!machineId || !token) { setInventory(null); return; }
    try {
      const res = await axios.get(`${API_BASE}/agents/machines/${machineId}/inventory`, { headers: { Authorization: `Bearer ${token}` } });
      setInventory(res.data);
    } catch (e) { setInventory(null); }
  };

  const searchSoftware = async () => {
    if (!softwareQuery.trim()) { setSoftwareResults([]); return; }
    try {
      const res = await axios.get(`${API_BASE}/agents/software/search?q=${encodeURIComponent(softwareQuery)}`, { headers: { Authorization: `Bearer ${token}` } });
      setSoftwareResults(res.data || []);
    } catch (e) { setSoftwareResults([]); }
  };

  const authHdr = () => ({ headers: { Authorization: `Bearer ${token}` } });

  const deleteMachine = async (m, force = false) => {
    const msg = force
      ? `Force-remove "${m.hostname}" from the dashboard now?\n\nIts agent has not confirmed the uninstall. If the agent is still installed on that PC it will re-appear the next time it connects.`
      : `Remove node "${m.hostname}" (${m.agent_id})?\n\nThe agent on that PC will uninstall itself \u2014 right away if it is online, otherwise the next time it connects. The node disappears from the dashboard once the agent confirms.`;
    if (!window.confirm(msg)) return;
    try {
      const res = await axios.delete(`${API_BASE}/agents/machines/${m.id}?uninstall=${force ? 'false' : 'true'}`, authHdr());
      if (res.data && res.data.status === 'uninstall_requested') {
        setMachines((prev) => prev.map((x) => (x.id === m.id ? { ...x, removal_pending: true } : x)));
        showToast(res.data.online
          ? `[-] Uninstall sent to ${m.hostname}; it disappears once the agent confirms`
          : `[-] ${m.hostname} is offline; its agent will uninstall when it next connects`);
      } else {
        setMachines((prev) => prev.filter((x) => x.id !== m.id));
        setSelectedMachine((prev) => (prev && prev.id === m.id ? null : prev));
        showToast(res.data && res.data.agent_uninstall === 'unsupported'
          ? `[-] Node removed: ${m.hostname} (its agent is too old to uninstall itself and may re-appear)`
          : `[-] Node removed: ${m.hostname}`);
      }
      fetchData();
    } catch (e) {
      showToast(`[!] Could not remove node: ${e.response?.data?.detail || e.message}`);
    }
  };

  const fetchAssets = async () => {
    try { const r = await axios.get(`${API_BASE}/assets`, authHdr()); setAssets(r.data || []); } catch (e) { setAssets([]); }
  };
  const fetchCoverage = async () => {
    try { const r = await axios.get(`${API_BASE}/assets/coverage`, authHdr()); setAssetCoverage(r.data); } catch (e) { setAssetCoverage(null); }
  };
  const syncAssets = async () => {
    if (!hasPerm('assets.manage')) return;
    try { await axios.post(`${API_BASE}/assets/sync`, {}, authHdr()); await fetchAssets(); await fetchCoverage(); } catch (e) {}
  };
  const saveAsset = async () => {
    const body = { ...assetModal };
    const id = body.id; delete body.id; delete body.machine_id;
    try {
      if (id) await axios.patch(`${API_BASE}/assets/${id}`, body, authHdr());
      else await axios.post(`${API_BASE}/assets`, body, authHdr());
      setAssetModal(null); await fetchAssets(); await fetchCoverage();
    } catch (e) {}
  };
  const deleteAsset = async (id) => {
    try { await axios.delete(`${API_BASE}/assets/${id}`, authHdr()); await fetchAssets(); await fetchCoverage(); } catch (e) {}
  };

  useEffect(() => {
    if (!assetAutoSync || !token) return;
    const t = setInterval(() => { syncAssets(); }, 60000);
    return () => clearInterval(t);
  }, [assetAutoSync, token]);
  const exportAssets = async () => {
    try {
      const r = await axios.get(`${API_BASE}/assets/export`, { ...authHdr(), responseType: 'blob' });
      const url = URL.createObjectURL(new Blob([r.data], { type: 'text/csv' }));
      const a = document.createElement('a'); a.href = url; a.download = 'asset-register.csv';
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    } catch (e) {}
  };

  // A node whose agent has stopped reporting is OFFLINE: its last readings are history, not live data, so none
  // of it is shown (the same goes for "no node selected").
  const nodeOffline = !!selectedMachine && selectedMachine.status === 'OFFLINE';
  const nodeOfflineRef = useRef(false);
  nodeOfflineRef.current = nodeOffline;
  useEffect(() => {
    if (!selectedMachine || nodeOffline) {
      setMetricsHistory([]); setLiveProcesses([]); setExtendedMetrics(null); setAppMonitor(null);
      setStorageDrives([]); setHistoryData([]); setDiagnosis(null); setAppAnalysis(null);
    }
  }, [selectedMachine?.id, nodeOffline]);

  const fetchNodeDetails = async (machineId, activeToken = token) => {
    if (!activeToken || !machineId || nodeOfflineRef.current) return;
    try {
      const [metricsRes, procsRes] = await Promise.all([
        axios.get(`${API_BASE}/agents/machines/${machineId}/metrics`, { headers: { Authorization: `Bearer ${activeToken}` } }),
        axios.get(`${API_BASE}/agents/machines/${machineId}/processes`, { headers: { Authorization: `Bearer ${activeToken}` } })
      ]);
      if (nodeOfflineRef.current) return;  // the node went offline while this request was in flight
      const rawMetrics = metricsRes.data || [];
      setMetricsHistory(rawMetrics);
      setLiveProcesses(procsRes.data || []);

      try {
        const extRes = await axios.get(`${API_BASE}/agents/machines/${machineId}/extended`, { headers: { Authorization: `Bearer ${activeToken}` } });
        setExtendedMetrics(extRes.data || null);
      } catch (e) { setExtendedMetrics(null); }

      try {
        const amRes = await axios.get(`${API_BASE}/agents/machines/${machineId}/app-monitor`, { headers: { Authorization: `Bearer ${activeToken}` } });
        setAppMonitor(amRes.data || null);
      } catch (e) { setAppMonitor(null); }

      const targetMachine = machines.find(m => m.id === machineId) || selectedMachine;
      const isLinux = targetMachine?.os_name?.toLowerCase().includes('linux') || targetMachine?.os_name?.toLowerCase().includes('ubuntu');

      if (rawMetrics.length > 0 && rawMetrics[rawMetrics.length - 1].drives && rawMetrics[rawMetrics.length - 1].drives.length > 0) {
        setStorageDrives(rawMetrics[rawMetrics.length - 1].drives);
      } else if (rawMetrics.length > 0) {
        const last = rawMetrics[rawMetrics.length - 1];
        const defaultMount = isLinux ? "/" : "C:\\";
        const total = last.disk_total_gb || 0;
        const used = last.disk_used_gb || 0;
        const free = Math.max(0, total - used).toFixed(2);
        
        setStorageDrives([{
          mount: defaultMount,
          device: isLinux ? "/dev/sda1" : "Local Disk (C:)",
          total_gb: total,
          used_gb: used,
          free_gb: free,
          percent: last.disk_percent || 0
        }]);
      } else {
        setStorageDrives([]);
      }
    } catch (err) {
      console.error(err);
    }
  };

  const fetchAdminData = async () => {
    if (!token || !hasPerm('admin.users_manage')) return;
    try {
      const [usersRes, logsRes] = await Promise.all([
        axios.get(`${API_BASE}/admin/users`, { headers: { Authorization: `Bearer ${token}` } }),
        axios.get(`${API_BASE}/admin/audit-logs`, { headers: { Authorization: `Bearer ${token}` } })
      ]);
      setUsersList(usersRes.data || []);
      setAuditLogs(logsRes.data || []);
    } catch (err) {
      console.error(err);
    }
  };

  const pollWakeStatus = (target) => {
    const stepMs = 5000, maxMs = 150000;
    let elapsed = 0;
    const tick = async () => {
      try {
        const r = await axios.get(`${API_BASE}/wol/status/${target.id}`, { headers: { Authorization: `Bearer ${token}` } });
        const t = new Date().toLocaleTimeString();
        if (r.data.online) {
          setWolConsoleLogs((prev) => [...prev, `[${t}] [STATUS] \u2705 ${target.hostname} is UP! (detected via ${r.data.signal})`]);
          showToast(`\u2705 ${target.hostname} is now ONLINE`);
          fetchData();
          return;
        }
        setWolConsoleLogs((prev) => [...prev, `[${t}] [STATUS] Waiting for boot... still offline (${Math.round(elapsed / 1000)}s elapsed)`]);
      } catch (e) { /* keep polling */ }
      elapsed += stepMs;
      if (elapsed < maxMs) {
        setTimeout(tick, stepMs);
      } else {
        const t = new Date().toLocaleTimeString();
        setWolConsoleLogs((prev) => [...prev, `[${t}] [STATUS] \u26a0\ufe0f ${target.hostname} did not come online after ${Math.round(maxMs / 1000)}s. Likely causes: WoL not armed on the PC (BIOS ErP/Deep-Sleep, Windows Fast Startup, or NIC "wake on magic packet") \u2014 or the packet did not reach a different subnet. See the WoL checklist.`]);
      }
    };
    setTimeout(tick, stepMs);
  };

  const handleExecuteWolCommand = async () => {
    if (!hasPerm('wol.execute')) {
      alert("Unauthorized: Missing 'wol.execute' permission.");
      return;
    }
    if (!selectedWolTarget) return;

    if (!selectedWolTarget.has_valid_mac) {
      alert(`Target node ${selectedWolTarget.hostname} does not have a physical MAC address registered.`);
      return;
    }

    setIsExecutingWol(true);
    const nowStr = new Date().toLocaleTimeString();
    
    setWolConsoleLogs([
      `[${nowStr}] [STEP 1] Validating target node: ${selectedWolTarget.hostname}...`,
      `[${nowStr}] [STEP 2] Physical MAC: ${selectedWolTarget.mac_address} | Subnet Broadcast: ${selectedWolTarget.subnet_broadcast}`,
      `[${nowStr}] [STEP 3] Assembling 102-Byte Layer-2 Synchronization Frame (6x 0xFF + 16x MAC)...`,
      `[${nowStr}] [STEP 4] Multi-Engine Broadcast: Firing via Linux Native wakeonlan & Python UDP Sockets...`
    ]);

    try {
      const res = await axios.post(`${API_BASE}/wol/wake/${selectedWolTarget.id}`, {}, {
        headers: { Authorization: `Bearer ${token}` }
      });

      setTimeout(() => {
        const completionTime = new Date().toLocaleTimeString();
        const logsList = res.data.logs || [];
        setWolConsoleLogs(prev => [
          ...prev,
          ...logsList.map(l => `[${completionTime}] [ENGINE] ${l}`),
          `[${completionTime}] [STEP 5] [+] Magic Packet payload successfully blasted! State changed to 'BOOTING'...`,
          `[${completionTime}] [OUTPUT] ${res.data.message || 'Magic Packet dispatched successfully.'}`
        ]);
        setWolConsoleLogs((prev) => [...prev, `[${completionTime}] [STEP 6] Monitoring real boot status (ping / TCP / agent) for up to 2.5 min...`]);
        setIsExecutingWol(false);
        showToast(`⚡ Wake signal sent to ${selectedWolTarget.hostname} — watching boot status...`);
        fetchData();
        pollWakeStatus(selectedWolTarget);
      }, 600);

    } catch (err) {
      const failTime = new Date().toLocaleTimeString();
      setWolConsoleLogs(prev => [
        ...prev,
        `[${failTime}] [ERROR] Execution failed: ${err.response?.data?.detail || err.message}`
      ]);
      setIsExecutingWol(false);
    }
  };

  const handleDownloadPDF = async (incidentId, incidentCode) => {
    try {
      showToast(`Generating PDF report for ${incidentCode}...`);
      const response = await axios.get(`${API_BASE}/incidents/${incidentId}/export-pdf`, {
        headers: { Authorization: `Bearer ${token}` },
        responseType: 'blob'
      });
      const blob = new Blob([response.data], { type: 'application/pdf' });
      const link = document.createElement('a');
      link.href = window.URL.createObjectURL(blob);
      link.download = `Incident_Report_${incidentCode}.pdf`;
      link.click();
      showToast(`Incident PDF downloaded successfully!`);
    } catch (err) {
      alert("Failed to export PDF report.");
    }
  };

  const handleAnalyzeWithAI = async (incidentId) => {
    try {
      showToast(`Invoking AI Root Cause Analysis...`);
      await axios.post(`${API_BASE}/incidents/${incidentId}/analyze`, {}, {
        headers: { Authorization: `Bearer ${token}` }
      });
      fetchIncidents();
      showToast(`AI RCA completed!`);
    } catch (err) {
      alert("Failed to run AI diagnostic.");
    }
  };

  const runDiagnosticScan = async () => {
    if (!selectedMachine) { alert("Select a node first (from the dashboard)."); return; }
    setScanning(true);
    setScanReport(null);
    try {
      const res = await axios.post(`${API_BASE}/incidents/diagnostic-scan/${selectedMachine.id}`, {}, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setScanReport(res.data);
      fetchIncidents();
      showToast(res.data.healthy ? "Scan complete: no problems found" : `Scan complete: ${res.data.findings.length} finding(s)`);
    } catch (err) {
      alert("Diagnostic scan failed: " + (err.response?.data?.detail || err.message));
    } finally {
      setScanning(false);
    }
  };

  const handleConfirmResolve = async () => {
    if (!resolvingIncident) return;
    try {
      await axios.patch(`${API_BASE}/incidents/${resolvingIncident.id}/status`, {
        status: "RESOLVED",
        resolution_notes: resolutionText.trim()
      }, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setResolvingIncident(null);
      setResolutionText('');
      fetchIncidents();
      showToast(`Incident marked RESOLVED with audit record.`);
    } catch (err) {
      alert("Failed to resolve incident.");
    }
  };

  const handleSendChatMessage = async (e) => {
    e.preventDefault();
    if (!inputMsg.trim() || chatLoading) return;
    const userText = inputMsg;
    setInputMsg('');
    // Push an empty bot bubble right away and fill it in as tokens stream in -
    // the reply starts appearing in ~1-2s instead of one long silent wait.
    setChatMessages(prev => [...prev, { sender: 'user', text: userText }, { sender: 'bot', text: '' }]);
    setChatLoading(true);

    try {
      const res = await fetch(`${API_BASE}/ai/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          message: userText,
          machine_context: selectedMachine ? {
            hostname: selectedMachine.hostname,
            os: selectedMachine.os_name,
            user: selectedMachine.logged_in_user,
            cpu: metricsHistory.length > 0 ? metricsHistory[metricsHistory.length - 1].cpu_percent : 0
          } : null
        })
      });
      if (!res.ok || !res.body) throw new Error('stream unavailable');

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let acc = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        acc += decoder.decode(value, { stream: true });
        setChatMessages(prev => {
          const copy = [...prev];
          copy[copy.length - 1] = { sender: 'bot', text: acc };
          return copy;
        });
        chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
      }
      if (!acc.trim()) {
        setChatMessages(prev => {
          const copy = [...prev];
          copy[copy.length - 1] = { sender: 'bot', text: "Analysis complete." };
          return copy;
        });
      }
    } catch {
      setChatMessages(prev => {
        const copy = [...prev];
        copy[copy.length - 1] = { sender: 'bot', text: "AI Assistant temporarily busy. Please retry." };
        return copy;
      });
    } finally {
      setChatLoading(false);
      chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  };

  const handleOpenCreateUser = () => {
    setEditingUserId(null);
    setUserFormData({
      email: '', full_name: '', password: '', role: 'OPERATOR',
      widget_permissions: {
        kpiCards: true, wolController: true, telemetryChart: true,
        storageBreakdown: true, remoteHub: true, taskManager: true, 
        nodeInventory: true, incidentsTable: true
      }
    });
    setIsAdminUserModalOpen(true);
  };

  const handleOpenEditUser = (u) => {
    setEditingUserId(u.id);
    setUserFormData({
      email: u.email, full_name: u.full_name || '', password: '', role: u.role,
      widget_permissions: u.widget_permissions || {}
    });
    setIsAdminUserModalOpen(true);
  };

  const handleSaveUser = async (e) => {
    e.preventDefault();
    try {
      if (editingUserId) {
        await axios.patch(`${API_BASE}/admin/users/${editingUserId}`, userFormData, {
          headers: { Authorization: `Bearer ${token}` }
        });
        showToast(`User updated successfully!`);
      } else {
        await axios.post(`${API_BASE}/admin/users`, userFormData, {
          headers: { Authorization: `Bearer ${token}` }
        });
        showToast(`New user created successfully!`);
      }
      setIsAdminUserModalOpen(false);
      fetchAdminData();
    } catch (err) {
      alert(err.response?.data?.detail || "Operation failed.");
    }
  };

  const handleToggleUserActive = async (u) => {
    try {
      await axios.patch(`${API_BASE}/admin/users/${u.id}`, { is_active: !u.is_active }, {
        headers: { Authorization: `Bearer ${token}` }
      });
      showToast(`User status updated.`);
      fetchAdminData();
    } catch (err) {
      alert("Failed to update status.");
    }
  };

  const handleKillProcess = async (pid, procName) => {
    if (!hasPerm('processes.kill')) return alert("Unauthorized.");
    if (!window.confirm(`⚠️ Terminate PID ${pid} (${procName})?`)) return;
    try {
      await axios.post(`${API_BASE}/agents/machines/${selectedMachine.id}/kill-process?pid=${pid}`, {}, {
        headers: { Authorization: `Bearer ${token}` }
      });
      showToast(`Kill instruction queued.`);
      fetchNodeDetails(selectedMachine.id);
    } catch (err) {
      alert("Failed to kill process.");
    }
  };

  const handleExecuteRemoteAction = async (cmdType, extraData = {}) => {
    if (!hasPerm('remote_ops.execute')) return alert("Unauthorized.");
    if (!selectedMachine) return;
    setIsExecutingCmd(true);
    setConsoleOutput(`[*] Dispatched '${cmdType}' to ${selectedMachine.hostname}...`);
    try {
      const res = await axios.post(`${API_BASE}/agents/machines/${selectedMachine.id}/remote-action`, {
        command_type: cmdType,
        ...extraData
      }, {
        headers: { Authorization: `Bearer ${token}` }
      });
      const cmdId = res.data.command_id;
      let attempts = 0;
      const pollTimer = setInterval(async () => {
        attempts++;
        try {
          const outRes = await axios.get(`${API_BASE}/agents/machines/${selectedMachine.id}/command-output/${cmdId}`, {
            headers: { Authorization: `Bearer ${token}` }
          });
          if (outRes.data.output && outRes.data.output !== "Executing on remote host...") {
            setConsoleOutput(`[Output from ${selectedMachine.hostname}]:\n` + outRes.data.output);
            setIsExecutingCmd(false);
            clearInterval(pollTimer);
          } else if (attempts > 30) {
            setConsoleOutput(`[TIMEOUT] Dispatched.`);
            setIsExecutingCmd(false);
            clearInterval(pollTimer);
          }
        } catch (e) {
          clearInterval(pollTimer);
          setIsExecutingCmd(false);
        }
      }, 1000);
    } catch (err) {
      setConsoleOutput(`[ERROR] ${err.message}`);
      setIsExecutingCmd(false);
    }
  };

  const pushAgentUpdate = async () => {
    if (!hasPerm('agents.manage')) return;
    if (!window.confirm('Push the latest agent version to ALL agents now?\n\nEach PC will download the update and restart its agent within ~10 seconds.')) return;
    setPushingUpdate(true);
    try {
      const res = await axios.post(`${API_BASE}/agents/push-update`, {}, authHdr());
      showToast(`Update pushed to ${res.data.agents} agent(s) \u2014 target v${res.data.latest_version}.`);
    } catch (e) {
      showToast(`[!] Push failed: ${e.response?.data?.detail || e.message}`);
    } finally {
      setPushingUpdate(false);
    }
  };

  const runDiagnose = async () => {
    if (!selectedMachine) return;
    setDiagnosing(true); setDiagnosis(null);
    try {
      const res = await axios.post(`${API_BASE}/agents/machines/${selectedMachine.id}/diagnose`, {}, authHdr());
      setDiagnosis(res.data);
    } catch (e) {
      showToast(`[!] Diagnosis failed: ${e.response?.data?.detail || e.message}`);
    } finally {
      setDiagnosing(false);
    }
  };

  const runAppAnalysis = async () => {
    if (!selectedMachine) return;
    setAnalyzingApp(true); setAppAnalysis(null);
    try {
      const res = await axios.post(`${API_BASE}/agents/machines/${selectedMachine.id}/app-analyze`, {}, authHdr());
      setAppAnalysis(res.data);
    } catch (e) {
      showToast(`[!] AI analysis failed: ${e.response?.data?.detail || e.message}`);
    } finally {
      setAnalyzingApp(false);
    }
  };

  const saveMac = async (machineId) => {
    const mac = (macInput || "").trim();
    if (!/^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(mac)) {
      alert("Enter a valid MAC address, e.g. AA:BB:CC:DD:EE:FF");
      return;
    }
    try {
      const res = await axios.post(`${API_BASE}/agents/machines/${machineId}/set-mac`,
        { mac_address: mac }, { headers: { Authorization: `Bearer ${token}` } });
      const norm = res.data.mac_address;
      setWolDevices((prev) => prev.map((d) => d.id === machineId
        ? { ...d, mac_address: norm, has_valid_mac: true, wol_enabled: true } : d));
      setSelectedWolTarget((prev) => prev ? { ...prev, mac_address: norm, has_valid_mac: true } : prev);
      setMacInput("");
    } catch (e) {
      alert("Failed to save MAC: " + (e.response?.data?.detail || e.message));
    }
  };

  const filteredWolDevices = wolDevices.filter((dev) => {
    const q = globalSearchQuery.toLowerCase();
    const matchSearch = 
      dev.hostname.toLowerCase().includes(q) ||
      (dev.ip_address && dev.ip_address.toLowerCase().includes(q)) ||
      (dev.mac_address && dev.mac_address.toLowerCase().includes(q)) ||
      (dev.logged_in_user && dev.logged_in_user.toLowerCase().includes(q));

    if (nodeSectionTab === 'ONLINE') return matchSearch && dev.is_online;
    if (nodeSectionTab === 'OFFLINE') return matchSearch && !dev.is_online;
    return matchSearch;
  });

  const filteredMachines = machines.filter((m) => {
    const q = globalSearchQuery.toLowerCase();
    return m.hostname.toLowerCase().includes(q) ||
      (m.ip_address && m.ip_address.toLowerCase().includes(q)) ||
      (m.mac_address && m.mac_address.toLowerCase().includes(q)) ||
      (m.logged_in_user && m.logged_in_user.toLowerCase().includes(q));
  });

  const filteredProcesses = liveProcesses
    .filter((p) => {
      const term = procSearch.toLowerCase();
      return p.name.toLowerCase().includes(term) || p.pid.toString().includes(term);
    })
    .sort((a, b) => {
      let valA = procSortKey === 'cpu' ? a.cpu_percent : a.memory_percent;
      let valB = procSortKey === 'cpu' ? b.cpu_percent : b.memory_percent;
      return procSortOrder === 'desc' ? valB - valA : valA - valB;
    });

  const filteredIncidents = incidents.filter((inc) => {
    if (incidentStatusFilter === 'OPEN') return inc.status === 'OPEN' || inc.status === 'IN_PROGRESS';
    if (incidentStatusFilter === 'RESOLVED') return inc.status === 'RESOLVED' || inc.status === 'CLOSED';
    return true;
  });

  const latestMetric = metricsHistory.length > 0 ? metricsHistory[metricsHistory.length - 1] : null;

  const catOf = (t) => {
    t = (t || '').toLowerCase();
    if (t.includes('mobile')) return 'MOBILE';
    if (t.includes('network')) return 'NETWORK';
    if (t.includes('virtual')) return 'VM';
    if (t.includes('computer')) return 'COMPUTER';
    if (t.includes('iot') || t.includes('smart')) return 'IOT';
    return 'OTHER';
  };
  const ASSET_COLS = [
    ['asset_no', 'Asset No'], ['category', 'Asset Category'], ['sub_category', 'Sub Category'],
    ['host_name', 'Host Name'], ['make', 'Make'], ['model', 'Model'],
    ['allocation_type', 'Type of Allocation'], ['allocation_purpose', 'Purpose of Allocation'],
    ['owned_by_emp_id', 'Owned By Employee ID'], ['owned_by_emp_name', 'Owned By Employee Name'],
    ['workstation_number', 'Work Station Number'],
    ['serial_no', 'SerialNo'], ['processor_type', 'Processor Type'], ['ram', 'RAM'],
    ['hard_disk_size', 'Hard Disk Size'], ['os_architecture', 'OS Architecture'],
    ['os_version', 'OS Version'], ['os_edition', 'OS Edition'], ['license_key', 'Windows License Key'],
    ['warranty_start', 'Warranty Start'], ['warranty_end', 'Warranty End'],
  ];

  const importanceRank = (t) => {
    t = (t || '').toLowerCase();
    if (t.includes('computer') || t.includes('windows') || t.includes('linux server')) return 0;
    if (t.includes('linux') || t.includes('host')) return 1;
    if (t.includes('virtual')) return 2;
    if (t.includes('printer') || t.includes('camera') || t.includes('iot')) return 3;
    if (t.includes('network') || t.includes('router')) return 4;
    if (t.includes('mobile') || t.includes('private')) return 5;
    return 3;
  };

  const filteredDevices = networkDevices.filter((d) =>
    (deviceFilter === 'ALL' || catOf(d.device_type) === deviceFilter) &&
    (rangeFilter === 'ALL' || (d.source_subnet || '') === rangeFilter));
  const currentCpu = latestMetric ? latestMetric.cpu_percent : 0;
  const isCpuHigh = currentCpu >= 80;

  useEffect(() => {
    if (token) {
      fetchData();
      if (selectedMachine) fetchNodeDetails(selectedMachine.id);
      if (activeView === 'ADMIN_CONSOLE') fetchAdminData();
      const interval = setInterval(() => {
        fetchData();
        if (selectedMachine) fetchNodeDetails(selectedMachine.id);
        if (activeView === 'ADMIN_CONSOLE') fetchAdminData();
      }, 3500);
      return () => clearInterval(interval);
    }
  }, [token, selectedMachine?.id, activeView]);

  useEffect(() => {
    if (chartRange !== 'live' && selectedMachine && !nodeOffline) {
      fetchHistory(selectedMachine.id, RANGE_HOURS[chartRange]);
    }
  }, [chartRange, selectedMachine?.id]);

  if (!token) {
    return (
      <div className="min-h-screen bg-[#0b0f19] flex items-center justify-center p-4">
        <div className="bg-[#1e293b] border border-[#334155] rounded-2xl p-8 max-w-md w-full shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <Activity className="w-8 h-8 text-teal-400" />
            <div>
              <h1 className="text-xl font-bold text-white">AI-ITMonitor Pro</h1>
              <p className="text-xs text-slate-400">Enterprise SRE & Observability Console</p>
            </div>
          </div>
          {error && <div className="p-3 mb-4 bg-red-950/60 border border-red-500/50 text-red-300 rounded text-xs">{error}</div>}
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1">Corporate Email</label>
              <input type="text" required value={email} onChange={(e) => setEmail(e.target.value)} className="w-full bg-[#0f172a] border border-[#334155] rounded px-3 py-2 text-white text-sm focus:outline-none focus:border-teal-500" />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1">Password</label>
              <input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} className="w-full bg-[#0f172a] border border-[#334155] rounded px-3 py-2 text-white text-sm focus:outline-none focus:border-teal-500" />
            </div>
            <button type="submit" disabled={isLoggingIn} className="w-full bg-teal-600 hover:bg-teal-500 text-white font-semibold py-2.5 rounded-lg text-sm transition disabled:opacity-50">
              {isLoggingIn ? 'Authenticating...' : 'Sign In to Estate'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (currentUser && currentUser.must_change_password) {
    return <ForcedPasswordChange token={token} onDone={handlePasswordChanged} />;
  }

  return (
    <div className="min-h-screen bg-[#0b0f19] text-slate-100 flex flex-col relative">
      {notification && (
        <div className="fixed top-4 right-4 bg-teal-950 border border-teal-500 text-teal-300 px-4 py-3 rounded-xl shadow-2xl z-50 flex items-center gap-2 text-xs font-medium animate-bounce">
          <CheckCircle2 className="w-4 h-4 text-teal-400" /> {notification}
        </div>
      )}

      {/* Top Navbar */}
      <header className="bg-[#111827] border-b border-[#1f2937] px-6 py-4 flex justify-between items-center">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2.5">
            <Activity className="w-6 h-6 text-teal-400" />
            <span className="font-bold text-lg text-white tracking-wide">AI-ITMonitor Pro</span>
          </div>

          <div className="flex items-center bg-[#0f172a] p-1 rounded-lg border border-[#1e293b] ml-4">
            <button
              onClick={() => setActiveView('MONITORING')}
              className={`text-xs px-3 py-1.5 rounded transition ${
                activeView === 'MONITORING' ? 'bg-teal-600 text-white font-medium shadow' : 'text-slate-400 hover:text-white'
              }`}
            >
              Monitoring Dashboard
            </button>
            {hasPerm('admin.users_manage') && (
              <button
                onClick={() => { setActiveView('ADMIN_CONSOLE'); fetchAdminData(); }}
                className={`text-xs px-3 py-1.5 rounded transition flex items-center gap-1.5 ${
                  activeView === 'ADMIN_CONSOLE' ? 'bg-teal-600 text-white font-medium shadow' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Shield className="w-3.5 h-3.5" /> Main Admin Console
              </button>
            )}
            {hasPerm('telemetry.view') && (
              <button
                onClick={() => { setActiveView('ASSETS'); fetchNetworkDevices(); fetchRanges(); }}
                className={`text-xs px-3 py-1.5 rounded transition flex items-center gap-1.5 ${
                  activeView === 'ASSETS' ? 'bg-teal-600 text-white font-medium shadow' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Radio className="w-3.5 h-3.5" /> Asset Audit
              </button>
            )}
            {hasPerm('assets.view') && (
              <button
                onClick={() => { setActiveView('INV_ASSETS'); fetchAssets(); fetchCoverage(); }}
                className={`text-xs px-3 py-1.5 rounded transition flex items-center gap-1.5 ${
                  activeView === 'INV_ASSETS' ? 'bg-teal-600 text-white font-medium shadow' : 'text-slate-400 hover:text-white'
                }`}
              >
                <HardDrive className="w-3.5 h-3.5" /> Inventory & Assets
              </button>
            )}

          </div>
        </div>

        <div className="flex items-center gap-3 text-sm">
          <span className="text-slate-400 flex items-center gap-2 text-xs">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> {currentUser?.full_name || currentUser?.email} [{currentUser?.role}]
          </span>
          <button onClick={() => setShowPwModal(true)} className="text-xs bg-[#1f2937] hover:bg-teal-900/50 text-slate-300 px-3 py-1.5 rounded transition border border-[#374151]">
            Change password
          </button>
          <button onClick={handleLogout} className="text-xs bg-[#1f2937] hover:bg-red-900/50 text-slate-300 px-3 py-1.5 rounded transition border border-[#374151]">
            Logout
          </button>
        </div>
      </header>

      {showPwModal && (
        <ForcedPasswordChange token={token} onCancel={() => setShowPwModal(false)} onDone={(t) => { handlePasswordChanged(t); setShowPwModal(false); }} />
      )}

      {/* VIEW 1: MONITORING DASHBOARD */}
      {activeView === 'MONITORING' && (
        <main className="p-6 flex-1 space-y-6 max-w-7xl mx-auto w-full mb-16">
          {/* 1. KPI Cards */}
          {isWidgetAllowed('kpiCards') && (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 shadow-sm">
                <p className="text-xs text-slate-400 font-medium">Total Registered Nodes</p>
                <p className="text-2xl font-bold text-white mt-1">{machines.length}</p>
              </div>
              <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 shadow-sm">
                <p className="text-xs text-slate-400 font-medium">Healthy / Online</p>
                <p className="text-2xl font-bold text-emerald-400 mt-1">{wolDevices.filter(m => m.is_online).length}</p>
              </div>
              <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 shadow-sm">
                <p className="text-xs text-slate-400 font-medium">Offline (WOL Ready)</p>
                <p className="text-2xl font-bold text-amber-400 mt-1">{wolDevices.filter(m => !m.is_online).length}</p>
              </div>
              <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 shadow-sm">
                <p className="text-xs text-slate-400 font-medium">Inspecting Target Node</p>
                <p className="text-lg font-bold text-teal-400 mt-1 truncate">{selectedMachine?.hostname || 'None'}</p>
                <p className="text-[11px] text-slate-400 flex items-center gap-1 mt-0.5">
                  <UserIcon className="w-3 h-3 text-emerald-400" /> Active User: <span className="text-white font-medium">{selectedMachine && !nodeOffline ? (selectedMachine.logged_in_user || 'System') : '\u2014'}</span>
                </p>
              </div>
            </div>
          )}

          {/* 2. DEDICATED INTERACTIVE WAKE-ON-LAN POWER STATION (COLLAPSIBLE BUTTON TOGGLE) */}
          {isWidgetAllowed('wolController') && (
            <div className="bg-[#131d31] border border-amber-500/40 rounded-2xl overflow-hidden shadow-xl transition">
              <div 
                onClick={() => setIsWolSectionOpen(!isWolSectionOpen)}
                className="p-4 bg-[#0f172a]/80 hover:bg-[#0f172a] cursor-pointer flex justify-between items-center transition border-b border-[#1e293b]"
              >
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-amber-950/80 border border-amber-500/40 rounded-xl">
                    <Zap className="w-4 h-4 text-amber-400 fill-amber-400" />
                  </div>
                  <div>
                    <h3 className="font-bold text-white text-sm flex items-center gap-2">
                      Interactive Wake-on-LAN Power Terminal Station
                      <span className="text-[11px] font-normal px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800">
                        Online ({wolDevices.filter(d => d.is_online).length})
                      </span>
                      <span className="text-[11px] font-normal px-2 py-0.5 rounded-full bg-amber-950 text-amber-400 border border-amber-800">
                        Offline ({wolDevices.filter(d => !d.is_online).length})
                      </span>
                    </h3>
                    <p className="text-xs text-slate-400">Multi-Engine Layer-2 Magic Packet Dispatcher (Linux Native + Dynamic Sockets)</p>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <span className="text-xs text-amber-400 font-semibold flex items-center gap-1 bg-amber-950/40 px-3 py-1.5 rounded-lg border border-amber-800/40">
                    {isWolSectionOpen ? 'Hide Power Station' : '⚡ Open Power Station'}
                    {isWolSectionOpen ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                  </span>
                </div>
              </div>

              {isWolSectionOpen && (
                <div className="space-y-4 p-5">
                  <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-[#1e293b] pb-4">
                    <div className="flex flex-wrap items-center gap-3 w-full md:w-auto">
                      {/* Section Tabs */}
                      <div className="flex bg-[#0b0f19] p-1 rounded-lg border border-[#1e293b]">
                        <button
                          onClick={() => setNodeSectionTab('ALL')}
                          className={`text-xs px-2.5 py-1 rounded transition ${nodeSectionTab === 'ALL' ? 'bg-amber-600 text-white font-medium' : 'text-slate-400'}`}
                        >
                          All ({wolDevices.length})
                        </button>
                        <button
                          onClick={() => setNodeSectionTab('ONLINE')}
                          className={`text-xs px-2.5 py-1 rounded transition flex items-center gap-1 ${nodeSectionTab === 'ONLINE' ? 'bg-emerald-600 text-white font-medium' : 'text-slate-400'}`}
                        >
                          <Wifi className="w-3 h-3" /> Online ({wolDevices.filter(d => d.is_online).length})
                        </button>
                        <button
                          onClick={() => setNodeSectionTab('OFFLINE')}
                          className={`text-xs px-2.5 py-1 rounded transition flex items-center gap-1 ${nodeSectionTab === 'OFFLINE' ? 'bg-red-600 text-white font-medium' : 'text-slate-400'}`}
                        >
                          <WifiOff className="w-3 h-3" /> Offline ({wolDevices.filter(d => !d.is_online).length})
                        </button>
                      </div>

                      {/* Search Bar by Hostname, IP, MAC or Username */}
                      <div className="relative flex-1 md:w-60">
                        <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                        <input
                          type="text"
                          placeholder="Search host, user or MAC..."
                          value={globalSearchQuery}
                          onChange={(e) => setGlobalSearchQuery(e.target.value)}
                          className="w-full bg-[#0b0f19] border border-[#334155] rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-amber-500"
                        />
                      </div>
                    </div>
                  </div>

                  {/* Target Node Selector Dropdown */}
                  <div className="flex items-center gap-3 bg-[#0b0f19] p-3 rounded-xl border border-[#1e293b]">
                    <label className="text-xs text-amber-300 font-semibold flex items-center gap-1.5 whitespace-nowrap">
                      <Monitor className="w-4 h-4 text-amber-400" /> Select Target PC:
                    </label>
                    <select
                      value={selectedWolTarget ? selectedWolTarget.id : ''}
                      onChange={(e) => {
                        const t = wolDevices.find((d) => d.id === parseInt(e.target.value));
                        setSelectedWolTarget(t || null);
                      }}
                      className="bg-[#131d31] border border-amber-500/40 text-white text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-amber-400 flex-1 font-semibold"
                    >
                      <option value="">{'\u2014 Select a target PC \u2014'}</option>
                      {filteredWolDevices.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.hostname} [{d.is_online ? 'ONLINE' : 'OFFLINE'}] — User: {d.logged_in_user} | MAC: {d.mac_address || 'Not Registered'}
                        </option>
                      ))}
                    </select>
                  </div>

                  {/* Dynamic Target Info Badges */}
                  {selectedWolTarget && (
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3 bg-[#0b0f19] p-3.5 rounded-xl border border-[#1e293b] text-xs font-mono">
                      <div>
                        <span className="text-slate-500 block text-[11px]">TARGET HOSTNAME:</span>
                        <span className="text-white font-bold font-sans">{selectedWolTarget.hostname}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[11px]">PHYSICAL MAC ADDRESS:</span>
                        {selectedWolTarget.has_valid_mac ? (
                          <span className="text-teal-400 font-bold">{selectedWolTarget.mac_address}</span>
                        ) : (
                          <div className="space-y-1.5">
                            <span className="inline-block text-amber-400/90 font-sans bg-amber-950/40 px-2 py-0.5 rounded border border-amber-800/40 text-[11px]">
                              ⚠️ Not Configured
                            </span>
                            <div className="flex gap-1">
                              <input
                                type="text"
                                value={macInput}
                                onChange={(e) => setMacInput(e.target.value)}
                                placeholder="AA:BB:CC:DD:EE:FF"
                                className="flex-1 min-w-0 bg-[#0f172a] border border-[#334155] rounded px-2 py-1 text-[11px] text-white font-mono focus:outline-none focus:border-teal-500"
                              />
                              <button
                                onClick={() => saveMac(selectedWolTarget.id)}
                                className="bg-teal-600 hover:bg-teal-500 text-white text-[11px] font-semibold px-2.5 py-1 rounded whitespace-nowrap"
                              >
                                Save MAC
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[11px]">SUBNET BROADCAST:</span>
                        <span className="text-amber-400 font-bold">{selectedWolTarget.subnet_broadcast}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[11px]">POWER STATE:</span>
                        {selectedWolTarget.is_online ? (
                          <span className="text-emerald-400 font-bold font-sans flex items-center gap-1">
                            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span> ONLINE (Running)
                          </span>
                        ) : (
                          <span className="text-amber-400 font-bold font-sans flex items-center gap-1">
                            <Power className="w-3 h-3 text-amber-400" /> OFFLINE (Standby)
                          </span>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Live Injected PowerShell Command Box */}
                  <div className="space-y-1.5">
                    <div className="flex justify-between items-center text-xs text-slate-300">
                      <span className="font-semibold flex items-center gap-1.5 text-amber-300">
                        <Code className="w-4 h-4 text-amber-400" /> Equivalent Windows PowerShell Script (Dynamic Injection):
                      </span>
                      <button
                        onClick={() => {
                          navigator.clipboard.writeText(wolGeneratedCmd);
                          showToast("PowerShell command copied to clipboard!");
                        }}
                        className="text-slate-400 hover:text-white flex items-center gap-1 text-[11px]"
                      >
                        <Copy className="w-3 h-3" /> Copy Script
                      </button>
                    </div>
                    <textarea
                      rows={3}
                      value={wolGeneratedCmd}
                      onChange={(e) => setWolGeneratedCmd(e.target.value)}
                      className="w-full bg-[#0b0f19] border border-[#334155] rounded-xl p-3 text-xs font-mono text-emerald-400 focus:outline-none focus:border-amber-500 leading-relaxed"
                    />
                  </div>

                  {/* Action Button */}
                  <div className="flex justify-end gap-3">
                    <button
                      onClick={handleExecuteWolCommand}
                      disabled={isExecutingWol || !hasPerm('wol.execute') || !selectedWolTarget?.has_valid_mac}
                      className="bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold px-6 py-2.5 rounded-xl shadow-lg hover:shadow-amber-500/20 transition flex items-center gap-2 text-xs disabled:opacity-50"
                    >
                      {isExecutingWol ? (
                        <>
                          <RefreshCw className="w-4 h-4 animate-spin text-slate-950" /> Blasting Multi-Engine Packet...
                        </>
                      ) : (
                        <>
                          <Zap className="w-4 h-4 fill-slate-950" /> Execute Multi-Engine WOL Signal to {selectedWolTarget?.hostname || 'Target'}
                        </>
                      )}
                    </button>
                  </div>

                  {/* Live Execution Trace Stream Output Console */}
                  {wolConsoleLogs.length > 0 && (
                    <div className="bg-[#0b0f19] border border-teal-800/40 rounded-xl p-4 font-mono text-xs space-y-1.5">
                      <div className="flex justify-between items-center border-b border-[#1e293b] pb-2 text-[11px] text-slate-400">
                        <span className="flex items-center gap-1.5 text-teal-300 font-bold font-sans">
                          <Terminal className="w-3.5 h-3.5 text-teal-400" /> Live WOL Dispatch Engine Trace
                        </span>                        <button onClick={() => setWolConsoleLogs([])} className="text-slate-500 hover:text-white">Clear</button>
                      </div>
                      <div className="max-h-40 overflow-y-auto space-y-1 pt-1">
                        {wolConsoleLogs.map((log, idx) => (
                          <div key={idx} className={`leading-relaxed ${
                            log.includes('[ERROR]') ? 'text-red-400 font-bold' :
                            log.includes('[STEP') ? 'text-sky-300' :
                            log.includes('[+]') || log.includes('[ENGINE]') ? 'text-emerald-400 font-bold' :
                            'text-amber-300'
                          }`}>
                            {log}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* 3. Live Telemetry Chart (UNIQUE DYNAMIC GRADIENT ON HIGH LOAD >= 80%) */}
          {isWidgetAllowed('telemetryChart') && (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-6 shadow-sm">
              <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-6">
                <div>
                  <h2 className="text-base font-semibold text-white flex items-center gap-2">
                    <Cpu className={`w-5 h-5 ${isCpuHigh ? 'text-red-400 animate-pulse' : 'text-teal-400'}`} />
                    Live Telemetry: {selectedMachine ? `${selectedMachine.hostname} (${selectedMachine.os_name})` : 'No node selected'}
                    {nodeOffline && <span className="ml-2 text-[11px] px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800 font-semibold">OFFLINE</span>}
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Real-time multi-resource stream — Active User: <strong className="text-emerald-400">{selectedMachine && !nodeOffline ? (selectedMachine.logged_in_user || 'System') : '\u2014'}</strong>
                    {isCpuHigh && !nodeOffline && <span className="ml-2 text-red-400 font-bold animate-pulse">⚠️ HIGH LOAD ALERT (≥80%)</span>}
                  </p>
                </div>

                <div className="flex items-center gap-3 w-full md:w-auto">
                  <label className="text-xs text-slate-400 font-medium flex items-center gap-1.5 whitespace-nowrap">
                    <Monitor className="w-4 h-4 text-teal-400" /> Select Node:
                  </label>
                  <select
                    value={selectedMachine ? selectedMachine.id : ''}
                    onChange={(e) => {
                      const m = machines.find((item) => item.id === parseInt(e.target.value));
                      setSelectedMachine(m || null);
                    }}
                    className="bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-teal-500 w-full md:w-64"
                  >
                    <option value="">{'\u2014 Select a node \u2014'}</option>
                    {machines.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.hostname} [{m.status}] — User: {m.logged_in_user || 'System'}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex justify-end mb-2" data-role="chart-range-selector">
                <div className="flex items-center gap-1 bg-[#0f172a] border border-[#334155] rounded-lg p-1">
                  {[['live', 'Live'], ['24h', '24h'], ['7d', '7d'], ['30d', '30d']].map(([val, label]) => (
                    <button
                      key={val}
                      onClick={() => setChartRange(val)}
                      className={`text-xs px-2.5 py-1 rounded-md transition ${chartRange === val ? 'bg-teal-500 text-white font-semibold' : 'text-slate-400 hover:text-white'}`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartRange === 'live' ? metricsHistory : historyData}>
                    <defs>
                      <linearGradient id="cpuGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={isCpuHigh ? "#ef4444" : "#2dd4bf"} stopOpacity={0.4}/>
                        <stop offset="95%" stopColor={isCpuHigh ? "#ef4444" : "#2dd4bf"} stopOpacity={0.0}/>
                      </linearGradient>
                      <linearGradient id="ramGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.0}/>
                      </linearGradient>
                      <linearGradient id="diskGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#818cf8" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#818cf8" stopOpacity={0.0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="timestamp" stroke="#64748b" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} unit="%" />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#fff' }} />
                    <Area type="monotone" dataKey="cpu_percent" stroke={isCpuHigh ? "#ef4444" : "#2dd4bf"} strokeWidth={2.5} fillOpacity={1} fill="url(#cpuGradient)" name="CPU Usage %" />
                    <Area type="monotone" dataKey="ram_percent" stroke="#38bdf8" strokeWidth={2} fillOpacity={1} fill="url(#ramGradient)" name="RAM Usage %" />
                    <Area type="monotone" dataKey="disk_percent" stroke="#818cf8" strokeWidth={2} fillOpacity={1} fill="url(#diskGradient)" name="Disk %" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* 4. Storage Breakdown (OS-AWARE DYNAMIC PARTITIONS & FREE SPACE) */}
          {isWidgetAllowed('storageBreakdown') && (
            <div className="space-y-3">
              <div className="flex justify-between items-center">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                  <HardDrive className="w-4 h-4 text-indigo-400" />
                  System Storage Drive Breakdown ({selectedMachine?.os_name || 'System'})
                </h3>
                <span className="text-[11px] text-slate-400">{storageDrives.length} Partition(s) Detected</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {storageDrives.length > 0 ? (
                  storageDrives.map((drv, idx) => (
                    <div key={idx} className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 shadow-sm space-y-2">
                      <div className="flex justify-between items-center">
                        <div className="flex items-center gap-3">
                          <HardDrive className="w-9 h-9 text-indigo-400 p-2 bg-indigo-950/60 rounded-xl border border-indigo-800" />
                          <div>
                            <p className="text-xs text-slate-300 font-bold">{drv.mount} {drv.device ? `(${drv.device})` : ''}</p>
                            <p className="text-[11px] text-slate-400">Total: {drv.total_gb} GB</p>
                          </div>
                        </div>
                        <span className="text-sm font-bold text-teal-400 font-mono">{drv.percent}% Used</span>
                      </div>

                      {/* Visual Bar */}
                      <div className="w-full bg-[#0b0f19] h-2 rounded-full overflow-hidden border border-[#1e293b]">
                        <div 
                          className={`h-full transition-all duration-500 ${drv.percent > 85 ? 'bg-red-500' : drv.percent > 70 ? 'bg-amber-400' : 'bg-teal-400'}`}
                          style={{ width: `${drv.percent}%` }}
                        ></div>
                      </div>

                      <div className="flex justify-between items-center text-[11px] text-slate-400 pt-1">
                        <span>Used: <strong className="text-slate-200">{drv.used_gb} GB</strong></span>
                        <span>Remaining Free: <strong className="text-emerald-400">{drv.free_gb} GB</strong></span>
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 col-span-3 flex items-center justify-center text-slate-500 text-xs">
                    Select an active node to inspect storage drive allocations.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 5. Remote Maintenance & Command Console */}
          {nodeOffline && (
            <div className="bg-red-950/40 border border-red-800 rounded-xl px-5 py-3 text-sm text-red-300">
              <strong>{selectedMachine.hostname} is OFFLINE</strong> &mdash; its agent is not reporting, so no live data is shown.
              {selectedMachine.last_heartbeat && <span className="text-red-400/80"> Last seen: {new Date(selectedMachine.last_heartbeat).toLocaleString()}.</span>}
            </div>
          )}

          {isWidgetAllowed('remoteHub') && selectedMachine && !nodeOffline && (
            <div className="bg-[#131d31] border border-teal-800/40 rounded-xl p-5 shadow-sm space-y-4">
              <div className="flex justify-between items-center border-b border-[#1e293b] pb-3">
                <div className="flex items-center gap-2">
                  <Terminal className="w-5 h-5 text-teal-400" />
                  <h3 className="font-semibold text-white text-sm">
                    Remote Maintenance & Command Console — {selectedMachine.hostname}
                  </h3>
                </div>
                <span className="text-[11px] text-teal-400 font-mono">
                  Active Session: {selectedMachine.logged_in_user} (Elevated)
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="md:col-span-2 flex gap-2">
                  <input
                    type="text"
                    placeholder="Execute PowerShell / Bash command (e.g. ipconfig, whoami, Get-Process)..."
                    value={remoteCommand}
                    onChange={(e) => setRemoteCommand(e.target.value)}
                    className="flex-1 bg-[#0f172a] border border-[#334155] rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-teal-500 font-mono"
                  />
                  <button
                    onClick={() => handleExecuteRemoteAction("EXECUTE_SHELL", { command_str: remoteCommand })}
                    disabled={isExecutingCmd || !remoteCommand.trim() || !hasPerm('remote_ops.execute')}
                    className="bg-teal-600 hover:bg-teal-500 text-white px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5" /> Execute
                  </button>
                </div>

                <div className="flex gap-2 justify-end">
                  <button
                    onClick={() => {
                      if (window.confirm(`⚠️ Reboot remote host "${selectedMachine.hostname}"?`)) {
                        handleExecuteRemoteAction("REBOOT_SYSTEM");
                      }
                    }}
                    disabled={!hasPerm('remote_ops.execute')}
                    className="bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 transition disabled:opacity-50"
                  >
                    <Power className="w-3.5 h-3.5 text-red-400" /> Remote Reboot
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-t border-[#1e293b] pt-3">
                <span className="text-[11px] text-slate-400 font-semibold">Service control:</span>
                <input
                  type="text"
                  placeholder="Service name (e.g. nginx, sshd, Spooler)"
                  value={serviceName}
                  onChange={(e) => setServiceName(e.target.value)}
                  className="flex-1 min-w-[160px] bg-[#0f172a] border border-[#334155] rounded-lg px-3 py-2 text-xs text-white font-mono focus:outline-none focus:border-teal-500"
                />
                <button onClick={() => handleExecuteRemoteAction("SERVICE_START", { command_str: serviceName })} disabled={isExecutingCmd || !serviceName.trim() || !hasPerm('remote_ops.execute')} className="bg-emerald-700 hover:bg-emerald-600 text-white px-3 py-2 rounded-lg text-xs font-semibold disabled:opacity-50">Start</button>
                <button onClick={() => handleExecuteRemoteAction("SERVICE_STOP", { command_str: serviceName })} disabled={isExecutingCmd || !serviceName.trim() || !hasPerm('remote_ops.execute')} className="bg-amber-700 hover:bg-amber-600 text-white px-3 py-2 rounded-lg text-xs font-semibold disabled:opacity-50">Stop</button>
                <button onClick={() => handleExecuteRemoteAction("SERVICE_RESTART", { command_str: serviceName })} disabled={isExecutingCmd || !serviceName.trim() || !hasPerm('remote_ops.execute')} className="bg-teal-600 hover:bg-teal-500 text-white px-3 py-2 rounded-lg text-xs font-semibold disabled:opacity-50">Restart</button>
                <button onClick={() => handleExecuteRemoteAction("SERVICE_STATUS", { command_str: serviceName })} disabled={isExecutingCmd || !serviceName.trim() || !hasPerm('remote_ops.execute')} className="bg-slate-700 hover:bg-slate-600 text-white px-3 py-2 rounded-lg text-xs font-semibold disabled:opacity-50">Status</button>
              </div>

              {consoleOutput && (
                <div className="bg-[#0b0f19] border border-[#1e293b] rounded-xl p-4 font-mono text-xs text-slate-200">
                  <div className="flex justify-between items-center border-b border-[#1e293b] pb-2 mb-2 text-[11px] text-slate-400">
                    <span>Host Execution Output Stream</span>
                    <button onClick={() => setConsoleOutput('')} className="text-slate-500 hover:text-white">Clear</button>
                  </div>
                  <pre className="whitespace-pre-wrap max-h-48 overflow-y-auto leading-relaxed text-emerald-400">
                    {consoleOutput}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* 5b. System Health — extended telemetry (services / containers / sensors / GPU) */}
          {isWidgetAllowed('systemHealth') && (
            <div className="space-y-3">
              <div className="flex justify-between items-center">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                  <Layers className="w-4 h-4 text-teal-400" />
                  System Health — {selectedMachine?.hostname || 'No node'}
                </h3>
                <span className="text-[11px] text-slate-400">Extended telemetry</span>
              </div>

              {!extendedMetrics ? (
                <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 text-sm text-slate-500">
                  Select a node to view its services, containers, sensors and GPU.
                </div>
              ) : (() => {
                const em = extendedMetrics;
                const _hq = (healthSearch || "").toLowerCase();
                const svcItems = (em.services?.items || []).filter((x) => !_hq || (x.name || x.display_name || "").toLowerCase().includes(_hq));
                const ctnItems = (em.containers?.items || []).filter((x) => !_hq || ((x.name || "") + " " + (x.image || "")).toLowerCase().includes(_hq));
                const hasServices = !!(em.services && (svcItems.length || em.services.running));
                const hasContainers = !!(em.containers && ((em.containers.count ?? 0) || ctnItems.length));
                const hasSensors = !!(em.sensors && Object.keys(em.sensors).length);
                const hasGpu = !!(em.gpu && (em.gpu.items?.length));
                if (!hasServices && !hasContainers && !hasSensors && !hasGpu) {
                  return (
                    <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-5 text-sm text-slate-500">
                      No extended telemetry reported by this host yet (no Docker containers, hardware temperature sensors or NVIDIA GPU detected).
                    </div>
                  );
                }
                return (
                  <div className="space-y-3">
                    <div className="relative max-w-xs">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                      <input type="text" placeholder="Search services / containers..." value={healthSearch} onChange={(e) => setHealthSearch(e.target.value)} className="w-full bg-[#131d31] border border-[#334155] rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-teal-500" />
                    </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                    {hasServices && (
                      <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-2">
                        <div className="flex items-center gap-2 text-slate-300 text-xs font-bold"><Layers className="w-4 h-4 text-teal-400" /> Services</div>
                        <p className="text-2xl font-bold text-teal-400 font-mono">{em.services.running ?? svcItems.length}</p>
                        <p className="text-[11px] text-slate-400">running</p>
                        <div className="max-h-28 overflow-y-auto text-[11px] text-slate-400 space-y-0.5">
                          {svcItems.slice(0, svcShow).map((sv, i) => (<div key={i} className="truncate">{sv.name || sv.display_name}</div>))}
                        </div>
                        {svcItems.length > svcShow && (<button onClick={() => setSvcShow(svcShow + 10)} className="text-[11px] text-teal-400 hover:text-teal-300">Show more (+10)</button>)}
                      </div>
                    )}
                    {hasContainers && (
                      <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-2">
                        <div className="flex items-center gap-2 text-slate-300 text-xs font-bold"><Server className="w-4 h-4 text-indigo-400" /> Containers</div>
                        <p className="text-2xl font-bold text-indigo-400 font-mono">{em.containers.count ?? ctnItems.length}</p>
                        <p className="text-[11px] text-slate-400">running</p>
                        <div className="max-h-28 overflow-y-auto text-[11px] text-slate-400 space-y-0.5">
                          {ctnItems.slice(0, ctnShow).map((c, i) => (<div key={i} className="truncate">{c.name} <span className="text-slate-600">{c.image}</span></div>))}
                        </div>
                        {ctnItems.length > ctnShow && (<button onClick={() => setCtnShow(ctnShow + 10)} className="text-[11px] text-indigo-400 hover:text-indigo-300">Show more (+10)</button>)}
                      </div>
                    )}
                    {hasSensors && (
                      <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-2">
                        <div className="flex items-center gap-2 text-slate-300 text-xs font-bold"><Activity className="w-4 h-4 text-amber-400" /> Temperature</div>
                        <div className="max-h-32 overflow-y-auto text-[11px] text-slate-300 space-y-1">
                          {Object.entries(em.sensors).flatMap(([chip, arr]) => (arr || []).map((se, i) => (
                            <div key={chip + i} className="flex justify-between gap-2"><span className="truncate">{se.label || chip}</span><span className="font-mono text-amber-400">{se.current}&deg;C</span></div>
                          )))}
                        </div>
                      </div>
                    )}
                    {hasGpu && (
                      <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-2">
                        <div className="flex items-center gap-2 text-slate-300 text-xs font-bold"><Cpu className="w-4 h-4 text-emerald-400" /> GPU</div>
                        <div className="max-h-32 overflow-y-auto text-[11px] text-slate-300 space-y-1">
                          {(em.gpu.items || []).map((g, i) => (
                            <div key={i}><div className="truncate font-bold">{g.name}</div><div className="text-slate-400">util {g.util_percent}% &middot; {g.mem_used_mb}/{g.mem_total_mb} MB &middot; {g.temp_c}&deg;C</div></div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                  </div>
                );
              })()}
            </div>
          )}

          {/* 6. Live Process Task Manager */}
          {isWidgetAllowed('taskManager') && (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden shadow-sm">
              <div className="p-4 border-b border-[#1e293b] flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0f172a]/50">
                <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                  <Layers className="w-4 h-4 text-teal-400" /> Live Process Task Manager — {selectedMachine?.hostname || 'No node'} ({filteredProcesses.length} Running)
                </h3>

                <div className="flex flex-wrap items-center gap-2.5 w-full md:w-auto">
                  <div className="relative flex-1 md:w-64">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                    <input
                      type="text"
                      placeholder="Search process name or PID..."
                      value={procSearch}
                      onChange={(e) => setProcSearch(e.target.value)}
                      className="w-full bg-[#131d31] border border-[#334155] rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-teal-500"
                    />
                  </div>

                  <select
                    value={procSortKey}
                    onChange={(e) => setProcSortKey(e.target.value)}
                    className="bg-[#131d31] border border-[#334155] text-xs text-white rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-teal-500"
                  >
                    <option value="cpu">Sort by CPU %</option>
                    <option value="ram">Sort by RAM %</option>
                  </select>

                  <select
                    value={procSortOrder}
                    onChange={(e) => setProcSortOrder(e.target.value)}
                    className="bg-[#131d31] border border-[#334155] text-xs text-white rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-teal-500"
                  >
                    <option value="desc">⬇️ High to Low</option>
                    <option value="asc">⬆️ Low to High</option>
                  </select>
                </div>
              </div>

              <div className="overflow-x-auto max-h-96 overflow-y-auto">
                <table className="w-full text-left text-sm text-slate-300">
                  <thead className="bg-[#0f172a] text-xs text-slate-400 uppercase border-b border-[#1e293b] sticky top-0 z-10">
                    <tr>
                      <th className="px-6 py-3">Process Name</th>
                      <th className="px-6 py-3">PID</th>
                      <th className="px-6 py-3">CPU Usage</th>
                      <th className="px-6 py-3">RAM Usage</th>
                      <th className="px-6 py-3">Process State</th>
                      <th className="px-6 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1e293b]">
                    {filteredProcesses.map((p, idx) => (
                      <tr key={idx} className="hover:bg-[#1e293b]/60 transition">
                        <td className="px-6 py-3 font-medium text-white">{p.name}</td>
                        <td className="px-6 py-3 font-mono text-xs text-slate-400">{p.pid}</td>
                        <td className="px-6 py-3 font-semibold text-teal-400">{p.cpu_percent}%</td>
                        <td className="px-6 py-3 text-sky-400">{p.memory_percent}%</td>
                        <td className="px-6 py-3">
                          <span className="px-2 py-0.5 rounded text-[11px] font-semibold bg-slate-800 text-slate-300">
                            {p.status}
                          </span>
                        </td>
                        <td className="px-6 py-3 text-right">
                          <button
                            onClick={() => handleKillProcess(p.pid, pname)}
                            disabled={!hasPerm('processes.kill')}
                            className="text-xs bg-red-950/80 hover:bg-red-900 text-red-300 border border-red-800 px-3 py-1 rounded transition inline-flex items-center gap-1.5 disabled:opacity-40"
                          >
                            <Trash2 className="w-3 h-3 text-red-400" /> End Process Tree
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 6a. System Health Diagnosis - why is it slow / hanging */}
          {selectedMachine && (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden shadow-sm">
              <div className="p-4 border-b border-[#1e293b] flex flex-col md:flex-row justify-between items-start md:items-center gap-3 bg-[#0f172a]/50">
                <div>
                  <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                    <Activity className="w-4 h-4 text-rose-400" /> System Health Diagnosis &mdash; {selectedMachine.hostname}
                  </h3>
                  <p className="text-[11px] text-slate-400 mt-1">Finds why a node feels slow or hangs &mdash; including causes the overview misses (disk I/O, per-core load, hung apps).</p>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  <button onClick={runDiagnose} disabled={diagnosing || !hasPerm('incidents.analyze')}
                    className="bg-rose-700 hover:bg-rose-600 text-white text-xs font-semibold px-3 py-1.5 rounded-lg disabled:opacity-50 whitespace-nowrap">
                    {diagnosing ? 'Diagnosing...' : '\U0001FA7A Diagnose Slowness'}
                  </button>
                  <button onClick={() => handleExecuteRemoteAction('DIAGNOSE_SYSTEM')} disabled={isExecutingCmd || !hasPerm('remote_ops.execute')}
                    className="bg-slate-700 hover:bg-slate-600 text-white text-xs font-semibold px-3 py-1.5 rounded-lg disabled:opacity-50 whitespace-nowrap">
                    {isExecutingCmd ? 'Scanning...' : '⚡ Live deep scan'}
                  </button>
                </div>
              </div>
              {diagnosis && (
                <div className="px-5 py-4 space-y-3">
                  <div className="flex flex-wrap gap-2 text-[11px]">
                    <span className="px-2 py-0.5 rounded bg-[#0f172a] text-slate-300 border border-[#1e293b]">CPU {diagnosis.host?.cpu ?? '—'}%</span>
                    <span className="px-2 py-0.5 rounded bg-[#0f172a] text-slate-300 border border-[#1e293b]">RAM {diagnosis.host?.ram ?? '—'}%</span>
                    <span className="px-2 py-0.5 rounded bg-[#0f172a] text-slate-300 border border-[#1e293b]">Disk {diagnosis.host?.disk ?? '—'}%</span>
                    <span className="px-2 py-0.5 rounded bg-[#0f172a] text-slate-400 border border-[#1e293b]">{diagnosis.process_count ?? 0} processes</span>
                  </div>
                  <div>
                    <div className="text-xs uppercase tracking-wide text-rose-300 font-semibold mb-1">AI Root Cause</div>
                    <p className="text-sm text-slate-200">{diagnosis.root_cause?.probable_cause}</p>
                    {diagnosis.root_cause?.observed_facts?.length > 0 && (
                      <ul className="mt-1 list-disc list-inside text-xs text-slate-400 space-y-0.5">
                        {diagnosis.root_cause.observed_facts.map((f, i) => <li key={i}>{f}</li>)}
                      </ul>
                    )}
                    <div className="text-[10px] text-slate-500 mt-1">engine: {diagnosis.root_cause?.model_name}</div>
                  </div>
                  {diagnosis.findings?.length > 0 && (
                    <div>
                      <div className="text-xs uppercase tracking-wide text-slate-400 font-semibold mb-1">Findings</div>
                      <div className="space-y-1.5">
                        {diagnosis.findings.map((f, i) => {
                          const c = f.severity === 'high' ? 'text-red-400 border-red-800 bg-red-950' : f.severity === 'medium' ? 'text-amber-400 border-amber-800 bg-amber-950' : 'text-slate-300 border-slate-700 bg-slate-800';
                          return (
                            <div key={i} className="flex items-start gap-2">
                              <span className={`mt-0.5 px-2 py-0.5 rounded text-[10px] font-semibold border ${c}`}>{(f.severity || '').toUpperCase()}</span>
                              <div><p className="text-sm text-slate-200">{f.title}</p><p className="text-xs text-slate-500">{f.detail}</p></div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                  <div>
                    <div className="text-xs uppercase tracking-wide text-rose-300 font-semibold mb-1">Suggested Fixes ({diagnosis.fixes?.length || 0}) &mdash; review, then Apply</div>
                    {(!diagnosis.fixes || diagnosis.fixes.length === 0) && <p className="text-xs text-slate-500">No stored signal explains the slowness. Run a Live deep scan to measure disk I/O and per-core load.</p>}
                    <div className="space-y-2">
                      {(diagnosis.fixes || []).map((fx, i) => {
                        const sev = fx.severity === 'high' ? 'text-red-400 border-red-800 bg-red-950' : fx.severity === 'medium' ? 'text-amber-400 border-amber-800 bg-amber-950' : 'text-slate-300 border-slate-700 bg-slate-800';
                        const riskBadge = fx.risk === 'high' ? 'bg-red-900 text-red-300' : fx.risk === 'medium' ? 'bg-amber-900 text-amber-300' : 'bg-slate-700 text-slate-300';
                        return (
                          <div key={i} className="border border-[#1e293b] rounded-lg p-3 bg-[#131d31]">
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex-1">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${sev}`}>{(fx.severity || '').toUpperCase()}</span>
                                  <span className="text-sm font-medium text-white">{fx.title}</span>
                                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${riskBadge}`}>risk: {fx.risk}</span>
                                </div>
                                <p className="text-xs text-slate-400 mt-1">{fx.rationale}</p>
                                {fx.command_preview && <div className="text-[11px] font-mono text-emerald-300 mt-1">{fx.command_preview}</div>}
                              </div>
                              {fx.action && hasPerm('remote_ops.execute') && (
                                <button onClick={() => { if (window.confirm(`Apply this fix on ${diagnosis.hostname}?\n\n${fx.title}`)) handleExecuteRemoteAction(fx.action.command_type, { pid: fx.action.pid, command_str: fx.action.command_str }); }}
                                  disabled={isExecutingCmd}
                                  className="shrink-0 bg-rose-700 hover:bg-rose-600 text-white text-xs font-semibold px-3 py-1.5 rounded-lg disabled:opacity-50">Apply</button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                  {(isExecutingCmd || (consoleOutput && consoleOutput.length > 0)) && (
                    <pre className="mt-1 text-[11px] text-slate-300 bg-black/40 rounded p-2 whitespace-pre-wrap break-words max-h-48 overflow-y-auto">{consoleOutput}</pre>
                  )}
                </div>
              )}
              {!diagnosis && (
                <div className="px-5 py-5 text-xs text-slate-500">Click <span className="text-rose-300">Diagnose Slowness</span> for an instant root-cause read from the latest telemetry, or <span className="text-slate-300">Live deep scan</span> to measure disk I/O and per-core load on the machine right now.</div>
              )}
            </div>
          )}

          {/* 6b. Application Monitor (per-app state + why heavy) */}
          {isWidgetAllowed('taskManager') && appMonitor && (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden shadow-sm">
              <div className="p-4 border-b border-[#1e293b] flex flex-col md:flex-row justify-between items-start md:items-center gap-3 bg-[#0f172a]/50">
                <div>
                  <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                    <Layers className="w-4 h-4 text-indigo-400" /> Application Monitor — {appMonitor.hostname || selectedMachine?.hostname || 'No node'}
                  </h3>
                  <div className="flex flex-wrap gap-2 mt-2 text-[11px]">
                    <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800">Active: {appMonitor.summary?.active ?? 0}</span>
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">Idle: {appMonitor.summary?.idle ?? 0}</span>
                    <span className="px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800">Unresponsive: {appMonitor.summary?.unresponsive ?? 0}</span>
                    <span className="px-2 py-0.5 rounded bg-[#0f172a] text-slate-400 border border-[#1e293b]">{appMonitor.summary?.apps ?? 0} apps</span>
                    {appMonitor.as_of && <span className="text-slate-500">as of {new Date(appMonitor.as_of).toLocaleTimeString()}</span>}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2.5 w-full md:w-auto">
                  <div className="relative flex-1 md:w-56">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                    <input type="text" placeholder="Search application..." value={appMonSearch}
                      onChange={(e) => setAppMonSearch(e.target.value)}
                      className="w-full bg-[#131d31] border border-[#334155] rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500" />
                  </div>
                  <select value={appMonState} onChange={(e) => setAppMonState(e.target.value)}
                    className="bg-[#131d31] border border-[#334155] text-xs text-white rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-indigo-500">
                    <option value="all">All states</option>
                    <option value="active">Active</option>
                    <option value="idle">Idle</option>
                    <option value="unresponsive">Unresponsive</option>
                  </select>
                  <button onClick={runAppAnalysis} disabled={analyzingApp || !hasPerm('incidents.analyze')}
                    className="bg-indigo-700 hover:bg-indigo-600 text-white text-xs font-semibold px-3 py-1.5 rounded-lg disabled:opacity-50 whitespace-nowrap">
                    {analyzingApp ? 'Analyzing...' : '🤖 Analyze with AI'}
                  </button>
                </div>
              </div>
              {appAnalysis && (
                <div className="px-5 py-4 border-b border-[#1e293b] bg-[#0b1322] space-y-3">
                  <div>
                    <div className="text-xs uppercase tracking-wide text-indigo-300 font-semibold mb-1">AI Root Cause</div>
                    <p className="text-sm text-slate-200">{appAnalysis.root_cause?.probable_cause}</p>
                    {appAnalysis.root_cause?.observed_facts?.length > 0 && (
                      <ul className="mt-1 list-disc list-inside text-xs text-slate-400 space-y-0.5">
                        {appAnalysis.root_cause.observed_facts.map((f, i) => <li key={i}>{f}</li>)}
                      </ul>
                    )}
                    <div className="text-[10px] text-slate-500 mt-1">engine: {appAnalysis.root_cause?.model_name}</div>
                  </div>
                  <div>
                    <div className="text-xs uppercase tracking-wide text-indigo-300 font-semibold mb-1">Suggested Fixes ({appAnalysis.fixes?.length || 0}) — review, then Apply</div>
                    {(!appAnalysis.fixes || appAnalysis.fixes.length === 0) && <p className="text-xs text-slate-500">No action needed — nothing is consuming excessive resources.</p>}
                    <div className="space-y-2">
                      {(appAnalysis.fixes || []).map((fx, i) => {
                        const sev = fx.severity === 'high' ? 'text-red-400 border-red-800 bg-red-950' : fx.severity === 'medium' ? 'text-amber-400 border-amber-800 bg-amber-950' : 'text-slate-300 border-slate-700 bg-slate-800';
                        const riskBadge = fx.risk === 'high' ? 'bg-red-900 text-red-300' : fx.risk === 'medium' ? 'bg-amber-900 text-amber-300' : 'bg-slate-700 text-slate-300';
                        return (
                          <div key={i} className="border border-[#1e293b] rounded-lg p-3 bg-[#131d31]">
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex-1">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${sev}`}>{(fx.severity || '').toUpperCase()}</span>
                                  <span className="text-sm font-medium text-white">{fx.title}</span>
                                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${riskBadge}`}>risk: {fx.risk}</span>
                                </div>
                                <p className="text-xs text-slate-400 mt-1">{fx.rationale}</p>
                                {fx.command_preview && <div className="text-[11px] font-mono text-emerald-300 mt-1">{fx.command_preview}</div>}
                              </div>
                              {fx.action && hasPerm('remote_ops.execute') && (
                                <button onClick={() => { if (window.confirm(`Apply this fix on ${appAnalysis.hostname}?\n\n${fx.title}`)) handleExecuteRemoteAction(fx.action.command_type, { pid: fx.action.pid, command_str: fx.action.command_str }); }}
                                  disabled={isExecutingCmd}
                                  className="shrink-0 bg-indigo-700 hover:bg-indigo-600 text-white text-xs font-semibold px-3 py-1.5 rounded-lg disabled:opacity-50">Apply</button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                    {isExecutingCmd || (consoleOutput && consoleOutput.includes('Output from')) ? (
                      <pre className="mt-2 text-[11px] text-slate-300 bg-black/40 rounded p-2 whitespace-pre-wrap break-words max-h-40 overflow-y-auto">{consoleOutput}</pre>
                    ) : null}
                  </div>
                </div>
              )}
              <div className="overflow-x-auto max-h-96 overflow-y-auto">
                <table className="w-full text-left text-sm text-slate-300">
                  <thead className="bg-[#0f172a] text-xs text-slate-400 uppercase border-b border-[#1e293b] sticky top-0 z-10">
                    <tr>
                      <th className="px-5 py-3">Application</th>
                      <th className="px-5 py-3">State</th>
                      <th className="px-5 py-3">Instances</th>
                      <th className="px-5 py-3">CPU</th>
                      <th className="px-5 py-3">RAM</th>
                      <th className="px-5 py-3">Why it is heavy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1e293b]">
                    {(appMonitor.apps || [])
                      .filter(a => appMonState === 'all' || a.state === appMonState)
                      .filter(a => !appMonSearch || (a.app || '').toLowerCase().includes(appMonSearch.toLowerCase()) || (a.process || '').toLowerCase().includes(appMonSearch.toLowerCase()))
                      .map((a, idx) => {
                        const sBadge = a.state === 'unresponsive'
                          ? 'bg-red-950 text-red-400 border-red-800 animate-pulse'
                          : a.state === 'active' ? 'bg-emerald-950 text-emerald-400 border-emerald-800'
                          : 'bg-slate-800 text-slate-300 border-slate-700';
                        return (
                          <tr key={idx} className={`hover:bg-[#1e293b]/60 transition ${a.heavy ? 'bg-amber-950/10' : ''}`}>
                            <td className="px-5 py-3 font-medium text-white">
                              {a.app}
                              <div className="text-[10px] text-slate-500 font-mono">{a.process}</div>
                            </td>
                            <td className="px-5 py-3">
                              <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${sBadge}`}>
                                {a.state === 'unresponsive' ? 'Not Responding' : a.state.charAt(0).toUpperCase() + a.state.slice(1)}
                              </span>
                            </td>
                            <td className="px-5 py-3 font-mono text-xs text-slate-400">{a.instances}</td>
                            <td className="px-5 py-3 font-semibold text-teal-400">{a.cpu_percent}%</td>
                            <td className="px-5 py-3 text-sky-400">{a.mem_percent}%</td>
                            <td className="px-5 py-3 text-xs text-slate-400 max-w-md">
                              {a.reasons && a.reasons.length > 0
                                ? <ul className="list-disc list-inside space-y-0.5">{a.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
                                : <span className="text-slate-600">—</span>}
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 7. Node Inventory Table WITH VISUAL HIGHLIGHT ON INSPECT */}
          {isWidgetAllowed('nodeInventory') && (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden shadow-sm">
              <div className="p-4 border-b border-[#1e293b] flex justify-between items-center bg-[#0f172a]/50">
                <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                  <Server className="w-4 h-4 text-slate-400" /> Infrastructure Node Inventory ({filteredMachines.length})
                </h3>
                {hasPerm('agents.manage') && (
                  <button onClick={pushAgentUpdate} disabled={pushingUpdate}
                    title="Download the latest agent to every PC and restart it (auto within ~10s)"
                    className="bg-indigo-700 hover:bg-indigo-600 text-white text-xs font-semibold px-3 py-1.5 rounded-lg disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap">
                    <RefreshCw className="w-3.5 h-3.5" /> {pushingUpdate ? 'Pushing...' : 'Push update to all agents'}
                  </button>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm text-slate-300">
                  <thead className="bg-[#0f172a] text-xs text-slate-400 uppercase border-b border-[#1e293b]">
                    <tr>
                      <th className="px-6 py-3">Hostname & Active User</th>
                      <th className="px-6 py-3">Agent ID</th>
                      <th className="px-6 py-3">OS Platform</th>
                      <th className="px-6 py-3">Physical MAC</th>
                      <th className="px-6 py-3">Health Status</th>
                      <th className="px-6 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1e293b]">
                    {filteredMachines.map((m) => {
                      const isSelected = selectedMachine && selectedMachine.id === m.id;
                      return (
                        <tr key={m.id} className={`transition ${
                          isSelected ? 'bg-teal-950/40 border-l-4 border-teal-400' : 'hover:bg-[#1e293b]/60'
                        }`}>
                          <td className="px-6 py-3.5 font-medium text-white flex items-center gap-2">
                            {isSelected && <CheckSquare className="w-4 h-4 text-teal-400 animate-pulse" />}
                            <div>
                              {m.hostname}
                              <div className="text-[11px] text-slate-400">User: {m.logged_in_user || 'System'}</div>
                            </div>
                          </td>
                          <td className="px-6 py-3.5 font-mono text-xs text-slate-400">{m.agent_id}</td>
                          <td className="px-6 py-3.5">{m.os_name} ({m.architecture})</td>
                          <td className="px-6 py-3.5 font-mono text-xs text-teal-300">
                            {m.mac_address || <span className="text-slate-500 italic">Not Registered</span>}
                          </td>
                          <td className="px-6 py-3.5">
                            <span className={`px-2.5 py-0.5 rounded text-xs font-semibold ${
                              m.status === 'HEALTHY' ? 'bg-emerald-950 text-emerald-400 border border-emerald-800' : m.status === 'WARNING' ? 'bg-amber-950 text-amber-400 border border-amber-800' : 'bg-red-950 text-red-400 border border-red-800'
                            }`}>
                              {m.status}
                            </span>
                            {m.removal_pending && (
                              <span className="ml-2 px-2 py-0.5 rounded text-[11px] font-semibold bg-amber-950 text-amber-400 border border-amber-800">Removal pending</span>
                            )}
                          </td>
                          <td className="px-6 py-3.5 text-right">
                            <button
                              onClick={() => {
                                setSelectedMachine(m);
                                showToast(`[+] Now Inspecting Node: ${m.hostname}`);
                              }}
                              className={`text-xs px-3.5 py-1.5 rounded-lg border font-semibold transition ${
                                isSelected ? 'bg-teal-600 text-white border-teal-400 shadow-md' : 'bg-teal-950 text-teal-400 border-teal-800 hover:bg-teal-900'
                              }`}
                            >
                              {isSelected ? '✓ Inspecting' : 'Inspect'}
                            </button>
                                                      {hasPerm('agents.manage') && (
                              <button
                                onClick={() => deleteMachine(m, !!m.removal_pending)}
                                title={m.removal_pending ? 'Remove from the dashboard now, without waiting for the agent' : 'Remove this node and uninstall its agent'}
                                className="ml-2 text-xs px-3 py-1.5 rounded-lg border font-semibold transition bg-red-950 text-red-400 border-red-800 hover:bg-red-900"
                              >
                                {m.removal_pending ? 'Force remove' : 'Remove'}
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 8. Operational Incidents & AI RCA Diagnostic Table */}
          {isWidgetAllowed('incidentsTable') && (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden shadow-sm">
              <div className="px-6 py-4 border-b border-[#1e293b] flex justify-between items-center">
                <div>
                  <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400" /> Operational Incidents & AI RCA Diagnostic ({filteredIncidents.length})
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">Automated telemetry anomalies and AI root cause post-mortem generator</p>
                  <button
                    onClick={runDiagnosticScan}
                    disabled={scanning || !selectedMachine || !hasPerm('incidents.analyze')}
                    className="mt-2 bg-teal-600 hover:bg-teal-500 disabled:opacity-50 text-white text-xs font-semibold px-3 py-1.5 rounded-lg inline-flex items-center gap-1.5"
                  >
                    {scanning ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
                    {scanning ? 'Scanning...' : `Run Diagnostic Scan${selectedMachine ? ' - ' + selectedMachine.hostname : ' (select a node)'}`}
                  </button>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => setIncidentStatusFilter('ALL')}
                    className={`text-xs px-2.5 py-1 rounded ${incidentStatusFilter === 'ALL' ? 'bg-teal-600 text-white' : 'text-slate-400'}`}
                  >
                    All
                  </button>
                  <button
                    onClick={() => setIncidentStatusFilter('OPEN')}
                    className={`text-xs px-2.5 py-1 rounded ${incidentStatusFilter === 'OPEN' ? 'bg-amber-600 text-white' : 'text-slate-400'}`}
                  >
                    Open
                  </button>
                  <button
                    onClick={() => setIncidentStatusFilter('RESOLVED')}
                    className={`text-xs px-2.5 py-1 rounded ${incidentStatusFilter === 'RESOLVED' ? 'bg-emerald-600 text-white' : 'text-slate-400'}`}
                  >
                    Resolved
                  </button>
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm text-slate-300">
                  <thead className="bg-[#0f172a] text-xs text-slate-400 uppercase border-b border-[#1e293b]">
                    <tr>
                      <th className="px-6 py-3">Code</th>
                      <th className="px-6 py-3">Target Host</th>
                      <th className="px-6 py-3">Status</th>
                      <th className="px-6 py-3">Problem Title</th>
                      <th className="px-6 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1e293b]">
                    {filteredIncidents.map((inc) => (
                      <tr key={inc.id} className="hover:bg-[#1e293b]/60 transition">
                        <td className="px-6 py-4 font-mono font-bold text-teal-400 text-xs">{inc.incident_code}</td>
                        <td className="px-6 py-4">{inc.machine_hostname}</td>
                        <td className="px-6 py-4">
                          <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${
                            inc.status === 'RESOLVED' ? 'bg-emerald-950 text-emerald-400 border-emerald-800' : 'bg-amber-950 text-amber-400 border-amber-800'
                          }`}>
                            {inc.status}
                          </span>
                        </td>
                        <td className="px-6 py-4 text-xs">{inc.title}</td>
                        <td className="px-6 py-4 text-right space-x-2">
                          <button 
                            onClick={() => handleAnalyzeWithAI(inc.id)}
                            disabled={!hasPerm('incidents.analyze')}
                            className="text-xs bg-teal-950 hover:bg-teal-900 text-teal-300 border border-teal-700 px-3 py-1 rounded disabled:opacity-40"
                          >
                            AI RCA
                          </button>
                          <button 
                            onClick={() => handleDownloadPDF(inc.id, inc.incident_code)}
                            disabled={!hasPerm('incidents.export')}
                            className="text-xs bg-blue-950 hover:bg-blue-900 text-blue-300 border border-blue-700 px-3 py-1 rounded disabled:opacity-40"
                          >
                            PDF
                          </button>
                          {inc.status !== 'RESOLVED' && hasPerm('incidents.resolve') && (
                            <button 
                              onClick={() => { setResolvingIncident(inc); setResolutionText(''); }}
                              className="text-xs bg-emerald-950 hover:bg-emerald-900 text-emerald-400 border border-emerald-800 px-3 py-1 rounded"
                            >
                              Resolve
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {scanReport && (
            <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4" onClick={() => setScanReport(null)}>
              <div className="bg-[#0f172a] border border-[#1e293b] rounded-2xl w-full max-w-3xl max-h-[85vh] overflow-y-auto shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="flex justify-between items-center px-5 py-3 border-b border-[#1e293b] sticky top-0 bg-[#0f172a] z-10">
                  <h3 className="font-semibold text-white text-sm flex items-center gap-2"><Sparkles className="w-4 h-4 text-teal-400" /> AI Diagnostic Report &mdash; {scanReport.hostname}</h3>
                  <button onClick={() => setScanReport(null)} className="text-slate-400 hover:text-white text-xl leading-none">&times;</button>
                </div>
                <div className="p-5 space-y-4">
                  <div className="flex flex-wrap gap-2 text-[11px] font-semibold">
                    {['CRITICAL','HIGH','MEDIUM','LOW'].map((k) => (
                      <span key={k} className={`px-2.5 py-1 rounded border ${SEV_STYLE[k]}`}>{k}: {scanReport.counts?.[k] ?? 0}</span>
                    ))}
                    <span className="px-2.5 py-1 rounded border border-slate-700 text-slate-300">{scanReport.incidents_created || 0} incident(s) raised</span>
                  </div>

                  {scanReport.healthy ? (
                    <div className="bg-emerald-950/40 border border-emerald-800 text-emerald-300 text-sm rounded-xl p-4">&#10003; No problems detected. This node is within normal thresholds.</div>
                  ) : (
                    <div className="space-y-2">
                      <h4 className="text-xs uppercase tracking-wider text-slate-400">Findings ({scanReport.findings.length})</h4>
                      {scanReport.findings.map((f, i) => (
                        <div key={i} className="bg-[#131d31] border border-[#1e293b] rounded-xl p-3 space-y-1.5">
                          <div className="flex items-center gap-2">
                            <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${SEV_STYLE[f.severity]}`}>{f.severity}</span>
                            <span className="text-slate-200 text-sm font-semibold">{f.title}</span>
                            <span className="text-[10px] text-slate-500 ml-auto">{f.category}</span>
                          </div>
                          <p className="text-xs text-slate-400">{f.detail}</p>
                          {(f.remediation || []).length > 0 && (
                            <div className="space-y-1">
                              {f.remediation.map((cmd, j) => (
                                <div key={j} className="flex items-center gap-2 bg-[#0b0f19] border border-[#1e293b] rounded px-2 py-1">
                                  <code className="text-[11px] text-emerald-400 font-mono flex-1 break-all">{cmd}</code>
                                  <button onClick={() => { setRemoteCommand(cmd); setScanReport(null); showToast('Command loaded into the Remote Console'); }} className="text-[10px] bg-teal-700 hover:bg-teal-600 text-white px-2 py-0.5 rounded whitespace-nowrap">Use in console</button>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {scanReport.ai_rca && (
                    <div className="bg-[#131d31] border border-teal-800/40 rounded-xl p-4 space-y-2">
                      <h4 className="text-xs uppercase tracking-wider text-teal-400 flex items-center gap-2"><Sparkles className="w-3.5 h-3.5" /> AI Root-Cause &amp; Fix <span className="text-[10px] text-slate-500 normal-case lowercase">({scanReport.ai_rca.model_name})</span></h4>
                      <p className="text-sm text-slate-200">{scanReport.ai_rca.probable_cause}</p>
                      {(scanReport.ai_rca.recommended_actions || []).length > 0 && (
                        <div>
                          <p className="text-[11px] text-slate-400 font-semibold mt-1">Recommended actions</p>
                          <ul className="list-disc list-inside text-xs text-slate-300 space-y-0.5">
                            {scanReport.ai_rca.recommended_actions.map((a, i) => (<li key={i} className="break-all">{a}</li>))}
                          </ul>
                        </div>
                      )}
                      {(scanReport.ai_rca.preventive_actions || []).length > 0 && (
                        <div>
                          <p className="text-[11px] text-slate-400 font-semibold mt-1">Preventive</p>
                          <ul className="list-disc list-inside text-xs text-slate-400 space-y-0.5">
                            {scanReport.ai_rca.preventive_actions.map((a, i) => (<li key={i}>{a}</li>))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}
                  <p className="text-[10px] text-slate-500">Runs entirely on your local AI engine &mdash; no data leaves your network, and no ChatGPT / Gemini account is needed.</p>
                </div>
              </div>
            </div>
          )}
        </main>
      )}

      {/* VIEW: ASSET AUDIT / NETWORK DISCOVERY */}
      {activeView === 'ASSETS' && (
        <div className="p-6 space-y-5 max-w-7xl mx-auto">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2"><Radio className="w-5 h-5 text-teal-400" /> Asset Audit &mdash; Network Discovery</h2>
              <p className="text-xs text-slate-400 mt-1">Scan the local network to inventory every connected device &mdash; routers, servers, PCs, VMs and mobiles.</p>
            </div>
            <div className="flex items-center gap-2">
              {hasPerm('network.manage') && (<><input value={scanSubnet} onChange={(e) => setScanSubnet(e.target.value)} placeholder="Auto (e.g. 192.168.1.0/24)" className="bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-2 w-56 focus:outline-none focus:border-teal-500" />
              <button onClick={() => runNetworkScan()} disabled={isScanning} className="bg-teal-600 hover:bg-teal-500 disabled:opacity-50 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2 whitespace-nowrap">
                {isScanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Radio className="w-4 h-4" />} {isScanning ? 'Scanning...' : 'Scan Network'}
              </button></>)}
              <button onClick={exportCSV} className="bg-slate-700 hover:bg-slate-600 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2 whitespace-nowrap">
                <FileDown className="w-4 h-4" /> Export CSV
              </button>
            </div>
          </div>

          {scanMsg && <div className="text-xs text-slate-300 bg-[#0f172a] border border-[#1e293b] rounded-lg px-4 py-2">{scanMsg}</div>}

          <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-3">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Saved Ranges</h3>
              <div className="flex items-center gap-2">
                {hasPerm('network.manage') && (<><input value={newRangeName} onChange={(e) => setNewRangeName(e.target.value)} placeholder="Name (e.g. Server LAN)" className="bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-1.5 w-44 focus:outline-none focus:border-teal-500" />
                <button onClick={saveRange} className="bg-slate-700 hover:bg-slate-600 text-white text-xs px-3 py-1.5 rounded-lg whitespace-nowrap">Save current range</button></>)}
              </div>
            </div>
            {savedRanges.length === 0 ? (
              <p className="text-[11px] text-slate-500">No saved ranges yet. Type a range in the box above, give it a name, then click "Save current range".</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {savedRanges.map((r) => (
                  <div key={r.id} className="flex items-center gap-2 bg-[#0f172a] border border-[#1e293b] rounded-lg px-3 py-1.5 text-xs">
                    <button onClick={() => scanRange(r.target)} className="text-teal-400 hover:text-teal-300 font-medium">{r.name}</button>
                    <span className="text-slate-500 font-mono">{r.target}</span>
                    {hasPerm('network.manage') && <button onClick={() => deleteRange(r.id)} className="text-rose-400 hover:text-rose-300 font-bold">&times;</button>}
                  </div>
                ))}
              </div>
            )}
          </div>

          {[...new Set(networkDevices.map((d) => d.source_subnet).filter(Boolean))].length > 1 && (
            <div className="flex flex-wrap gap-2 items-center">
              <span className="text-[10px] uppercase tracking-wider text-slate-500 mr-1">Range:</span>
              {['ALL', ...new Set(networkDevices.map((d) => d.source_subnet).filter(Boolean))].map((rg) => {
                const cnt = rg === 'ALL' ? networkDevices.length : networkDevices.filter((d) => (d.source_subnet || '') === rg).length;
                return (
                  <button
                    key={rg}
                    onClick={() => setRangeFilter(rg)}
                    className={`text-xs px-3 py-1.5 rounded-lg border transition ${rangeFilter === rg ? 'bg-indigo-600 border-indigo-500 text-white font-semibold' : 'bg-[#131d31] border-[#1e293b] text-slate-400 hover:text-white'}`}
                  >
                    {rg === 'ALL' ? 'All Ranges' : rg} <span className="ml-1 opacity-70">({cnt})</span>
                  </button>
                );
              })}
            </div>
          )}

          <div className="flex flex-wrap gap-2 items-center">
            <span className="text-[10px] uppercase tracking-wider text-slate-500 mr-1">Type:</span>
            {[['ALL', 'All'], ['COMPUTER', 'Computers'], ['MOBILE', 'Mobiles'], ['NETWORK', 'Network'], ['VM', 'VMs'], ['IOT', 'IoT'], ['OTHER', 'Other']].map(([key, label]) => {
              const cnt = key === 'ALL' ? networkDevices.length : networkDevices.filter((d) => catOf(d.device_type) === key).length;
              return (
                <button
                  key={key}
                  onClick={() => setDeviceFilter(key)}
                  className={`text-xs px-3 py-1.5 rounded-lg border transition ${deviceFilter === key ? 'bg-teal-600 border-teal-500 text-white font-semibold' : 'bg-[#131d31] border-[#1e293b] text-slate-400 hover:text-white'}`}
                >
                  {label} <span className="ml-1 opacity-70">({cnt})</span>
                </button>
              );
            })}
          </div>

          <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-[#0f172a] text-slate-400 uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="text-left px-4 py-3">St</th>
                    <th className="text-left px-4 py-3">IP Address</th>
                    <th className="text-left px-4 py-3">MAC</th>
                    <th className="text-left px-4 py-3">Vendor</th>
                    <th className="text-left px-4 py-3">Device Type</th>
                    <th className="text-left px-4 py-3">OS</th>
                    <th className="text-left px-4 py-3">Hostname</th>
                    <th className="text-left px-4 py-3">Open Ports / Services</th>
                    <th className="text-left px-4 py-3">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1e293b]">
                  {filteredDevices.length === 0 ? (
                    <tr><td colSpan={9} className="px-4 py-8 text-center text-slate-500">{networkDevices.length === 0 ? 'No devices yet. Click "Scan Network" to discover assets on your LAN.' : 'No devices in this category.'}</td></tr>
                  ) : filteredDevices.map((d) => (
                    <tr key={d.id} className="hover:bg-[#0f172a]/40">
                      <td className="px-4 py-2.5"><span className={`inline-block w-2 h-2 rounded-full ${d.is_online ? 'bg-emerald-400' : 'bg-slate-600'}`}></span></td>
                      <td className="px-4 py-2.5 font-mono text-teal-300">{d.ip_address}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{d.mac_address}</td>
                      <td className="px-4 py-2.5 text-slate-300">{d.vendor}</td>
                      <td className="px-4 py-2.5 text-slate-300">{d.device_type}</td>
                      <td className="px-4 py-2.5 text-slate-400">{d.os_guess || '—'}</td>
                      <td className="px-4 py-2.5 text-slate-400">{d.hostname || '—'}</td>
                      <td className="px-4 py-2.5 text-slate-400 font-mono text-[10px] max-w-xs truncate" title={d.open_ports || ''}>{d.open_ports || '—'}</td>
                      <td className="px-4 py-2.5 text-slate-500">{d.last_seen ? new Date(d.last_seen).toLocaleString() : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {activeView === 'INV_ASSETS' && (
        <div className="px-6 pt-5 max-w-full mx-auto flex items-center gap-2 flex-wrap">
          <span className="text-[10px] uppercase tracking-wider text-slate-500 mr-1">Show:</span>
          {[['BOTH', 'Both'], ['INVENTORY', 'Inventory'], ['REGISTER', 'Asset Register']].map(([k, l]) => (
            <button key={k} onClick={() => setInvAssetTab(k)} className={`text-xs px-4 py-1.5 rounded-lg border transition ${invAssetTab === k ? 'bg-teal-600 border-teal-500 text-white font-semibold' : 'bg-[#131d31] border-[#1e293b] text-slate-400 hover:text-white'}`}>{l}</button>
          ))}
        </div>
      )}

      {/* VIEW: INVENTORY (OCS-style hardware + software) */}
      {activeView === 'INV_ASSETS' && (invAssetTab === 'INVENTORY' || invAssetTab === 'BOTH') && (
        <div className="p-6 space-y-5 max-w-7xl mx-auto">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2"><HardDrive className="w-5 h-5 text-teal-400" /> Machine Inventory</h2>
              <p className="text-xs text-slate-400 mt-1">Detailed hardware and the full installed-software list for each agent, plus a fleet-wide software search.</p>
            </div>
            <AgentDownload token={token} notify={showToast} />
          </div>

          {/* global software search */}
          <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Fleet Software Search</h3>
            <div className="flex items-center gap-2">
              <input value={softwareQuery} onChange={(e) => setSoftwareQuery(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && searchSoftware()} placeholder="Find which machines have a package, e.g. nginx, python3, chrome" className="flex-1 bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-teal-500" />
              <button onClick={searchSoftware} className="bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2"><Search className="w-4 h-4" /> Search</button>
            </div>
            {softwareResults.length > 0 && (
              <div className="max-h-56 overflow-y-auto border border-[#1e293b] rounded-lg">
                <table className="w-full text-xs">
                  <thead className="bg-[#0f172a] text-slate-400 uppercase text-[10px]"><tr><th className="text-left px-3 py-2">Machine</th><th className="text-left px-3 py-2">Package</th><th className="text-left px-3 py-2">Version</th></tr></thead>
                  <tbody className="divide-y divide-[#1e293b]">
                    {softwareResults.map((r, i) => (
                      <tr key={i}><td className="px-3 py-1.5 text-teal-300">{r.hostname}</td><td className="px-3 py-1.5 text-slate-300">{r.name}</td><td className="px-3 py-1.5 font-mono text-slate-400">{r.version}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* per-machine inventory */}
          <div className="flex items-center gap-3">
            <label className="text-xs text-slate-400">Machine:</label>
            <select value={invMachineId} onChange={(e) => { setInvMachineId(e.target.value); fetchInventory(e.target.value); }} className="bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-2 w-72">
              <option value="">Select a machine...</option>
              {machines.map((m) => (<option key={m.id} value={m.id}>{m.hostname}</option>))}
            </select>
          </div>

          {inventory && inventory.hardware ? (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 space-y-2 lg:col-span-1">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Hardware</h3>
                {[['CPU', inventory.hardware.cpu_model], ['Cores', `${inventory.hardware.cpu_cores_physical || '?'} physical / ${inventory.hardware.cpu_cores_logical || '?'} logical`], ['RAM', `${inventory.hardware.ram_total_gb} GB`], ['OS', inventory.hardware.os_pretty], ['Kernel', inventory.hardware.kernel], ['Arch', inventory.hardware.arch], ['Manufacturer', inventory.hardware.manufacturer], ['Model', inventory.hardware.product], ['Serial No', inventory.hardware.serial], ['BIOS', inventory.hardware.bios_version], ['OS Edition', inventory.hardware.os_edition]].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3 text-xs border-b border-[#1e293b]/60 pb-1"><span className="text-slate-500">{k}</span><span className="text-slate-200 text-right truncate" title={v || ''}>{v || '\u2014'}</span></div>
                ))}
                <div className="pt-2">
                  <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Disks</p>
                  {(inventory.hardware.disks || []).map((d, i) => (<div key={i} className="text-[11px] text-slate-300 font-mono">{d.mount} — {d.total_gb} GB ({d.fstype})</div>))}
                </div>
                <div className="pt-2">
                  <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Network Adapters</p>
                  {(inventory.hardware.network_adapters || []).map((n, i) => (<div key={i} className="text-[11px] text-slate-300 font-mono">{n.name} {n.mac ? `[${n.mac}]` : ''} {(n.ipv4 || []).join(', ')}</div>))}
                </div>
              </div>

              <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4 lg:col-span-2 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Installed Software ({inventory.software_count})</h3>
                  <input value={swFilter} onChange={(e) => setSwFilter(e.target.value)} placeholder="Filter..." className="bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-1.5 w-48" />
                </div>
                <div className="max-h-96 overflow-y-auto border border-[#1e293b] rounded-lg">
                  <table className="w-full text-xs">
                    <thead className="bg-[#0f172a] text-slate-400 uppercase text-[10px] sticky top-0"><tr><th className="text-left px-3 py-2">Package</th><th className="text-left px-3 py-2">Version</th></tr></thead>
                    <tbody className="divide-y divide-[#1e293b]">
                      {(inventory.software || []).filter((sw) => !swFilter || (sw.name || '').toLowerCase().includes(swFilter.toLowerCase())).slice(0, 800).map((sw, i) => (
                        <tr key={i}><td className="px-3 py-1 text-slate-300">{sw.name}</td><td className="px-3 py-1 font-mono text-slate-400">{sw.version}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          ) : (
            <div className="bg-[#131d31] border border-[#1e293b] rounded-xl p-6 text-center text-slate-500 text-sm">
              {invMachineId ? 'No inventory reported yet for this machine. The agent sends it within a few minutes of starting.' : 'Select a machine to see its hardware and installed software.'}
            </div>
          )}
        </div>
      )}

      {/* VIEW: ASSET REGISTER (Excel-style) */}
      {activeView === 'INV_ASSETS' && (invAssetTab === 'REGISTER' || invAssetTab === 'BOTH') && (
        <div className="p-6 space-y-5 max-w-full mx-auto">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2"><FileText className="w-5 h-5 text-teal-400" /> Asset Register</h2>
              <p className="text-xs text-slate-400 mt-1">Full asset inventory. Technical columns auto-fill from agents; fill the rest and export to Excel/CSV.</p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {hasPerm('assets.manage') && (<><button onClick={syncAssets} className="bg-slate-700 hover:bg-slate-600 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2"><RefreshCw className="w-4 h-4" /> Sync from Agents</button>
              <button onClick={() => { const v = !assetAutoSync; setAssetAutoSync(v); try { localStorage.setItem('assetAutoSync', v ? '1' : '0'); } catch (e) {} if (v) syncAssets(); }}
                className={`text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2 border ${assetAutoSync ? 'bg-emerald-700 border-emerald-500 text-white' : 'bg-[#0f172a] border-[#1e293b] text-slate-400 hover:text-white'}`}>
                <span className={`w-2 h-2 rounded-full ${assetAutoSync ? 'bg-emerald-300 animate-pulse' : 'bg-slate-500'}`}></span> Auto-Sync {assetAutoSync ? 'On' : 'Off'}
              </button>
              <button onClick={() => setAssetModal({})} className="bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2"><UserPlus className="w-4 h-4" /> Add Asset</button>
              <button onClick={exportAssets} className="bg-slate-700 hover:bg-slate-600 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2"><FileDown className="w-4 h-4" /> Export CSV</button></>)}
            </div>
          </div>

          {assetCoverage && (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {[['Network Devices', assetCoverage.network_devices, 'text-cyan-400'],
                ['Registered Assets', assetCoverage.registered_assets, 'text-teal-400'],
                ['Matched', assetCoverage.matched, 'text-emerald-400'],
                ['Not Registered', assetCoverage.unregistered_count, 'text-amber-400']].map(([label, val, cls]) => (
                <div key={label} className="bg-[#131d31] border border-[#1e293b] rounded-xl p-4">
                  <p className={`text-2xl font-bold font-mono ${cls}`}>{val}</p>
                  <p className="text-[11px] text-slate-400 uppercase tracking-wider">{label}</p>
                </div>
              ))}
            </div>
          )}

          <div className="bg-[#131d31] border border-[#1e293b] rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="text-xs whitespace-nowrap">
                <thead className="bg-[#0f172a] text-slate-400 uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="text-left px-3 py-3 sticky left-0 bg-[#0f172a]">#</th>
                    {ASSET_COLS.map(([k, label]) => (<th key={k} className="text-left px-3 py-3">{label}</th>))}
                    <th className="text-left px-3 py-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1e293b]">
                  {assets.length === 0 ? (
                    <tr><td colSpan={ASSET_COLS.length + 2} className="px-4 py-8 text-center text-slate-500">No assets yet. Click "Sync from Agents" to auto-fill from reporting machines, or "Add Asset".</td></tr>
                  ) : assets.map((a, idx) => (
                    <tr key={a.id} className="hover:bg-[#0f172a]/40">
                      <td className="px-3 py-2 text-slate-500 sticky left-0 bg-[#131d31]">{idx + 1}</td>
                      {ASSET_COLS.map(([k]) => (<td key={k} className="px-3 py-2 text-slate-300">{a[k] || '\u2014'}</td>))}
                      <td className="px-3 py-2">{hasPerm('assets.manage') && <div className="flex items-center gap-3"><button onClick={() => setAssetModal({ ...a })} title="Edit" className="text-teal-400 hover:text-teal-300"><Sliders className="w-3.5 h-3.5" /></button><button onClick={() => { if (window.confirm(`Remove asset ${a.asset_no || a.host_name || a.id} from the register?`)) deleteAsset(a.id); }} title="Remove" className="text-rose-400 hover:text-rose-300"><Trash2 className="w-3.5 h-3.5" /></button></div>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {assetCoverage && assetCoverage.unregistered_count > 0 && (
            <div className="bg-[#131d31] border border-amber-800/40 rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-400">On the network but NOT in the register ({assetCoverage.unregistered_count})</h3>
                <div className="flex flex-wrap gap-1.5">
                  {[['ALL', 'All'], ['COMPUTER', 'Computers'], ['MOBILE', 'Mobiles'], ['NETWORK', 'Network'], ['VM', 'VMs'], ['OTHER', 'Other']].map(([k, l]) => {
                    const cnt = k === 'ALL' ? assetCoverage.unregistered.length : assetCoverage.unregistered.filter((d) => catOf(d.device_type) === k).length;
                    return (
                      <button key={k} onClick={() => setUnregFilter(k)} className={`text-[11px] px-2.5 py-1 rounded border transition ${unregFilter === k ? 'bg-amber-600 border-amber-500 text-white font-semibold' : 'bg-[#0f172a] border-[#1e293b] text-slate-400 hover:text-white'}`}>{l} ({cnt})</button>
                    );
                  })}
                </div>
              </div>
              <p className="text-[11px] text-slate-500">Devices worth adding as assets (computers, servers) are marked <span className="text-emerald-300">Recommended</span> and shown first. Click <span className="text-teal-300">+ Add</span> to register one.</p>
              <div className="max-h-72 overflow-y-auto">
                <table className="w-full text-[11px]">
                  <thead className="text-slate-500 uppercase text-[10px] sticky top-0 bg-[#131d31]"><tr><th className="text-left py-1 pr-2"> </th><th className="text-left py-1 pr-2">IP</th><th className="text-left py-1 pr-2">Hostname</th><th className="text-left py-1 pr-2">MAC</th><th className="text-left py-1 pr-2">Type</th><th className="text-left py-1">Add</th></tr></thead>
                  <tbody>
                    {assetCoverage.unregistered
                      .filter((d) => unregFilter === 'ALL' || catOf(d.device_type) === unregFilter)
                      .slice()
                      .sort((a, b) => importanceRank(a.device_type) - importanceRank(b.device_type))
                      .slice(0, 200)
                      .map((d, i) => {
                        const rec = importanceRank(d.device_type) <= 1;
                        return (
                          <tr key={i} className="hover:bg-[#0f172a]/40">
                            <td className="py-1 pr-2">{rec && <span className="text-[9px] bg-emerald-900/60 text-emerald-300 border border-emerald-700 px-1.5 py-0.5 rounded whitespace-nowrap">Recommended</span>}</td>
                            <td className="py-1 pr-2 font-mono text-cyan-300">{d.ip}</td>
                            <td className="py-1 pr-2 text-slate-300">{d.hostname || '\u2014'}</td>
                            <td className="py-1 pr-2 font-mono text-slate-500">{d.mac || '\u2014'}</td>
                            <td className="py-1 pr-2 text-slate-400">{d.device_type}</td>
                            <td className="py-1">{hasPerm('assets.manage') && <button onClick={() => setAssetModal({ host_name: d.hostname || d.ip })} className="text-teal-400 hover:text-teal-300 font-semibold">+ Add</button>}</td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {assetModal !== null && (
            <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-[#0e1424] border border-slate-800 rounded-xl max-w-3xl w-full p-5 space-y-4 shadow-2xl max-h-[90vh] overflow-y-auto">
                <div className="flex justify-between items-center border-b border-slate-800 pb-3">
                  <h3 className="text-sm font-bold text-white">{assetModal.id ? 'Edit Asset' : 'Add Asset'}</h3>
                  <button onClick={() => setAssetModal(null)} className="text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {ASSET_COLS.map(([k, label]) => (
                    <div key={k}>
                      <label className="block text-[10px] uppercase tracking-wider text-slate-400 mb-1">{label}</label>
                      <input
                        type={k.startsWith('warranty') ? 'date' : 'text'}
                        value={assetModal[k] || ''}
                        onChange={(e) => setAssetModal({ ...assetModal, [k]: e.target.value })}
                        className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-teal-500"
                      />
                    </div>
                  ))}
                </div>
                <div className="flex justify-between pt-3 border-t border-slate-800">
                  {assetModal.id ? (
                    <button onClick={() => { deleteAsset(assetModal.id); setAssetModal(null); }} className="text-rose-400 hover:text-rose-300 text-xs">Delete</button>
                  ) : <span />}
                  <div className="flex gap-2">
                    <button onClick={() => setAssetModal(null)} className="bg-slate-800 text-slate-300 px-4 py-1.5 rounded text-xs">Cancel</button>
                    <button onClick={saveAsset} className="bg-teal-600 hover:bg-teal-500 text-white font-bold px-4 py-1.5 rounded text-xs">Save</button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* VIEW 2: MAIN ADMIN CONSOLE */}
      {activeView === 'ADMIN_CONSOLE' && hasPerm('admin.users_manage') && (
        <main className="p-6 flex-1 space-y-6 max-w-7xl mx-auto w-full mb-16">
          <div className="flex justify-between items-center bg-[#131d31] p-5 rounded-2xl border border-[#1e293b]">
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2">
                <Shield className="w-5 h-5 text-teal-400" /> Main Administration Console
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">Centralized User Access Management, Widget Granular Permissions & Security Audit Stream</p>
            </div>
            <button
              onClick={handleOpenCreateUser}
              className="bg-teal-600 hover:bg-teal-500 text-white px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"
            >
              <UserPlus className="w-4 h-4" /> Create New User
            </button>
          </div>

          {/* User Management Table */}
          <div className="bg-[#131d31] border border-[#1e293b] rounded-2xl overflow-hidden">
            <div className="p-4 border-b border-[#1e293b] bg-[#0f172a]/50">
              <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                <Users className="w-4 h-4 text-teal-400" /> Corporate Users & Granted Permissions ({usersList.length})
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm text-slate-300">
                <thead className="bg-[#0f172a] text-xs text-slate-400 uppercase border-b border-[#1e293b]">
                  <tr>
                    <th className="px-6 py-3">User & Email</th>
                    <th className="px-6 py-3">Role</th>
                    <th className="px-6 py-3">Status</th>
                    <th className="px-6 py-3">Active Widgets Allowed</th>
                    <th className="px-6 py-3">Last Login</th>
                    <th className="px-6 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1e293b]">
                  {usersList.map((u) => {
                    const allowedCount = Object.values(u.widget_permissions || {}).filter(Boolean).length;
                    return (
                      <tr key={u.id} className="hover:bg-[#1e293b]/60 transition">
                        <td className="px-6 py-3.5">
                          <div className="font-medium text-white">{u.full_name || 'System User'}</div>
                          <div className="text-xs text-slate-400 font-mono">{u.email}</div>
                        </td>
                        <td className="px-6 py-3.5">
                          <span className="px-2.5 py-0.5 rounded text-xs font-semibold bg-teal-950 text-teal-400 border border-teal-800">
                            {u.role}
                          </span>
                        </td>
                        <td className="px-6 py-3.5">
                          <span className={`px-2 py-0.5 rounded text-xs font-semibold ${
                            u.is_active ? 'bg-emerald-950 text-emerald-400 border border-emerald-800' : 'bg-red-950 text-red-400 border border-red-800'
                          }`}>
                            {u.is_active ? 'ACTIVE' : 'DISABLED'}
                          </span>
                        </td>
                        <td className="px-6 py-3.5 text-xs text-slate-300">
                          {allowedCount} of 8 Widgets Visible
                        </td>
                        <td className="px-6 py-3.5 text-xs text-slate-400">
                          {u.last_login ? new Date(u.last_login).toLocaleString() : 'Never'}
                        </td>
                        <td className="px-6 py-3.5 text-right space-x-2">
                          <button
                            onClick={() => handleOpenEditUser(u)}
                            className="text-xs bg-[#1e293b] hover:bg-[#334155] text-slate-200 px-3 py-1.5 rounded transition border border-[#374151]"
                          >
                            Edit Permissions & Widgets
                          </button>
                          <button
                            onClick={() => handleToggleUserActive(u)}
                            className={`text-xs px-2.5 py-1.5 rounded transition border ${
                              u.is_active ? 'bg-red-950 text-red-400 border-red-800' : 'bg-emerald-950 text-emerald-400 border-emerald-800'
                            }`}
                          >
                            {u.is_active ? 'Disable' : 'Enable'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Security Audit Log Stream */}
          <div className="bg-[#131d31] border border-[#1e293b] rounded-2xl overflow-hidden">
            <div className="p-4 border-b border-[#1e293b] bg-[#0f172a]/50">
              <h3 className="font-semibold text-white text-sm flex items-center gap-2">
                <FileText className="w-4 h-4 text-teal-400" /> Real-Time Security Audit Stream (Latest 100 Events)
              </h3>
            </div>
            <div className="overflow-x-auto max-h-80 overflow-y-auto">
              <table className="w-full text-left text-xs text-slate-300 font-mono">
                <thead className="bg-[#0b0f19] text-slate-400 uppercase border-b border-[#1e293b] sticky top-0">
                  <tr>
                    <th className="px-6 py-2.5">Timestamp</th>
                    <th className="px-6 py-2.5">Actor</th>
                    <th className="px-6 py-2.5">Security Action</th>
                    <th className="px-6 py-2.5">Target</th>
                    <th className="px-6 py-2.5">Result</th>
                    <th className="px-6 py-2.5">IP Address</th>
                  </tr>
               </thead>
                <tbody className="divide-y divide-[#1e293b]">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-[#1e293b]/40 transition">
                      <td className="px-6 py-2 text-slate-400">{log.timestamp}</td>
                      <td className="px-6 py-2 text-teal-300 font-semibold">{log.actor}</td>
                      <td className="px-6 py-2 text-white">{log.action}</td>
                      <td className="px-6 py-2 text-slate-300">{log.target || '-'}</td>
                      <td className="px-6 py-2">
                        <span className={`px-1.5 py-0.5 rounded ${log.result === 'SUCCESS' ? 'text-emerald-400 bg-emerald-950' : 'text-red-400 bg-red-950'}`}>
                          {log.result}
                        </span>
                      </td>
                      <td className="px-6 py-2 text-slate-400">{log.ip}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </main>
      )}

      {/* FLOATING AI SRE ASSISTANT CHAT */}
      {hasPerm('ai_chat.use') && (
        <>
          <button
            onClick={() => setIsChatOpen(!isChatOpen)}
            className="fixed bottom-6 right-6 bg-teal-600 hover:bg-teal-500 text-white p-3.5 rounded-full shadow-2xl flex items-center gap-2 transition z-40 border border-teal-400/40"
          >
            <Sparkles className="w-5 h-5 text-amber-300" />
            <span className="text-xs font-semibold">AI SRE Assistant</span>
          </button>

          {isChatOpen && (
            <div className="fixed bottom-20 right-6 w-96 bg-[#131d31] border border-teal-500/40 rounded-2xl shadow-2xl z-50 flex flex-col overflow-hidden max-h-[500px]">
              <div className="p-3.5 bg-[#0f172a] border-b border-[#1e293b] flex justify-between items-center">
                <div className="flex items-center gap-2">
                  <Bot className="w-4 h-4 text-teal-400" />
                  <span className="text-xs font-bold text-white">AI Diagnostic SRE Copilot</span>
                </div>
                <button onClick={() => setIsChatOpen(false)} className="text-slate-400 hover:text-white">
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-4 flex-1 overflow-y-auto space-y-3 text-xs">
                {chatMessages.map((msg, i) => (
                  <div key={i} className={`flex ${msg.sender === 'user' ? 'justify-end' : 'justify-start'}`}>
                    <div className={`p-2.5 rounded-xl max-w-[85%] leading-relaxed ${
                      msg.sender === 'user' ? 'bg-teal-600 text-white' : 'bg-[#0f172a] text-slate-200 border border-[#1e293b]'
                    }`}>
                      {msg.sender === 'bot' ? <ChatMessage text={msg.text} /> : msg.text}
                    </div>
                  </div>
                ))}
                {chatLoading && chatMessages[chatMessages.length - 1]?.text === '' && <div className="text-xs text-teal-400 animate-pulse">AI is thinking...</div>}
                <div ref={chatEndRef} />
              </div>

              <form onSubmit={handleSendChatMessage} className="p-3 border-t border-[#1e293b] bg-[#0f172a] flex gap-2">
                <input
                  type="text"
                  placeholder="Ask troubleshooting question..."
                  value={inputMsg}
                  onChange={(e) => setInputMsg(e.target.value)}
                  className="flex-1 bg-[#131d31] border border-[#334155] rounded-lg px-3 py-1.5 text-xs text-white focus:outline-none focus:border-teal-500"
                />
                <button type="submit" className="bg-teal-600 hover:bg-teal-500 text-white p-2 rounded-lg">
                  <Send className="w-3.5 h-3.5" />
                </button>
              </form>
            </div>
          )}
        </>
      )}

      {/* RESOLVE INCIDENT MODAL */}
      {resolvingIncident && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#131d31] border border-emerald-500/40 rounded-2xl max-w-lg w-full p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center border-b border-[#1e293b] pb-3">
              <h3 className="font-bold text-white text-base">Resolve Incident {resolvingIncident.incident_code}</h3>
              <button onClick={() => setResolvingIncident(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <textarea
              rows={3}
              value={resolutionText}
              onChange={(e) => setResolutionText(e.target.value)}
              placeholder="Resolution note for security audit log..."
              className="w-full bg-[#0f172a] border border-[#334155] rounded-xl p-3 text-xs text-white"
            />
            <div className="flex justify-end gap-2">
              <button onClick={() => setResolvingIncident(null)} className="px-3 py-1.5 bg-[#1e293b] text-slate-300 rounded text-xs">Cancel</button>
              <button onClick={handleConfirmResolve} className="px-3 py-1.5 bg-emerald-600 text-white rounded text-xs font-semibold">Confirm</button>
            </div>
          </div>
        </div>
      )}

      {/* USER PERMISSIONS & WIDGET CONFIGURATION MODAL */}
      {isAdminUserModalOpen && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#131d31] border border-teal-500/40 rounded-2xl max-w-xl w-full p-6 shadow-2xl space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex justify-between items-center border-b border-[#1e293b] pb-3">
              <div className="flex items-center gap-2">
                <Sliders className="w-5 h-5 text-teal-400" />
                <h3 className="font-bold text-white text-base">
                  {editingUserId ? "Edit User Permissions & Widgets" : "Create New Corporate User"}
                </h3>
              </div>
              <button onClick={() => setIsAdminUserModalOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSaveUser} className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">Corporate Email</label>
                  <input
                    type="email"
                    required
                    disabled={!!editingUserId}
                    value={userFormData.email}
                    onChange={(e) => setUserFormData({ ...userFormData, email: e.target.value })}
                    className="w-full bg-[#0f172a] border border-[#334155] rounded-lg p-2 text-white"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">Full Name</label>
                  <input
                    type="text"
                    required
                    value={userFormData.full_name}
                    onChange={(e) => setUserFormData({ ...userFormData, full_name: e.target.value })}
                    className="w-full bg-[#0f172a] border border-[#334155] rounded-lg p-2 text-white"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">
                    {editingUserId ? "Reset Password (Leave blank to keep current)" : "Password"}
                  </label>
                  <input
                    type="password"
                    required={!editingUserId}
                    value={userFormData.password}
                    onChange={(e) => setUserFormData({ ...userFormData, password: e.target.value })}
                    className="w-full bg-[#0f172a] border border-[#334155] rounded-lg p-2 text-white"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">Role</label>
                  <select
                    value={userFormData.role}
                    onChange={(e) => setUserFormData({ ...userFormData, role: e.target.value })}
                    className="w-full bg-[#0f172a] border border-[#334155] rounded-lg p-2 text-white"
                  >
                    <option value="ADMIN">ADMIN (Full Control)</option>
                    <option value="MANAGER">MANAGER (Incidents & Analytics)</option>
                    <option value="OPERATOR">OPERATOR (Monitoring, WOL & Remote Ops)</option>
                    <option value="VIEWER">VIEWER (Read-Only)</option>
                  </select>
                </div>
              </div>

              {/* Granular Dashboard Widget Assignment */}
              <div className="pt-2 border-t border-[#1e293b]">
                <h4 className="font-bold text-teal-400 uppercase tracking-wider mb-2">
                  Customize Dashboard Widgets Access for this User
                </h4>
                <div className="space-y-2 bg-[#0f172a] p-3 rounded-xl border border-[#1e293b]">
                  {Object.entries(WIDGET_LABELS).map(([wKey, wTitle]) => {
                    const isChecked = userFormData.widget_permissions?.[wKey] !== false;
                    return (
                      <label key={wKey} className="flex items-center justify-between cursor-pointer py-1 border-b border-[#1e293b]/40 last:border-none">
                        <span className="text-slate-200">{wTitle}</span>
                        <input
                          type="checkbox"
                          checked={isChecked}
                          onChange={(e) => {
                            setUserFormData({
                              ...userFormData,
                              widget_permissions: {
                                ...userFormData.widget_permissions,
                                [wKey]: e.target.checked
                              }
                            });
                          }}
                          className="w-4 h-4 text-teal-500 rounded border-[#334155]"
                        />
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1e293b]">
                <button
                  type="button"
                  onClick={() => setIsAdminUserModalOpen(false)}
                  className="px-4 py-2 bg-[#1e293b] text-slate-300 rounded-lg"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-teal-600 hover:bg-teal-500 text-white rounded-lg font-semibold"
                >
                  {editingUserId ? "Save Changes" : "Create User"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}


function ForcedPasswordChange({ token, onDone, onCancel }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setErr('');
    if (next.length < 10) { setErr('New password must be at least 10 characters.'); return; }
    if (next !== confirm) { setErr('Passwords do not match.'); return; }
    setBusy(true);
    try {
      const res = await axios.post(`${API_BASE}/auth/change-password`, { current_password: current, new_password: next }, { headers: { Authorization: `Bearer ${token}` } });
      onDone(res.data.access_token);
    } catch (e2) { setErr(e2.response?.data?.detail || 'Could not change password.'); }
    finally { setBusy(false); }
  };
  return (
    <div className={onCancel ? "fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4" : "min-h-screen bg-[#0b0f19] flex items-center justify-center p-4"}>
      <div className="bg-[#1e293b] border border-[#334155] rounded-2xl p-8 max-w-md w-full shadow-2xl">
        <h1 className="text-xl font-bold text-white mb-2">{onCancel ? 'Change password' : 'Set a new password'}</h1>
        <p className="text-xs text-slate-400 mb-6">{onCancel ? 'Minimum 10 characters. Your other signed-in sessions will be logged out.' : 'For security, you must change your password before continuing.'}</p>
        {err && <div className="p-3 mb-4 bg-red-950/60 border border-red-500/50 text-red-300 rounded text-xs">{err}</div>}
        <form onSubmit={submit} className="space-y-4">
          <input type="password" required placeholder="Current password" value={current} onChange={(e)=>setCurrent(e.target.value)} className="w-full bg-[#0f172a] border border-[#334155] rounded px-3 py-2 text-white text-sm" />
          <input type="password" required placeholder="New password" value={next} onChange={(e)=>setNext(e.target.value)} className="w-full bg-[#0f172a] border border-[#334155] rounded px-3 py-2 text-white text-sm" />
          <input type="password" required placeholder="Confirm new password" value={confirm} onChange={(e)=>setConfirm(e.target.value)} className="w-full bg-[#0f172a] border border-[#334155] rounded px-3 py-2 text-white text-sm" />
          <button type="submit" disabled={busy} className="w-full bg-teal-600 hover:bg-teal-500 text-white font-semibold py-2.5 rounded-lg text-sm disabled:opacity-50">{busy ? 'Updating...' : 'Update password'}</button>
          {onCancel && <button type="button" onClick={onCancel} className="w-full text-slate-400 hover:text-white text-xs py-1">Cancel</button>}
        </form>
      </div>
    </div>
  );
}


function AgentDownload({ token, notify }) {
  const [os, setOs] = useState('windows');
  const [busy, setBusy] = useState(false);
  // The download needs a signed-in user with the agents.manage permission, so it goes through axios
  // with the token and is saved from the response (a plain link cannot send the Authorization header).
  const download = async () => {
    setBusy(true);
    try {
      const res = await axios.get(`${API_BASE}/agents/download?os=${os}`, {
        headers: { Authorization: `Bearer ${token}` }, responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url; a.download = `ai-itmonitor-agent-${os}.zip`;
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      notify && notify(e.response?.status === 403 || e.response?.status === 401
        ? '[!] You need the agents.manage permission to download the agent.'
        : `[!] Download failed: ${e.message}`);
    } finally { setBusy(false); }
  };
  return (
    <div className="flex gap-2 self-start items-center">
      <select value={os} onChange={(e) => setOs(e.target.value)}
        className="bg-[#0f172a] border border-[#334155] text-white text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-teal-500">
        <option value="windows">Windows</option>
        <option value="linux">Linux</option>
      </select>
      <button onClick={download} disabled={busy}
        className="bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold px-4 py-2 rounded-lg flex items-center gap-2 whitespace-nowrap disabled:opacity-50">
        <FileDown className="w-4 h-4" /> {busy ? 'Preparing...' : 'Download Agent'}
      </button>
    </div>
  );
}
