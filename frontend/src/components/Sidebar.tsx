import { useState, useEffect } from 'react';
import { Upload, Trash2, Database, AlertCircle, Play, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { RemediationPriority } from '../types';

const ALLOWED_EXTENSIONS: Record<string, string[]> = {
  nmap: ['.xml'],
  nessus: ['.nessus', '.xml'],
  burp: ['.xml'],
  semgrep: ['.sarif', '.json'],
  bloodhound: ['.json'],
  openapi: ['.json', '.yaml', '.yml']
};
const MAX_FILE_SIZE_MB = 10;
const MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024;


interface SidebarProps {
  dbStatus: { connected: boolean; type: string };
  startNode: string | null;
  targetNode: string | null;
  nodesList: Array<{ id: string; label: string; domain: string }>;
  shortestPath: string[];
  pathFound: boolean;
  remediationPriorities: RemediationPriority[];
  excludedNodes: string[];
  onSelectStart: (id: string | null) => void;
  onSelectTarget: (id: string | null) => void;
  onClearGraph: () => void;
  onSeedMockData: () => void;
  onToggleRemediate: (id: string) => void;
  onUploadFile: (scanType: string, file: File) => Promise<void>;
  onTriggerNmapScan: (target: string, scanType: string) => Promise<void>;
  loading: boolean;
  onExportSarif: () => void;
  onLinkCrossDomain: () => void;
  onDbReconnect: () => void;
}

export const Sidebar = ({
  dbStatus,
  startNode,
  targetNode,
  nodesList,
  shortestPath,
  pathFound,
  remediationPriorities,
  excludedNodes,
  onSelectStart,
  onSelectTarget,
  onClearGraph,
  onSeedMockData,
  onToggleRemediate,
  onUploadFile,
  onTriggerNmapScan,
  loading,
  onExportSarif,
  onLinkCrossDomain,
  onDbReconnect
}: SidebarProps) => {
  const [scanType, setScanType] = useState<string>('nmap');
  const [file, setFile] = useState<File | null>(null);
  const [uploadMsg, setUploadMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [uploading, setUploading] = useState(false);

  const [nmapTarget, setNmapTarget] = useState<string>('127.0.0.1');
  const [nmapProfile, setNmapProfile] = useState<string>('fast');
  const [nmapScanning, setNmapScanning] = useState(false);
  const [nmapMsg, setNmapMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Active Security Tools States
  const [activeTool, setActiveTool] = useState<'headers' | 'jwt'>('headers');
  const [headerUrl, setHeaderUrl] = useState<string>('');
  const [headerChecking, setHeaderChecking] = useState<boolean>(false);
  const [headerResult, setHeaderResult] = useState<any>(null);
  const [headerError, setHeaderError] = useState<string | null>(null);

  const [jwtInput, setJwtInput] = useState<string>('');
  const [jwtAnalyzing, setJwtAnalyzing] = useState<boolean>(false);
  const [jwtResult, setJwtResult] = useState<any>(null);
  const [jwtError, setJwtError] = useState<string | null>(null);

  const handleHeaderCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!headerUrl.trim()) return;
    setHeaderChecking(true);
    setHeaderError(null);
    setHeaderResult(null);
    try {
      const res = await fetch(`http://localhost:8000/api/active-check/headers?url=${encodeURIComponent(headerUrl)}`);
      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.detail || 'Failed to check security headers.');
      }
      const data = await res.json();
      setHeaderResult(data);
    } catch (err: any) {
      setHeaderError(err.message || 'Error executing headers audit.');
    } finally {
      setHeaderChecking(false);
    }
  };

  const handleJwtAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!jwtInput.trim()) return;
    setJwtAnalyzing(true);
    setJwtError(null);
    setJwtResult(null);
    try {
      const res = await fetch(`http://localhost:8000/api/active-check/jwt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: jwtInput })
      });
      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.detail || 'Failed to analyze JWT.');
      }
      const data = await res.json();
      setJwtResult(data);
    } catch (err: any) {
      setJwtError(err.message || 'Error analyzing token.');
    } finally {
      setJwtAnalyzing(false);
    }
  };

  const handleNmapSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nmapTarget.trim()) return;

    setNmapScanning(true);
    setNmapMsg(null);
    try {
      await onTriggerNmapScan(nmapTarget, nmapProfile);
      setNmapMsg({ type: 'success', text: `Successfully scanned target ${nmapTarget} and ingested results.` });
    } catch (err: any) {
      setNmapMsg({ type: 'error', text: err.message || 'Failed to execute Nmap scan.' });
    } finally {
      setNmapScanning(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const selectedFile = e.target.files[0];
      const filename = selectedFile.name.toLowerCase();
      const allowed = ALLOWED_EXTENSIONS[scanType] || [];
      const hasValidExtension = allowed.some(ext => filename.endsWith(ext));

      if (!hasValidExtension) {
        setUploadMsg({
          type: 'error',
          text: `Invalid file extension. Expected one of: ${allowed.join(', ')}`
        });
        setFile(null);
        e.target.value = '';
        return;
      }

      if (selectedFile.size > MAX_FILE_SIZE_BYTES) {
        setUploadMsg({
          type: 'error',
          text: `File exceeds maximum size limit of ${MAX_FILE_SIZE_MB}MB.`
        });
        setFile(null);
        e.target.value = '';
        return;
      }

      setFile(selectedFile);
      setUploadMsg(null);
    }
  };

  const handleUploadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;

    // Double-check security checks on submit (extension and size check)
    const filename = file.name.toLowerCase();
    const allowed = ALLOWED_EXTENSIONS[scanType] || [];
    const hasValidExtension = allowed.some(ext => filename.endsWith(ext));

    if (!hasValidExtension) {
      setUploadMsg({
        type: 'error',
        text: `Invalid file extension. Expected one of: ${allowed.join(', ')}`
      });
      return;
    }

    if (file.size > MAX_FILE_SIZE_BYTES) {
      setUploadMsg({
        type: 'error',
        text: `File exceeds maximum size limit of ${MAX_FILE_SIZE_MB}MB.`
      });
      return;
    }

    setUploading(true);
    setUploadMsg(null);
    try {
      await onUploadFile(scanType, file);
      setUploadMsg({ type: 'success', text: `Uploaded and parsed ${file.name} successfully.` });
      setFile(null);
    } catch (err: any) {
      setUploadMsg({ type: 'error', text: err.message || 'Failed to parse file.' });
    } finally {
      setUploading(false);
    }
  };

  // Automatically validate and clear file if scanType changes to an incompatible type
  useEffect(() => {
    if (file) {
      const filename = file.name.toLowerCase();
      const allowed = ALLOWED_EXTENSIONS[scanType] || [];
      const hasValidExtension = allowed.some(ext => filename.endsWith(ext));
      if (!hasValidExtension) {
        setFile(null);
        setUploadMsg({
          type: 'error',
          text: `Cleared file because extension is invalid for the selected scan engine. Expected one of: ${allowed.join(', ')}`
        });
      }
    }
  }, [scanType, file]);

  // Find node label by id
  const getNodeLabel = (id: string | null) => {
    if (!id) return 'None';
    const found = nodesList.find(n => n.id === id);
    return found ? found.label : id;
  };

  return (
    <aside className="w-[420px] h-screen glass-panel border-r border-slate-800 text-slate-100 flex flex-col overflow-hidden z-20 shadow-2xl">
      {/* Platform Title */}
      <div className="p-5 border-b border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-red-600 flex items-center justify-center shadow-lg shadow-red-900/50">
            {loading ? (
              <span className="w-4 h-4 rounded-full border-2 border-white border-t-transparent animate-spin"></span>
            ) : (
              <ShieldAlert className="w-5 h-5 text-white animate-pulse" />
            )}
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight bg-gradient-to-r from-white via-slate-200 to-slate-400 bg-clip-text text-transparent">
              OPTIMUS
            </h1>
            <p className="text-[10px] text-slate-500 font-medium tracking-wide uppercase">Attack Path Analysis</p>
          </div>
        </div>
        
        {/* DB Connection Indicator */}
        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800/80 text-[10px] text-slate-400 font-mono">
          <Database className={`w-3.5 h-3.5 ${dbStatus.connected ? 'text-emerald-400' : 'text-yellow-500'}`} />
          <span>{dbStatus.connected ? 'Neo4j Active' : 'In-Memory DB'}</span>
        </div>
      </div>

      {/* Sidebar Content (Scrollable) */}
      <div className="flex-1 overflow-y-auto p-5 space-y-6">
        
        {/* Controls and Seeding */}
        <div className="space-y-3 bg-slate-900/40 p-4 rounded-xl border border-slate-800/60">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">Database Actions</h2>
            <button
              type="button"
              onClick={onDbReconnect}
              title="Force database reconnect"
              className="px-2 py-0.5 bg-slate-800 hover:bg-slate-755 text-[10px] text-slate-400 rounded border border-slate-700 transition-colors"
            >
              Reconnect
            </button>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={onSeedMockData}
              className="flex items-center justify-center gap-1.5 px-3 py-2 bg-gradient-to-r from-red-900 to-red-800 hover:from-red-800 hover:to-red-700 text-white rounded-lg text-xs font-semibold shadow-lg shadow-red-950/40 border border-red-700/30 transition-all active:scale-95"
            >
              <Play className="w-3.5 h-3.5" />
              Seed Mock Data
            </button>
            <button
              type="button"
              onClick={onClearGraph}
              className="flex items-center justify-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-semibold border border-slate-700/50 transition-all active:scale-95"
            >
              <Trash2 className="w-3.5 h-3.5 text-slate-400" />
              Clear Graph
            </button>
          </div>
          <div className="grid grid-cols-2 gap-2 mt-2 pt-2 border-t border-slate-800/60">
            <button
              type="button"
              onClick={onLinkCrossDomain}
              className="flex items-center justify-center gap-1.5 px-3 py-2 bg-indigo-900/80 hover:bg-indigo-800 text-indigo-100 rounded-lg text-xs font-semibold border border-indigo-700/50 transition-all active:scale-95"
            >
              Link Cross-Domain
            </button>
            <button
              type="button"
              onClick={onExportSarif}
              className="flex items-center justify-center gap-1.5 px-3 py-2 bg-emerald-900/80 hover:bg-emerald-800 text-emerald-100 rounded-lg text-xs font-semibold border border-emerald-700/50 transition-all active:scale-95"
            >
              Export SARIF
            </button>
          </div>
        </div>

        {/* File Ingestion */}
        <div className="space-y-3 bg-slate-900/40 p-4 rounded-xl border border-slate-800/60">
          <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Ingest Scanner Outputs</h2>
          <form onSubmit={handleUploadSubmit} className="space-y-3">
            <div>
              <label className="block text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-1">Scan Engine</label>
              <select
                value={scanType}
                onChange={(e) => setScanType(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-red-500/50 transition-colors"
              >
                <option value="nmap">Nmap (.xml)</option>
                <option value="nessus">Nessus (.nessus)</option>
                <option value="burp">Burp Suite (.xml)</option>
                <option value="semgrep">Semgrep (.sarif)</option>
                <option value="bloodhound">BloodHound (.json)</option>
                <option value="openapi">OpenAPI Spec (.json/.yaml)</option>
              </select>
            </div>
            
            <div className="border border-dashed border-slate-850 hover:border-slate-700 rounded-lg p-3 text-center transition-colors relative cursor-pointer bg-slate-950/40">
              <input
                type="file"
                onChange={handleFileChange}
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                accept=".xml,.json,.sarif,.yaml,.yml"
              />
              <Upload className="w-5 h-5 mx-auto text-slate-500 mb-1" />
              <span className="text-[11px] text-slate-400 block truncate">
                {file ? file.name : 'Choose scan output file...'}
              </span>
            </div>

            <button
              type="submit"
              disabled={!file || uploading}
              className="w-full py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:hover:bg-slate-800 text-slate-100 text-xs font-semibold rounded-lg border border-slate-750 transition-colors"
            >
              {uploading ? 'Processing File...' : 'Upload & Parse'}
            </button>
          </form>

          {uploadMsg && (
            <div className={`mt-2 p-2.5 rounded-lg border flex items-start gap-2 text-[10px] ${
              uploadMsg.type === 'success' 
                ? 'bg-emerald-950/40 border-emerald-900/60 text-emerald-400' 
                : 'bg-red-950/40 border-red-900/60 text-red-400'
            }`}>
              <AlertCircle className="w-3.5 h-3.5 mt-0.5 shrink-0" />
              <span>{uploadMsg.text}</span>
            </div>
          )}
        </div>

        {/* Automated Nmap Scanner */}
        <div className="space-y-3 bg-slate-900/40 p-4 rounded-xl border border-slate-800/60">
          <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Automated Nmap Scanner</h2>
          <form onSubmit={handleNmapSubmit} className="space-y-3">
            <div>
              <label className="block text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-1">Target Address / CIDR</label>
              <input
                type="text"
                value={nmapTarget}
                onChange={(e) => setNmapTarget(e.target.value)}
                placeholder="e.g. 127.0.0.1 or 192.168.1.0/24"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-red-500/50 transition-colors"
                disabled={nmapScanning}
              />
            </div>
            <div>
              <label className="block text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-1">Scan Profile</label>
              <select
                value={nmapProfile}
                onChange={(e) => setNmapProfile(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-red-500/50 transition-colors"
                disabled={nmapScanning}
              >
                <option value="fast">Fast Scan (-F)</option>
                <option value="default">Default Port Scan</option>
                <option value="service">Service & Version Detection (-sV)</option>
              </select>
            </div>
            
            <button
              type="submit"
              disabled={!nmapTarget.trim() || nmapScanning}
              className="w-full py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:hover:bg-slate-800 text-slate-100 text-xs font-semibold rounded-lg border border-slate-755 transition-colors"
            >
              {nmapScanning ? 'Running Scan (this may take a while)...' : 'Run Active Scan'}
            </button>
          </form>

          {nmapMsg && (
            <div className={`mt-2 p-2.5 rounded-lg border flex items-start gap-2 text-[10px] ${
              nmapMsg.type === 'success' 
                ? 'bg-emerald-950/40 border-emerald-900/60 text-emerald-400' 
                : 'bg-red-950/40 border-red-900/60 text-red-400'
            }`}>
              <AlertCircle className="w-3.5 h-3.5 mt-0.5 shrink-0" />
              <span>{nmapMsg.text}</span>
            </div>
          )}
        </div>

        {/* Active Security Tools */}
        <div className="space-y-3 bg-slate-900/40 p-4 rounded-xl border border-slate-800/60">
          <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Active Security Tools</h2>
          
          <div className="flex bg-slate-950 p-1 rounded-lg border border-slate-900/80">
            <button
              type="button"
              onClick={() => setActiveTool('headers')}
              className={`flex-1 py-1.5 text-[10px] font-semibold rounded-md transition-all ${
                activeTool === 'headers' ? 'bg-slate-800 text-slate-100' : 'text-slate-500 hover:text-slate-305'
              }`}
            >
              Header Audit
            </button>
            <button
              type="button"
              onClick={() => setActiveTool('jwt')}
              className={`flex-1 py-1.5 text-[10px] font-semibold rounded-md transition-all ${
                activeTool === 'jwt' ? 'bg-slate-800 text-slate-100' : 'text-slate-500 hover:text-slate-305'
              }`}
            >
              JWT Analyzer
            </button>
          </div>

          {activeTool === 'headers' ? (
            <form onSubmit={handleHeaderCheck} className="space-y-3">
              <div>
                <label className="block text-[9px] font-semibold text-slate-500 uppercase tracking-wider mb-1">Target Endpoint URL</label>
                <input
                  type="text"
                  value={headerUrl}
                  onChange={(e) => setHeaderUrl(e.target.value)}
                  placeholder="e.g. http://localhost:8000/api/db-status"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-red-500/50"
                />
              </div>
              <button
                type="submit"
                disabled={!headerUrl.trim() || headerChecking}
                className="w-full py-2 bg-slate-850 hover:bg-slate-700 disabled:opacity-40 disabled:hover:bg-slate-850 text-slate-100 text-xs font-semibold rounded-lg border border-slate-750 transition-colors"
              >
                {headerChecking ? 'Auditing Headers...' : 'Run Audit'}
              </button>
              
              {headerError && (
                <div className="p-2.5 rounded-lg bg-red-950/40 border border-red-900/60 text-red-400 text-[10px]">
                  {headerError}
                </div>
              )}

              {headerResult && (
                <div className="space-y-2 text-[10px] bg-slate-950/80 p-3 rounded-lg border border-slate-900 max-h-[220px] overflow-y-auto">
                  <div className="flex justify-between items-center pb-1.5 border-b border-slate-900">
                    <span className="font-semibold text-slate-300">Status: {headerResult.status_code}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                      headerResult.risk_level === 'HIGH' ? 'bg-red-500/20 border border-red-500/40 text-red-400' :
                      headerResult.risk_level === 'MEDIUM' ? 'bg-yellow-500/20 border border-yellow-500/40 text-yellow-400' :
                      'bg-emerald-500/20 border border-emerald-500/40 text-emerald-400'
                    }`}>
                      {headerResult.risk_level} RISK
                    </span>
                  </div>
                  <div className="space-y-1.5 pt-1.5">
                    {headerResult.findings.map((f: any, idx: number) => (
                      <div key={idx} className="border-b border-slate-900/40 pb-1.5 last:border-0 last:pb-0">
                        <div className="flex justify-between items-center text-[9px] font-bold text-slate-200">
                          <span>{f.header}</span>
                          <span className={f.status === 'Vulnerable' ? 'text-red-400' : 'text-amber-400'}>
                            {f.status}
                          </span>
                        </div>
                        <p className="text-slate-400 mt-0.5 leading-normal text-[9px]">{f.description}</p>
                        <p className="text-[8px] text-emerald-400/90 mt-1 leading-normal font-sans">
                          <span className="font-bold uppercase tracking-wider text-[7px] text-slate-500">Fix: </span>
                          {f.remediation}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </form>
          ) : (
            <form onSubmit={handleJwtAnalyze} className="space-y-3">
              <div>
                <label className="block text-[9px] font-semibold text-slate-500 uppercase tracking-wider mb-1">Raw JWT Token</label>
                <textarea
                  value={jwtInput}
                  onChange={(e) => setJwtInput(e.target.value)}
                  placeholder="Paste JWT string..."
                  rows={3}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-red-500/50 resize-none font-mono"
                />
              </div>
              <button
                type="submit"
                disabled={!jwtInput.trim() || jwtAnalyzing}
                className="w-full py-2 bg-slate-850 hover:bg-slate-700 disabled:opacity-40 disabled:hover:bg-slate-850 text-slate-100 text-xs font-semibold rounded-lg border border-slate-750 transition-colors"
              >
                {jwtAnalyzing ? 'Analyzing JWT...' : 'Analyze Token'}
              </button>
              
              {jwtError && (
                <div className="p-2.5 rounded-lg bg-red-950/40 border border-red-900/60 text-red-400 text-[10px]">
                  {jwtError}
                </div>
              )}

              {jwtResult && (
                <div className="space-y-2.5 text-[10px] bg-slate-950/80 p-3 rounded-lg border border-slate-900 max-h-[220px] overflow-y-auto">
                  <div className="flex justify-between items-center pb-1.5 border-b border-slate-900">
                    <span className="font-semibold text-slate-300">Audited Details</span>
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                      jwtResult.risk_level === 'CRITICAL' ? 'bg-red-650 text-white font-bold' :
                      jwtResult.risk_level === 'HIGH' ? 'bg-red-500/20 border border-red-500/40 text-red-400' :
                      jwtResult.risk_level === 'MEDIUM' ? 'bg-yellow-500/20 border border-yellow-500/40 text-yellow-400' :
                      'bg-emerald-500/20 border border-emerald-500/40 text-emerald-400'
                    }`}>
                      {jwtResult.risk_level}
                    </span>
                  </div>
                  
                  {jwtResult.findings.length > 0 && (
                    <div className="space-y-1.5 pt-1 border-b border-slate-900 pb-2">
                      <span className="text-[8px] font-bold text-slate-550 uppercase tracking-wider block">Audit Findings</span>
                      {jwtResult.findings.map((f: any, idx: number) => (
                        <div key={idx} className="bg-slate-900/50 p-2 rounded border border-slate-900">
                          <div className="flex justify-between items-center font-bold text-slate-200">
                            <span>{f.test}</span>
                            <span className={f.risk === 'CRITICAL' || f.risk === 'HIGH' ? 'text-red-450' : 'text-yellow-400'}>
                              {f.risk}
                            </span>
                          </div>
                          <p className="text-slate-400 text-[9px] mt-0.5 leading-normal">{f.description}</p>
                          <p className="text-[8px] text-emerald-400/90 mt-1 leading-normal font-sans">
                            <span className="font-bold text-slate-500 uppercase tracking-wider text-[7px]">Fix: </span>
                            {f.remediation}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 pt-1">
                    <span className="text-[8px] font-bold text-slate-550 uppercase tracking-wider block">Decoded Payload</span>
                    <pre className="p-2 bg-black/60 text-slate-300 rounded font-mono text-[9px] overflow-x-auto">
                      {JSON.stringify(jwtResult.payload, null, 2)}
                    </pre>
                  </div>
                  
                  <div className="space-y-1.5 pt-1">
                    <span className="text-[8px] font-bold text-slate-550 uppercase tracking-wider block">Decoded Header</span>
                    <pre className="p-2 bg-black/60 text-slate-300 rounded font-mono text-[9px] overflow-x-auto">
                      {JSON.stringify(jwtResult.header, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </form>
          )}
        </div>

        {/* Path Analysis Controller */}
        <div className="space-y-4 bg-slate-900/40 p-4 rounded-xl border border-slate-800/60">
          <div className="flex justify-between items-center">
            <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Attack Path Query</h2>
            {startNode && targetNode && (
              <span className={`px-2 py-0.5 rounded-full text-[9px] font-bold ${
                pathFound 
                  ? 'bg-red-500/20 border border-red-500/30 text-red-400 animate-pulse-slow' 
                  : 'bg-emerald-500/20 border border-emerald-500/30 text-emerald-400'
              }`}>
                {pathFound ? 'REACHABLE' : 'SECURED'}
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="block text-[10px] text-slate-500 font-semibold uppercase tracking-wider mb-1">Start Node</label>
              <select
                value={startNode || ''}
                onChange={(e) => onSelectStart(e.target.value || null)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-red-500/50"
              >
                <option value="">Select source...</option>
                {nodesList.map(n => (
                  <option key={n.id} value={n.id}>[{n.domain.substring(0, 4)}] {n.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[10px] text-slate-500 font-semibold uppercase tracking-wider mb-1">Target Node</label>
              <select
                value={targetNode || ''}
                onChange={(e) => onSelectTarget(e.target.value || null)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-red-500/50"
              >
                <option value="">Select target...</option>
                {nodesList.map(n => (
                  <option key={n.id} value={n.id}>[{n.domain.substring(0, 4)}] {n.label}</option>
                ))}
              </select>
            </div>
          </div>

          {/* Active path list */}
          {startNode && targetNode && (
            <div className="mt-3 pt-3 border-t border-slate-800/80 space-y-2">
              <span className="text-[10px] text-slate-500 font-semibold uppercase tracking-wider block">Exploit Path Details</span>
              {pathFound ? (
                <div className="text-[11px] space-y-1 bg-slate-950/80 p-3 rounded-lg border border-slate-900 font-mono text-slate-300">
                  <div className="text-sky-400 font-semibold flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                    <span>Start: {getNodeLabel(startNode)}</span>
                  </div>
                  {shortestPath.map((edgeId) => {
                    // Extract endpoint target
                    const parts = edgeId.split('->');
                    const targetName = parts[1] ? parts[1].split(':')[0] : 'Node';
                    const relType = edgeId.split(':')[1] || 'TRIGGERS';
                    return (
                      <div key={edgeId} className="pl-4 py-0.5 border-l border-slate-800 border-dashed relative">
                        <span className="text-[9px] text-slate-500 block uppercase font-sans tracking-wide">↳ {relType}</span>
                        <span className="text-red-400 font-semibold">{getNodeLabel(targetName)}</span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="p-3 bg-emerald-950/30 border border-emerald-900/40 rounded-lg text-xs text-emerald-400 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                  <span>No traversal path identified. Internal target is secured against external boundaries.</span>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Patch / Remediation priorities */}
        <div className="space-y-3">
          <h2 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Dynamic Remediation Adviser</h2>
          
          {excludedNodes.length > 0 && (
            <div className="bg-slate-900/60 p-3 rounded-xl border border-slate-800/80 space-y-2">
              <span className="text-[10px] text-slate-400 font-semibold uppercase tracking-wider block">Active Simulation Patches</span>
              <div className="flex flex-wrap gap-1.5">
                {excludedNodes.map(nodeId => (
                  <span
                    key={nodeId}
                    onClick={() => onToggleRemediate(nodeId)}
                    className="cursor-pointer text-[9px] bg-emerald-950 border border-emerald-800 text-emerald-400 px-2 py-0.5 rounded-full flex items-center gap-1 hover:bg-red-950/60 hover:border-red-900 hover:text-red-400 transition-colors"
                  >
                    <span>Patch: {getNodeLabel(nodeId)}</span>
                    <span className="text-xs font-bold font-sans">×</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {remediationPriorities.length > 0 ? (
            <div className="space-y-2.5">
              {remediationPriorities.map((item) => (
                <div key={item.node_id} className="bg-slate-900/60 border border-slate-800 hover:border-slate-700/80 rounded-xl p-3.5 transition-all">
                  <div className="flex justify-between items-start gap-1">
                    <span className="px-2 py-0.5 rounded text-[8px] bg-slate-950 border border-slate-850 font-mono text-slate-400 uppercase font-semibold">
                      Rank {item.rank}
                    </span>
                    <button
                      onClick={() => onToggleRemediate(item.node_id)}
                      className={`text-[9px] font-bold px-2 py-0.5 rounded transition-all ${
                        excludedNodes.includes(item.node_id)
                          ? 'bg-slate-800 text-slate-400 border border-slate-700'
                          : 'bg-emerald-500/20 border border-emerald-500/40 text-emerald-400 hover:bg-emerald-500/30'
                      }`}
                    >
                      {excludedNodes.includes(item.node_id) ? 'Patched' : 'Apply Patch'}
                    </button>
                  </div>
                  
                  <div className="mt-2 text-xs font-bold text-slate-200">{item.label}</div>
                  <div className="text-[10px] text-slate-400 mt-1 leading-relaxed">{item.impact}</div>
                  <div className="mt-2.5 p-2 bg-slate-950/60 border border-slate-900 rounded text-[9px] text-slate-400 font-sans leading-relaxed">
                    <span className="text-slate-500 font-bold tracking-wider uppercase block text-[8px] mb-0.5">Recommendation:</span>
                    {item.remediation_action}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-4 bg-slate-900/30 border border-slate-800/80 rounded-xl text-center text-xs text-slate-500">
              {startNode && targetNode 
                ? 'No active remediation path required.'
                : 'Define a Start and Target query node to compute optimization priorities.'}
            </div>
          )}
        </div>

      </div>
    </aside>
  );
};
