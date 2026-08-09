import { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { Shield, Skull, Network, Server, UserCheck } from 'lucide-react';
import type { NodeData } from '../types';

interface CustomNodeProps {
  id: string;
  data: NodeData & {
    isStart?: boolean;
    isTarget?: boolean;
    onSelectStart?: (id: string) => void;
    onSelectTarget?: (id: string) => void;
    isRemediated?: boolean;
    onToggleRemediate?: (id: string) => void;
  };
}

export const CustomSecurityNode = memo(({ id, data }: CustomNodeProps) => {
  const getSeverityStyles = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-red-950/90 border-red-500 text-red-100 shadow-red-900/20';
      case 'HIGH':
        return 'bg-orange-950/90 border-orange-500 text-orange-100 shadow-orange-900/20';
      case 'MEDIUM':
        return 'bg-yellow-950/90 border-yellow-600 text-yellow-100 shadow-yellow-900/10';
      case 'LOW':
      default:
        return 'bg-slate-900/90 border-slate-700 text-slate-100 shadow-black/40';
    }
  };

  const getDomainIcon = (domain: string) => {
    switch (domain) {
      case 'NETWORK':
        return <Network className="w-4 h-4 text-sky-400" />;
      case 'WEB_API':
        return <Server className="w-4 h-4 text-emerald-400" />;
      case 'LOGICAL':
        return <Skull className="w-4 h-4 text-purple-400" />;
      case 'INFRA':
        return <UserCheck className="w-4 h-4 text-amber-400" />;
      default:
        return <Shield className="w-4 h-4 text-slate-400" />;
    }
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return <span className="px-1.5 py-0.5 rounded text-[9px] bg-red-500/25 border border-red-500/50 text-red-400 font-bold">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-1.5 py-0.5 rounded text-[9px] bg-orange-500/25 border border-orange-500/50 text-orange-400 font-bold">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-1.5 py-0.5 rounded text-[9px] bg-yellow-500/20 border border-yellow-500/50 text-yellow-400 font-bold">MED</span>;
      case 'LOW':
      default:
        return <span className="px-1.5 py-0.5 rounded text-[9px] bg-slate-800 border border-slate-700 text-slate-400 font-medium">LOW</span>;
    }
  };

  // Node borders if selected as start/target
  let selectionBorder = 'border';
  if (data.isStart) {
    selectionBorder = 'border-2 border-dashed border-sky-400 ring-4 ring-sky-400/20 scale-[1.03]';
  } else if (data.isTarget) {
    selectionBorder = 'border-2 border-double border-red-500 ring-4 ring-red-500/20 scale-[1.03]';
  }

  const isRemediated = data.isRemediated || false;

  return (
    <div
      className={`p-4 rounded-xl shadow-2xl min-w-[240px] max-w-[280px] backdrop-blur-sm transition-all duration-300 ${getSeverityStyles(
        data.severity
      )} ${selectionBorder} ${isRemediated ? 'opacity-30 grayscale border-dashed border-slate-600' : ''}`}
    >
      {/* Top Handle */}
      <Handle type="target" position={Position.Top} className="!bg-slate-500" />

      {/* Header */}
      <div className="flex justify-between items-center text-xs font-semibold uppercase tracking-wider mb-2 border-b border-slate-800/50 pb-1.5">
        <div className="flex items-center gap-1.5 opacity-90">
          {getDomainIcon(data.domain)}
          <span className="text-[10px] text-slate-300 font-mono">{data.domain.replace('_', ' ')}</span>
        </div>
        <div className="flex items-center gap-1">
          {data.cvss && (
            <span className="px-1.5 py-0.5 rounded bg-black/40 text-[9px] font-mono text-slate-400">
              CVSS {data.cvss}
            </span>
          )}
          {getSeverityBadge(data.severity)}
        </div>
      </div>

      {/* Body */}
      <div className="my-2">
        <div className="text-sm font-bold truncate text-slate-100" title={data.label}>
          {data.label}
        </div>
        {data.description && (
          <div className="text-[10px] text-slate-400 mt-1 line-clamp-2 leading-relaxed">
            {data.description}
          </div>
        )}
      </div>

      {/* Contextual Info */}
      {(data.owasp_id || data.cve_id || data.path || data.attck_tactic_id || data.shadow_api || data.zombie_api || data.openapi_declared || data.auth_required || data.epss_score || data.cisa_kev || data.confidence) && (
        <div className="mt-2.5 pt-2 border-t border-slate-800/50 flex flex-wrap gap-1.5">
          {data.cisa_kev && (
            <span className="text-[9px] bg-red-900/80 border border-red-600/50 text-red-200 px-2 py-0.5 rounded font-mono font-bold uppercase animate-pulse" title="CISA Known Exploited Vulnerability — actively exploited in the wild.">
              🔴 CISA KEV
            </span>
          )}
          {data.epss_score !== undefined && data.epss_score !== null && (
            <span
              className={`text-[9px] px-2 py-0.5 rounded font-mono font-bold border ${
                data.epss_score > 0.5 ? 'bg-red-950/60 border-red-700/40 text-red-300'
                  : data.epss_score > 0.1 ? 'bg-orange-950/60 border-orange-700/40 text-orange-300'
                  : 'bg-slate-900/60 border-slate-700/40 text-slate-400'
              }`}
              title={`EPSS Score: ${(data.epss_score * 100).toFixed(1)}% probability of exploitation in the next 30 days.`}
            >
              EPSS {(data.epss_score * 100).toFixed(1)}%
            </span>
          )}
          {data.confidence !== undefined && data.confidence < 1.0 && (
            <span
              className={`text-[9px] px-2 py-0.5 rounded font-mono font-semibold border ${
                data.confidence >= 0.8 ? 'bg-emerald-950/40 border-emerald-800/40 text-emerald-400'
                  : data.confidence >= 0.5 ? 'bg-yellow-950/40 border-yellow-800/40 text-yellow-400'
                  : 'bg-slate-900/40 border-slate-700/40 text-slate-500'
              }`}
              title={`Link confidence: ${(data.confidence * 100).toFixed(0)}%. ${data.evidence || ''}`}
            >
              🔗 {(data.confidence * 100).toFixed(0)}%
            </span>
          )}
          {data.shadow_api && (
            <span className="text-[9px] bg-amber-950/80 border border-amber-500/50 text-amber-300 px-2 py-0.5 rounded font-mono font-bold uppercase" title="Undocumented endpoint active in scan results.">
              ⚠️ SHADOW API
            </span>
          )}
          {data.zombie_api && (
            <span className="text-[9px] bg-slate-900/80 border border-slate-700/50 text-slate-400 px-2 py-0.5 rounded font-mono font-bold uppercase" title="Declared in OpenAPI spec but never hit in scanned results.">
              🧟 ZOMBIE API
            </span>
          )}
          {data.openapi_declared && !data.zombie_api && (
            <span className="text-[9px] bg-blue-950/80 border border-blue-900/50 text-blue-400 px-2 py-0.5 rounded font-mono font-semibold" title="Declared in OpenAPI Spec.">
              📄 OpenAPI
            </span>
          )}
          {data.auth_required && (
            <span className="text-[9px] bg-emerald-950/80 border border-emerald-900/50 text-emerald-400 px-2 py-0.5 rounded font-mono font-semibold" title="Endpoint requires authentication credentials.">
              🔒 Auth
            </span>
          )}
          {data.owasp_id && (
            <span className="text-[9px] bg-red-950/50 border border-red-900/50 text-red-400 px-2 py-0.5 rounded font-mono">
              {data.owasp_id}
            </span>
          )}
          {data.cve_id && (
            <span className="text-[9px] bg-slate-950/60 border border-slate-800 text-slate-300 px-2 py-0.5 rounded font-mono">
              {data.cve_id}
            </span>
          )}
          {data.attck_tactic_id && data.attck_tactic_id !== 'UNMAPPED' && (
            <span
              className="text-[9px] bg-purple-950/50 border border-purple-900/50 text-purple-300 px-2 py-0.5 rounded font-mono"
              title={data.attck_tactic_name ? `${data.attck_tactic_name} (${data.attck_tactic_phase || ''})` : data.attck_tactic_id}
            >
              {data.attck_tactic_id}
            </span>
          )}
          {data.path && (
            <span className="text-[9px] bg-sky-950/40 border border-sky-900/40 text-sky-400 px-2 py-0.5 rounded font-mono max-w-[150px] truncate" title={data.path}>
              {data.method ? `${data.method} ` : ''}{data.path}
            </span>
          )}
        </div>
      )}

      {/* Quick Actions Panel */}
      <div className="mt-3 pt-2.5 border-t border-slate-800/40 flex justify-between items-center text-[10px]">
        <div className="flex gap-1.5">
          <button
            onClick={() => data.onSelectStart && data.onSelectStart(id)}
            disabled={isRemediated}
            className={`px-2 py-1 rounded transition-colors font-semibold ${
              data.isStart
                ? 'bg-sky-500 text-white font-bold'
                : 'bg-slate-800 text-sky-400 hover:bg-sky-500/20'
            }`}
          >
            Start
          </button>
          <button
            onClick={() => data.onSelectTarget && data.onSelectTarget(id)}
            disabled={isRemediated}
            className={`px-2 py-1 rounded transition-colors font-semibold ${
              data.isTarget
                ? 'bg-red-500 text-white font-bold'
                : 'bg-slate-800 text-red-400 hover:bg-red-500/20'
            }`}
          >
            Target
          </button>
        </div>

        <button
          onClick={() => data.onToggleRemediate && data.onToggleRemediate(id)}
          className={`px-2 py-1 rounded transition-colors border text-[9px] font-semibold ${
            isRemediated
              ? 'bg-slate-800 text-slate-400 border-slate-700 hover:bg-slate-700'
              : 'bg-slate-900 text-emerald-400 border-emerald-950 hover:bg-emerald-950/40'
          }`}
        >
          {isRemediated ? 'Unpatch' : 'Simulate Patch'}
        </button>
      </div>

      {/* Bottom Handle */}
      <Handle type="source" position={Position.Bottom} className="!bg-slate-500" />
    </div>
  );
});

CustomSecurityNode.displayName = 'CustomSecurityNode';
