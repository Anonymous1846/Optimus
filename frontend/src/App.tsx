import { useState, useEffect, useCallback } from 'react';
import {
  ReactFlow,
  MiniMap,
  Controls,
  Background,
  useNodesState,
  useEdgesState,
  BackgroundVariant
} from '@xyflow/react';
import type { Node, Edge } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Sidebar } from './components/Sidebar';
import { CustomSecurityNode } from './components/CustomNode';
import type { GraphResponse, SimulateResponse, RemediationPriority } from './types';

// Register custom node type
const nodeTypes = {
  securityNode: CustomSecurityNode
};

const API_BASE = 'http://localhost:8000/api';

export default function App() {
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  
  const [dbStatus, setDbStatus] = useState({ connected: false, type: 'In-Memory Fallback Graph' });
  const [startNode, setStartNode] = useState<string | null>(null);
  const [targetNode, setTargetNode] = useState<string | null>(null);
  const [excludedNodes, setExcludedNodes] = useState<string[]>([]);
  const [shortestPath, setShortestPath] = useState<string[]>([]);
  const [pathFound, setPathFound] = useState(false);
  const [remediationPriorities, setRemediationPriorities] = useState<RemediationPriority[]>([]);
  const [loading, setLoading] = useState(false);

  // Fetch database status
  const fetchDbStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/db-status`);
      if (res.ok) {
        const data = await res.json();
        setDbStatus(data);
      }
    } catch (err) {
      console.error('Failed to fetch DB status:', err);
    }
  };

  // Main graph fetching routine
  const fetchGraph = useCallback(async (
    start: string | null = null,
    target: string | null = null,
    exclusions: string[] = []
  ) => {
    setLoading(true);
    try {
      const exStr = exclusions.join(',');
      let url = `${API_BASE}/graph`;
      const params: string[] = [];
      if (start) params.push(`start=${start}`);
      if (target) params.push(`target=${target}`);
      if (exStr) params.push(`excluded_nodes=${exStr}`);
      
      if (params.length > 0) {
        url += `?${params.join('&')}`;
      }
      
      const res = await fetch(url);
      if (res.ok) {
        const data: GraphResponse = await res.json();
        
        // Pass interactions callbacks into node.data so custom node buttons can trigger them
        const mappedNodes = data.nodes.map(n => ({
          ...n,
          data: {
            ...n.data,
            isStart: n.id === start,
            isTarget: n.id === target,
            isRemediated: exclusions.includes(n.id),
            onSelectStart: (id: string) => handleSelectStart(id),
            onSelectTarget: (id: string) => handleSelectTarget(id),
            onToggleRemediate: (id: string) => handleToggleRemediate(id)
          }
        }));
        
        setNodes(mappedNodes);
        setEdges(data.edges);
        setShortestPath(data.shortest_path_edges);
        setPathFound(data.path_found);
      }
    } catch (err) {
      console.error('Failed to fetch graph:', err);
    } finally {
      setLoading(false);
    }
  }, [setNodes, setEdges]);

  // Recalculates paths and remediation suggestions when exclusions or selections change
  const computeRemediation = useCallback(async (
    start: string | null,
    target: string | null,
    exclusions: string[]
  ) => {
    try {
      const res = await fetch(`${API_BASE}/simulate-remediation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          excluded_nodes: exclusions,
          excluded_edges: [],
          start_node: start,
          target_node: target
        })
      });
      
      if (res.ok) {
        const data: SimulateResponse = await res.json();
        
        const mappedNodes = data.nodes.map(n => ({
          ...n,
          data: {
            ...n.data,
            isStart: n.id === start,
            isTarget: n.id === target,
            isRemediated: exclusions.includes(n.id),
            onSelectStart: (id: string) => handleSelectStart(id),
            onSelectTarget: (id: string) => handleSelectTarget(id),
            onToggleRemediate: (id: string) => handleToggleRemediate(id)
          }
        }));
        
        setNodes(mappedNodes);
        setEdges(data.edges);
        setShortestPath(data.shortest_path_edges);
        setPathFound(data.path_found);
        setRemediationPriorities(data.remediation_priorities);
      }
    } catch (err) {
      console.error('Simulation calculation failed:', err);
    }
  }, [setNodes, setEdges]);

  // Interaction handlers
  const handleSelectStart = (id: string | null) => {
    const newStart = startNode === id ? null : id;
    setStartNode(newStart);
  };

  const handleSelectTarget = (id: string | null) => {
    const newTarget = targetNode === id ? null : id;
    setTargetNode(newTarget);
  };

  const handleToggleRemediate = (id: string) => {
    setExcludedNodes(prev => {
      const next = prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id];
      return next;
    });
  };

  // Seed standard E-Commerce Mock data
  const handleSeedMockData = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/seed`, { method: 'POST' });
      if (res.ok) {
        setStartNode('n_ext_ip');
        setTargetNode('s3_invoices');
        setExcludedNodes([]);
        setRemediationPriorities([]);
        await fetchGraph('n_ext_ip', 's3_invoices', []);
      }
    } catch (err) {
      console.error('Failed to seed:', err);
    } finally {
      setLoading(false);
    }
  };

  // Clear graph database
  const handleClearGraph = async () => {
    if (!window.confirm('Are you sure you want to clear the entire graph database?')) return;
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/clear`, { method: 'POST' });
      if (res.ok) {
        setStartNode(null);
        setTargetNode(null);
        setExcludedNodes([]);
        setNodes([]);
        setEdges([]);
        setShortestPath([]);
        setPathFound(false);
        setRemediationPriorities([]);
      }
    } catch (err) {
      console.error('Failed to clear graph:', err);
    } finally {
      setLoading(false);
    }
  };

  // File Upload
  const handleUploadFile = async (scanType: string, file: File) => {
    const formData = new FormData();
    formData.append('scan_type', scanType);
    formData.append('file', file);

    const res = await fetch(`${API_BASE}/upload`, {
      method: 'POST',
      body: formData
    });

    if (!res.ok) {
      const errData = await res.json();
      throw new Error(errData.detail || 'Failed to upload and parse file.');
    }

    // Refresh graph after upload
    await fetchGraph(startNode, targetNode, excludedNodes);
  };

  // Trigger automated Nmap scan
  const handleTriggerNmapScan = async (target: string, scanType: string) => {
    const res = await fetch(`${API_BASE}/scan/nmap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, scan_type: scanType })
    });

    if (!res.ok) {
      const errData = await res.json();
      throw new Error(errData.detail || 'Failed to trigger and parse automated Nmap scan.');
    }

    // Refresh graph after scan completes
    await fetchGraph(startNode, targetNode, excludedNodes);
  };

  // Fetch initial graph and DB status
  useEffect(() => {
    fetchDbStatus();
    fetchGraph(null, null, []);
  }, [fetchGraph]);

  // Recalculate shortest path / suggestions when parameters change
  useEffect(() => {
    computeRemediation(startNode, targetNode, excludedNodes);
  }, [startNode, targetNode, excludedNodes, computeRemediation]);

  const handleExportSarif = () => {
    window.open(`${API_BASE}/export/sarif`, '_blank');
  };

  const handleLinkCrossDomain = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/link`, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        alert(`Cross-domain linking complete! Created ${data.edges_created} new relationships.`);
        await fetchGraph(startNode, targetNode, excludedNodes);
      } else {
        alert('Failed to trigger cross-domain linking.');
      }
    } catch (err) {
      console.error('Failed to link cross-domain:', err);
      alert('Error linking cross-domain.');
    } finally {
      setLoading(false);
    }
  };

  const handleDbReconnect = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/db-reconnect`, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        alert(data.message);
        await fetchDbStatus();
        await fetchGraph(startNode, targetNode, excludedNodes);
      } else {
        alert('Failed to reconnect database.');
      }
    } catch (err) {
      console.error('Failed to reconnect database:', err);
      alert('Error reconnecting database.');
    } finally {
      setLoading(false);
    }
  };

  // Extract quick lists of active nodes for search fields
  const nodesList = nodes.map(n => ({
    id: n.id,
    label: n.data.label as string,
    domain: n.data.domain as string
  }));

  return (
    <div className="flex w-screen h-screen bg-slate-950 overflow-hidden font-sans">
      
      {/* Control Panel / Sidebar */}
      <Sidebar
        dbStatus={dbStatus}
        startNode={startNode}
        targetNode={targetNode}
        nodesList={nodesList}
        shortestPath={shortestPath}
        pathFound={pathFound}
        remediationPriorities={remediationPriorities}
        excludedNodes={excludedNodes}
        onSelectStart={handleSelectStart}
        onSelectTarget={handleSelectTarget}
        onClearGraph={handleClearGraph}
        onSeedMockData={handleSeedMockData}
        onToggleRemediate={handleToggleRemediate}
        onUploadFile={handleUploadFile}
        onTriggerNmapScan={handleTriggerNmapScan}
        loading={loading}
        onExportSarif={handleExportSarif}
        onLinkCrossDomain={handleLinkCrossDomain}
        onDbReconnect={handleDbReconnect}
      />

      {/* ReactFlow Canvas Panel */}
      <div className="flex-1 h-screen relative">
        
        {/* Absolute Background Swimlanes Stacked Vertically */}
        <div className="absolute inset-0 pointer-events-none z-0 flex flex-col">
          {/* Lane 1: Network Perimeter */}
          <div className="h-[200px] border-b border-slate-900/60 bg-slate-950/20 px-6 py-4 flex flex-col justify-between">
            <div className="flex items-center gap-2">
              <span className="text-[10px] tracking-[0.2em] font-mono text-sky-400/50 bg-sky-950/20 px-2 py-0.5 rounded border border-sky-900/20 uppercase font-bold">
                LANE 1: Network Perimeter
              </span>
              <span className="text-[9px] text-slate-600 font-medium">Exposed ingress and active scan surfaces (Nmap, Nessus)</span>
            </div>
          </div>
          
          {/* Lane 2: Web & API Routing */}
          <div className="h-[200px] border-b border-slate-900/60 bg-slate-950/10 px-6 py-4 flex flex-col justify-between">
            <div className="flex items-center gap-2">
              <span className="text-[10px] tracking-[0.2em] font-mono text-emerald-400/50 bg-emerald-950/20 px-2 py-0.5 rounded border border-emerald-900/20 uppercase font-bold">
                LANE 2: Web & API Routing
              </span>
              <span className="text-[9px] text-slate-600 font-medium">Reverse proxies, CDN gates, and endpoints (Burp, ZAP)</span>
            </div>
          </div>
          
          {/* Lane 3: Application & Logic */}
          <div className="h-[200px] border-b border-slate-900/60 bg-slate-950/20 px-6 py-4 flex flex-col justify-between">
            <div className="flex items-center gap-2">
              <span className="text-[10px] tracking-[0.2em] font-mono text-purple-400/50 bg-purple-950/20 px-2 py-0.5 rounded border border-purple-900/20 uppercase font-bold">
                LANE 3: Code & Logical Application
              </span>
              <span className="text-[9px] text-slate-600 font-medium">OWASP Top 10 vulnerabilities, AST leaks (Semgrep)</span>
            </div>
          </div>
          
          {/* Lane 4: Infrastructure & Identity */}
          <div className="flex-1 bg-slate-950/30 px-6 py-4 flex flex-col justify-between">
            <div className="flex items-center gap-2">
              <span className="text-[10px] tracking-[0.2em] font-mono text-amber-400/50 bg-amber-950/20 px-2 py-0.5 rounded border border-amber-900/20 uppercase font-bold">
                LANE 4: Infrastructure & Identity
              </span>
              <span className="text-[9px] text-slate-600 font-medium">Active Directory, cloud storage, keys, IAM privileges</span>
            </div>
          </div>
        </div>

        {/* Canvas UI */}
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          nodeTypes={nodeTypes}
          fitView
          minZoom={0.2}
          maxZoom={1.5}
          className="z-10 relative"
        >
          <Background variant={BackgroundVariant.Dots} gap={24} size={1} color="#1e293b" />
          <Controls className="!bg-slate-900 !border-slate-800" />
          <MiniMap
            nodeColor={(node) => {
              switch (node.data.severity) {
                case 'CRITICAL': return '#ef4444';
                case 'HIGH': return '#f97316';
                case 'MEDIUM': return '#eab308';
                default: return '#64748b';
              }
            }}
            maskColor="rgba(3, 7, 18, 0.7)"
            className="!bg-slate-900 !border-slate-850"
          />
        </ReactFlow>
        
        {/* Floating Quick Stats Indicator */}
        <div className="absolute top-4 right-4 z-20 flex gap-2">
          <div className="px-3.5 py-2 rounded-xl bg-slate-900/80 border border-slate-800 backdrop-blur-md text-[11px] flex items-center gap-2 text-slate-300 shadow-xl">
            <span className="w-2 h-2 rounded-full bg-red-500"></span>
            <span>Nodes: {nodes.filter(n => !n.data.isRemediated).length}</span>
          </div>
          <div className="px-3.5 py-2 rounded-xl bg-slate-900/80 border border-slate-800 backdrop-blur-md text-[11px] flex items-center gap-2 text-slate-300 shadow-xl">
            <span className="w-2 h-2 rounded-full bg-slate-500"></span>
            <span>Simulated Patches: {excludedNodes.length}</span>
          </div>
        </div>

      </div>
    </div>
  );
}
