export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type Domain = 'NETWORK' | 'WEB_API' | 'LOGICAL' | 'INFRA' | 'AD';
export type Criticality = 'CROWN_JEWEL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface NodeData {
  label: string;
  domain: Domain;
  owasp_id?: string;
  cve_id?: string;
  severity: Severity;
  criticality?: Criticality;
  cvss?: number;
  type: string;
  description?: string;
  arn?: string;
  path?: string;
  method?: string;
  attck_tactic_id?: string;
  attck_tactic_name?: string;
  attck_tactic_phase?: string;
  nvd_description?: string;
  nvd_published?: string;
  nvd_cwe_ids?: string[] | string;
  epss_score?: number;
  cisa_kev?: boolean;
  openapi_declared?: boolean;
  scanned?: boolean;
  shadow_api?: boolean;
  zombie_api?: boolean;
  auth_required?: boolean;
  confidence?: number;
  evidence?: string;
  first_seen?: string;
  last_seen?: string;
  scan_id?: string;
}

export interface EdgeData {
  type?: string;
  confidence?: number;
  evidence?: string;
  auto_linked?: boolean;
}

export interface RemediationPriority {
  rank: number;
  node_id: string;
  label: string;
  domain: string;
  severity: string;
  impact: string;
  remediation_action: string;
  betweenness_centrality?: number;
}

export interface GraphResponse {
  nodes: any[];
  edges: any[];
  shortest_path_edges: string[];
  path_found: boolean;
}

export interface SimulateResponse {
  nodes: any[];
  edges: any[];
  shortest_path_edges: string[];
  path_found: boolean;
  remediation_priorities: RemediationPriority[];
}

export interface WeightedPathResponse {
  total_cost: number;
  path_nodes: string[];
  path_edges: string[];
  reachable: boolean;
}

export interface CentralityResponse {
  centrality: Record<string, number>;
  remediation_ranking: Array<{
    node_id: string;
    label: string;
    betweenness: number;
    severity: string;
    remediation_score: number;
  }>;
}

export interface ScanSession {
  id: string;
  scan_type: string;
  source: string;
  started_at: string;
  completed_at: string | null;
  node_count: number;
  edge_count: number;
}

export interface AuthToken {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: { username: string; role: string };
}
