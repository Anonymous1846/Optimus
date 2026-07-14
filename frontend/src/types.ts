export interface NodeData {
  label: string;
  domain: 'NETWORK' | 'WEB_API' | 'LOGICAL' | 'INFRA';
  owasp_id?: string;
  cve_id?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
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
  openapi_declared?: boolean;
  scanned?: boolean;
  shadow_api?: boolean;
  zombie_api?: boolean;
  auth_required?: boolean;
}

export interface EdgeData {
  type?: string;
}

export interface RemediationPriority {
  rank: number;
  node_id: string;
  label: string;
  domain: string;
  severity: string;
  impact: string;
  remediation_action: string;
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
