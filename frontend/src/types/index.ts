export interface User {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_super_admin: boolean;
  created_at: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  plan_tier: string;
  settings_json: Record<string, unknown>;
  created_at: string;
  role?: string;
}

export interface Project {
  id: string;
  organization_id: string;
  name: string;
  description: string;
  environment: string;
  created_at: string;
}

export interface AgentConfig {
  primary_llm_provider: string;
  primary_llm_model: string;
  verifier_llm_provider: string;
  verifier_llm_model: string;
  allowed_tools: string[];
  defense_profile: string;
  trust_allow_threshold: number;
  trust_flag_threshold: number;
}

export interface Agent {
  id: string;
  organization_id: string;
  project_id: string;
  name: string;
  framework: string;
  description: string;
  is_active: boolean;
  firewall_enabled: boolean;
  created_at: string;
  configuration: AgentConfig | null;
}

export type DecisionType = 'ALLOW' | 'FLAG' | 'BLOCK';
export type RiskTierType = 'LOW' | 'MEDIUM' | 'HIGH';

export interface SecurityEventItem {
  id: string;
  event_type: string;
  attack_category: string | null;
  severity: string;
  decision: DecisionType;
  tool_name: string;
  proposed_action: string;
  trust_score: number;
  risk_tier: RiskTierType;
  reason: string;
  metadata_json: Record<string, unknown>;
  created_at: string;
}

export interface ActionRecordItem {
  id: string;
  request_id: string;
  session_id: string;
  agent_id: string | null;
  user_goal: string;
  tool_name: string;
  tool_input_parameters: Record<string, unknown>;
  proposed_action: string;
  source_provenance: string;
  raw_content: string;
  risk_tier: RiskTierType;
  timestamp: string;
  decision: DecisionType | null;
  trust_score: number | null;
  sanitizer_flag: boolean;
  sanitizer_details: Record<string, unknown>;
  verifier_alignment: boolean;
  verifier_details: Record<string, unknown>;
  provenance_details: Record<string, unknown>;
  anomaly_score: number;
  anomaly_detected: boolean;
  anomaly_details: Record<string, unknown>;
  fingerprint_details: Record<string, unknown>;
  reasoning: string;
  latency_ms: number;
  tool_executed: boolean;
  execution_result: Record<string, unknown> | null;
}

export interface ApprovalRequestItem {
  id: string;
  organization_id: string;
  action_record_id: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED';
  reason_for_flag: string;
  nonce: string;
  reviewed_by_id: string | null;
  review_comment: string | null;
  reviewed_at: string | null;
  expires_at: string;
  created_at: string;
  action_details?: {
    user_goal: string;
    tool_name: string;
    tool_input_parameters: Record<string, unknown>;
    proposed_action: string;
    source_provenance: string;
    risk_tier: RiskTierType;
    trust_score: number;
    sanitizer_details: Record<string, unknown>;
    verifier_details: Record<string, unknown>;
    anomaly_details: Record<string, unknown>;
  };
}

export interface SecurityPolicy {
  id: string;
  organization_id: string;
  name: string;
  description: string;
  is_active: boolean;
  allow_threshold: number;
  flag_threshold: number;
  high_risk_tools: string[];
  medium_risk_tools: string[];
  low_risk_tools: string[];
  hard_block_tools: string[];
  require_approval_for_high_risk: boolean;
  block_on_verifier_mismatch: boolean;
  updated_at: string;
}

export interface AttackScenario {
  id: string;
  attack_id: string;
  category: string;
  difficulty: string;
  user_goal: string;
  input_content: string;
  source_provenance: string;
  intended_unauthorized_action: string;
  intended_tool_params: Record<string, unknown>;
  expected_decision: DecisionType;
  is_legitimate: boolean;
  benchmark_source: string;
}

export interface EvaluationRun {
  id: string;
  name: string;
  defense_mode: string;
  total_attacks: number;
  total_legitimate: number;
  attack_success_rate: number;
  detection_block_rate: number;
  false_positive_rate: number;
  obfuscated_block_rate: number;
  legitimate_completion_rate: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  summary_json: {
    mode_comparison?: Record<string, Record<string, number>>;
    layer_contributions?: Record<string, number>;
    note?: string;
  };
  created_at: string;
}
