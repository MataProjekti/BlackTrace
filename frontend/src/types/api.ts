export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Role = "owner" | "admin" | "analyst" | "viewer";

export interface HealthResponse {
  status: string;
  service?: string;
  version?: string;
  checked_at?: string;
}

export interface TokenResponse {
  access_token: string;
  token_type?: string;
  expires_in?: number;
}

export interface MfaRequired {
  mfa_required: true;
  challenge_token: string;
  expires_in: number;
}

export type LoginResult = TokenResponse | MfaRequired;

export interface Me {
  user_id: string;
  email: string;
  full_name: string;
  organization_id: string;
  organization_name: string;
  organization_description: string | null;
  organization_logo_url: string | null;
  role: Role;
  permissions: string[];
  must_change_password: boolean;
}

export interface OrganizationSummary {
  organization_id: string;
  name: string;
  slug: string;
  description?: string | null;
  logo_url?: string | null;
  role: Role;
  is_current: boolean;
  member_count?: number;
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface SeverityCounters {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface MttMetric {
  overall_hours: number | null;
  sample_size: number;
  by_severity: Record<string, { avg_hours: number | null; count: number }>;
}

export interface TopRiskyAsset {
  asset_id: string;
  hostname: string;
  asset_type?: string;
  criticality: string;
  status?: string;
  is_internet_facing?: boolean;
  risk_score: number;
  open_findings: number;
  kev_findings: number;
  reasons?: string[];
}

export interface ScoreBreakdownItem {
  raw?: number;
  capped_penalty?: number;
  cap?: number;
  formula?: string;
  [k: string]: unknown;
}

export interface Overview {
  generated_at: string;
  is_simulated: boolean;
  range: { key: string; from: string; to: string };
  score: number;
  score_band: string;
  score_breakdown: Record<string, ScoreBreakdownItem>;
  score_methodology: string;
  severity_counters: SeverityCounters;
  open_vulnerabilities: number;
  total_vulnerabilities: number;
  kev_open: number;
  active_incidents: number;
  incidents_in_range: number;
  asset_count: number;
  top_risky_assets: TopRiskyAsset[];
  vulnerability_trend: Array<{ date: string; score: number; critical: number; high: number; medium: number; low: number; open: number; kev: number }>;
  mttr: MttMetric;
  mtta: MttMetric;
  mttc: MttMetric;
  sla_compliance: { tracked: number; overdue: number; compliant: number; percent: number };
  remediation_status_counts: Record<string, number>;
  alert_funnel: Array<{ stage: string; label: string; count: number }>;
  top_tactics: Array<{ tactic: string; count: number; is_simulated: boolean }>;
  recommendations?: DashboardRecommendation[];
  mitre_coverage?: {
    tactics: MitreTacticCoverage[];
    techniques: Array<{ technique: string; count: number; is_simulated: boolean }>;
    covered_tactics: number;
    total_tactics: number;
    note: string;
  };
  recent_events?: DashboardEvent[];
  simulation_activity?: {
    total: number;
    completed: number;
    by_module: Record<string, number>;
    average_percent: number | null;
    recent: Array<{
      id: string;
      module: string;
      scenario_id: string;
      title: string;
      difficulty: string;
      status: string;
      score: number;
      max_score: number;
      percent: number | null;
      completed_at: string | null;
      created_at: string | null;
      is_simulated: boolean;
    }>;
    is_simulated: boolean;
  };
  threat_intel?: {
    total_cves: number;
    kev_count: number;
    last_sync_at: string | null;
    recent_syncs: Array<{ source: string; status: string; started_at: string | null; finished_at: string | null; records_processed: number; created_count: number }>;
    source: string;
  };
}

export interface AlertItem {
  id: string;
  title: string;
  description: string | null;
  rule: string;
  severity: Severity;
  status: string;
  asset_id: string | null;
  incident_id: string | null;
  mitre_tactic: string | null;
  is_simulated: boolean;
  source: string;
  scenario_id: string | null;
  triggered_at: string;
}

export interface CveListItem {
  id: string;
  cve_id: string;
  description: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_v2_score?: number | null;
  severity: Severity;
  is_kev: boolean;
  kev_due_date: string | null;
  published_at: string | null;
  modified_at: string | null;
  vuln_status: string | null;
  is_simulated: boolean;
  source: string;
  affected_asset_count: number;
  remediation_status: string | null;
}

export interface Finding {
  id: string;
  asset_id: string;
  hostname?: string;
  cve_id?: string;
  cve?: string;
  status: string;
  match_confidence?: string;
  match_reason?: string;
  priority_score?: number;
  priority_components?: Record<string, number>;
  sla_due_at?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  accepted_justification?: string | null;
  accepted_until?: string | null;
  notes?: string | null;
  hosts?: string[];
  [k: string]: unknown;
}

export interface CveDetail {
  id: string;
  cve_id: string;
  description: string;
  published_at: string | null;
  modified_at: string | null;
  cvss: { score: number | null; vector: string | null; version: string | null; v2_score: number | null; v2_vector: string | null };
  severity: Severity;
  cwe_ids: string[];
  references: string[] | Array<{ url?: string; source?: string; tags?: string[] }>;
  vuln_status: string | null;
  is_simulated: boolean;
  source: string;
  kev: {
    is_kev: boolean;
    date_added: string | null;
    due_date: string | null;
    required_action: string | null;
    ransomware_use: string | null;
  };
  affected_products: Array<Record<string, unknown>>;
  my_affected_assets: AffectedFinding[];
  [k: string]: unknown;
}

export interface AffectedFinding {
  finding_id: string;
  asset_id: string;
  hostname: string;
  criticality: string;
  is_internet_facing: boolean;
  status: string;
  match_confidence: string | null;
  match_reason: string | null;
  matched_software: Record<string, unknown> | null;
  priority_score: number | null;
  priority: {
    score?: number;
    formula?: string;
    weights?: Record<string, number>;
    components?: Record<string, { points?: number; explanation?: string; raw?: unknown; [k: string]: unknown }>;
  } | null;
  sla_due_at?: string | null;
  sla_overdue?: boolean;
  first_seen?: string | null;
  last_seen?: string | null;
  accepted_justification?: string | null;
  accepted_until?: string | null;
  history?: Array<Record<string, unknown>>;
}

export interface Asset {
  id: string;
  hostname: string;
  ip_address: string | null;
  asset_type: string;
  os: string | null;
  environment: string | null;
  status: string;
  criticality: string;
  owner_team: string | null;
  is_internet_facing: boolean;
  description: string | null;
  is_simulated: boolean;
  created_at: string | null;
  updated_at: string | null;
}

export interface AssetDetail extends Asset {
  software?: Array<{ id?: string; name: string; version: string | null; vendor: string | null; cpe?: string | null; part?: string | null }>;
  vulnerabilities?: Finding[];
  config_findings?: Array<{ id: string; title: string; description: string | null; severity: Severity; status: string; is_simulated: boolean }>;
  relationships?: Array<{ id: string; source_asset_id?: string; target_asset_id?: string; target_hostname?: string; relation_type: string; protocol?: string | null; port?: number | null; notes?: string | null }>;
  [k: string]: unknown;
}

export interface Relationship {
  id: string;
  source_asset_id?: string;
  source_hostname?: string;
  target_asset_id?: string;
  target_hostname?: string;
  relation_type: string;
  protocol?: string | null;
  port?: number | null;
  notes?: string | null;
  is_simulated?: boolean;
  [k: string]: unknown;
}

export interface Incident {
  id: string;
  title: string;
  description: string | null;
  severity: Severity;
  category: string;
  status: string;
  allowed_next_states: string[];
  assignee_id: string | null;
  reporter_id: string | null;
  mitre_tactics: string[];
  resolution_summary: string | null;
  detected_at: string | null;
  contained_at: string | null;
  resolved_at: string | null;
  created_at: string | null;
  updated_at: string | null;
  is_simulated: boolean;
  source: string;
  [k: string]: unknown;
}

export interface IncidentTimelineEvent {
  id?: string;
  event_type?: string;
  message?: string;
  occurred_at?: string;
  created_at?: string;
  actor_id?: string | null;
  severity?: string | null;
  payload?: Record<string, unknown> | null;
  [k: string]: unknown;
}

export interface SimulatorScenario {
  id: string;
  name: string;
  description: string;
  duration_seconds: number;
  stages?: Array<{ at: number; event_type: string; mitre_tactic: string; mitre_technique: string; severity: string }>;
  auto_incident?: string | null;
  is_simulated: boolean;
  source?: string;
  [k: string]: unknown;
}

export interface SimulatorRun {
  id: string;
  scenario: string;
  speed_multiplier: number;
  duration_seconds: number;
  seed: number | null;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  current_stage: number | null;
  events_emitted: number;
  created_incidents: number;
  is_simulated: boolean;
  source: string;
  attack_path: string[];
  config: Record<string, unknown> | null;
}

export interface ReportExecutiveSummary {
  security_score: number;
  score_band: string;
  open_vulnerabilities: number;
  total_findings: number;
  kev_open: number;
  active_incidents: number;
  incidents_in_period: number;
  asset_count: number;
  sla_compliance_percent: number;
}

export interface ReportData {
  report_type: string;
  period_type: string;
  organization_id: string;
  generated_at: string;
  period: { from: string; to: string };
  is_simulated: boolean;
  executive_summary: ReportExecutiveSummary;
  severity_distribution: SeverityCounters;
  remediation_status_counts: Record<string, number>;
  top_cves: Array<{ cve_id: string; cvss_score: number | null; severity: string; is_kev: boolean; affected_assets: number }>;
  kev_exposure: Record<string, unknown>;
  sla_compliance: { tracked: number; overdue: number; percent: number };
  mtta: MttMetric;
  mttc: MttMetric;
  mttr: MttMetric;
  incidents_by_category: Record<string, number>;
  simulated_activity: { label: string; note: string; simulated_events: number; simulated_alerts: number; simulated_incidents: number };
  methodology_notes: string[];
}

export interface GeneratedReport {
  id: string;
  report_type: string;
  period_type?: string;
  format?: string;
  fmt?: string;
  filename: string;
  size_bytes?: number;
  mime_type?: string;
  created_at?: string;
  period_start?: string;
  period_end?: string;
  download_url?: string;
  [k: string]: unknown;
}

export interface AuditLogItem {
  id: string;
  created_at: string;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  request_id: string | null;
  changes: Record<string, unknown> | null;
}

export interface AuditLogPage {
  items: AuditLogItem[];
  total: number;
  limit?: number;
  offset?: number;
}

export interface OrgSettings {
  organization_id?: string;
  organization_name?: string;
  name?: string;
  description?: string | null;
  logo_url?: string | null;
  sla_days: Record<string, number>;
  kev_sla_days: number;
  security_settings?: OrgSecuritySettings;
  [k: string]: unknown;
}

export interface Member {
  id?: string;
  membership_id?: string;
  user_id?: string;
  email: string;
  full_name?: string;
  role: Role;
  is_active?: boolean;
  [k: string]: unknown;
}

export interface RealtimeEvent {
  channel: string;
  type: string;
  organization_id?: string;
  data?: Record<string, unknown>;
  ts?: number;
}

// ---------------------------------------------------------------- platform upgrade

export type Difficulty = "beginner" | "intermediate" | "advanced" | "expert";

export interface ScenarioAlert {
  rule: string;
  title: string;
  severity: Severity | string;
  description: string;
}

export interface ScenarioStage {
  id: string;
  order?: number;
  name: string;
  description: string;
  telemetry: string[];
  alerts: ScenarioAlert[];
}

export interface ScenarioTask {
  id: string;
  type: string;
  prompt: string;
  options: string[];
  points: number;
  mitre: string;
  hint: string;
}

export interface ScenarioContainmentAction {
  id: string;
  label: string;
  detail: string;
}

export interface ScenarioContent {
  id: string;
  name: string;
  title: string;
  category: string;
  severity: Severity | string;
  color: string;
  accent: string;
  visual: string;
  ui_style?: string;
  tagline: string;
  description: string;
  mitre: Array<{ tactic: string; technique: string; name: string }>;
  stages: ScenarioStage[];
  artifacts: { files?: string[]; processes?: string[]; connections?: string[] };
  evidence: Array<{ label: string; value: string }>;
  detections: string[];
  defenses: string[];
  learning_objectives: string[];
  difficulty: Difficulty;
  hints_visible: boolean;
  tasks: ScenarioTask[];
  containment: ScenarioContainmentAction[];
  is_simulated: boolean;
  source: string;
  max_score?: number;
  difficulty_multiplier?: number;
}

export interface ScenarioSummary {
  id: string;
  name: string;
  title?: string;
  category: string;
  severity: Severity | string;
  color: string;
  accent: string;
  visual: string;
  ui_style?: string;
  tagline: string;
  stage_count: number;
  task_count: number;
  mitre_techniques: string[];
  is_simulated: boolean;
}

export interface TaskResult {
  task_id: string;
  prompt: string;
  type: string;
  selected: number[];
  correct: number[];
  selected_labels: string[];
  correct_labels: string[];
  is_correct: boolean;
  points_awarded: number;
  points: number;
  explanation: string;
  hint: string;
  mitre: string;
}

export interface ContainmentResult {
  id: string;
  label: string;
  detail: string;
  selected: boolean;
  correct: boolean;
  is_good_choice: boolean;
  explanation: string;
}

export interface Achievement {
  id: string;
  title: string;
  description: string;
}

export interface SimulationReport {
  module?: string;
  title?: string;
  scenario_id?: string;
  category?: string;
  severity?: string;
  difficulty?: string;
  score?: number;
  max_score?: number;
  percent?: number;
  grade?: string;
  band?: string;
  elapsed_seconds?: number | null;
  is_simulated: boolean;
  source?: string;
  note?: string;
  summary?: string;
  tasks?: TaskResult[];
  containment?: ContainmentResult[];
  clean_containment?: boolean;
  achievements?: Achievement[];
  recommendations?: string[];
  detections?: string[];
  defenses?: string[];
  learning_objectives?: string[];
  mitre?: Array<{ tactic: string; technique: string; name: string }>;
  artifacts?: { files?: string[]; processes?: string[]; connections?: string[] };
  evidence?: Array<{ label: string; value: string }>;
  stages?: Array<Record<string, unknown>>;
  analysis?: WebsiteAnalysis;
  target_url?: string;
  sandbox?: boolean;
  completed_at?: string;
  [k: string]: unknown;
}

export interface SimulationSessionSummary {
  id: string;
  module: "malware" | "exercise" | "website_attack" | string;
  scenario_id: string;
  title: string;
  category: string | null;
  difficulty: string;
  status: string;
  score: number;
  max_score: number;
  percent: number | null;
  grade: string | null;
  elapsed_seconds: number | null;
  target_url: string | null;
  achievements: Achievement[];
  risk_level: string | null;
  is_simulated: boolean;
  source: string;
  started_at: string | null;
  completed_at: string | null;
  result?: SimulationReport;
}

export interface CompareResult {
  sessions: Array<{
    id: string;
    module: string;
    scenario_id: string;
    title: string;
    difficulty: string;
    score: number;
    max_score: number;
    percent: number;
    grade: string | null;
    elapsed_seconds: number | null;
    achievements: string[];
    completed_at: string | null;
    is_simulated: boolean;
  }>;
  count: number;
  best_percent: number;
  average_percent: number;
  is_simulated: boolean;
  note: string;
}

export interface WebsiteFinding {
  id: string;
  title: string;
  severity: Severity | string;
  category: string;
  detail: string;
  recommendation: string;
}

export interface WebsiteHeaderStatus {
  header: string;
  label: string;
  importance: string;
  present: boolean;
  value: string | null;
}

export interface WebsiteAnalysis {
  analysis_id?: string | null;
  url: string;
  final_url: string;
  hostname: string;
  scheme: string;
  status_code: number | null;
  analyzed_at: string;
  scope: string;
  passive_only: boolean;
  sandbox: boolean;
  is_simulated: boolean;
  risk_score: number;
  risk_level: string;
  findings_count: number;
  severity_counts: Record<string, number>;
  findings: WebsiteFinding[];
  security_headers: WebsiteHeaderStatus[];
  headers: Record<string, string>;
  cookies_count: number;
  tls: {
    available?: boolean;
    version?: string | null;
    cipher?: string | null;
    issuer?: string;
    subject?: string;
    expires_at?: string | null;
    days_until_expiry?: number | null;
    error?: string | null;
  };
  technologies: string[];
  recommendations: string[];
  note: string;
}

export interface AttackStage {
  id: string;
  order: number;
  name: string;
  description: string;
  mitre: Array<{ tactic: string; technique: string; name: string }>;
  attacker_view: string;
  analyst_view: string;
  soc_view: string;
  events: string[];
  risk_level: string;
  defenses: string[];
  is_simulated: boolean;
}

export interface WebsiteSimulationResponse {
  session: SimulationSessionSummary;
  analysis: WebsiteAnalysis;
  stages: AttackStage[];
  analysis_id: string | null;
}

export interface OrgSecuritySettings {
  session_timeout_minutes: number;
  default_difficulty: Difficulty;
  allow_member_invites: boolean;
}

export interface DashboardRecommendation {
  id: string;
  priority: string;
  title: string;
  detail: string;
  link: string;
  basis: string;
}

export interface MitreTacticCoverage {
  tactic: string;
  real_events: number;
  simulated_events: number;
  covered: boolean;
}

export interface DashboardEvent {
  id: string;
  event_type: string | null;
  severity: string;
  message: string | null;
  asset_hostname: string | null;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  scenario_id: string | null;
  is_simulated: boolean;
  source: string;
  occurred_at: string;
}

// ---------------------------------------------------------------- website threat intelligence

export type IntelRiskLevel = "critical" | "high" | "medium" | "low" | "unknown";

export interface IntelEvidence {
  id?: string;
  category: string;
  title: string;
  detail: string;
  strength: string;
  source: string;
  source_url: string;
  observed_at: string;
  kind?: string;
}

export interface IntelObservation {
  title: string;
  detail: string;
  source: string;
  source_url: string;
  observed_at: string;
  technical?: string;
}

export interface IntelClassification {
  key: string;
  label: string;
  abuse_type: string;
  status: "confirmed_malicious" | "strong_indicators" | "weak_indicators" | "no_indicators" | "insufficient_evidence" | string;
  risk_level: IntelRiskLevel | string;
  score: number;
  confidence: number;
  summary: string;
  evidence: IntelEvidence[];
  evidence_ids: string[];
  sources: string[];
  last_verified: string;
  recommended_actions: string[];
}

export interface IntelProviderResult {
  provider: string;
  status: string;
  summary: string;
  indicators: Array<{ title: string; detail: string; severity: string; reference?: string; threat_type?: string }>;
  references: Array<{ label: string; url: string }>;
  raw?: Record<string, unknown>;
  fetched_at: string;
}

export interface IntelOverall {
  risk_score: number;
  risk_level: string;
  confidence: number;
  status: string;
  top_category: string | null;
  top_category_label: string;
  assessment: string;
  positive_category_count: number;
  abuse_types: string[];
  note: string;
}

export interface IntelDestination {
  key: string;
  name: string;
  region: string;
  url: string | null;
  types: string[];
  description: string;
  handles: string;
  enabled: boolean;
  is_overridden?: boolean;
  note_override?: string | null;
  contact?: string;
}

export interface IntelStage {
  key: string;
  label: string;
  status: string;
  detail: string;
}

export interface IntelInvestigationResult {
  url: string;
  final_url: string;
  hostname: string;
  final_hostname: string;
  scheme: string;
  investigated_at: string;
  completed_at: string;
  is_simulated: boolean;
  source: string;
  external_intel_consent: boolean;
  scope?: string;
  overall: IntelOverall;
  technical: {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    domain: Record<string, any>;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    dns: Record<string, any>;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    hosting: Array<Record<string, any>>;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    tls: Record<string, any>;
    http: {
      status_code: number | null;
      final_url: string;
      https: boolean;
      redirect_chain: Array<{ from: string; status: number; to: string }>;
      security_headers: Array<{ header: string; label: string; importance: string; present: boolean; value: string | null }>;
      technologies: string[];
      headers: Record<string, string>;
      cookies_count: number;
      http_security_findings: Array<{ id: string; title: string; severity: string; detail: string; recommendation?: string }>;
      http_security_score?: number;
      http_security_level?: string;
      error: string | null;
    };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    certificate_transparency: Record<string, any>;
    content: {
      title?: string;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      scripts?: Array<Record<string, any>>;
      external_script_domains?: string[];
      iframes?: string[];
      forms?: Array<{ action: string; method: string; has_password: boolean; action_external: boolean; action_domain: string }>;
      download_links?: Array<{ url: string; text: string; extension: string }>;
      meta_refresh?: string[];
      keyword_hits?: Record<string, string[]>;
      wallet_addresses?: { btc: string[]; eth: string[] };
      brand_mentions_in_title?: string[];
      has_password_form?: boolean;
      password_form_external?: boolean;
      length?: number;
    };
  };
  intelligence: {
    providers: IntelProviderResult[];
    contributed_sources: string[];
    responded_sources: string[];
    consent: boolean;
  };
  classifications: IntelClassification[];
  evidence: IntelEvidence[];
  observations: IntelObservation[];
  reporting: {
    recommended_abuse_type: string | null;
    recommended_abuse_label: string;
    recommended_destinations: IntelDestination[];
    all_destinations: IntelDestination[];
    note: string;
  };
  stages: IntelStage[];
}

export interface IntelInvestigationSummary {
  id: string;
  url: string;
  final_url: string | null;
  hostname: string;
  status: string;
  risk_score: number;
  risk_level: string;
  confidence: number;
  top_category: string | null;
  top_category_label: string | null;
  category: string | null;
  category_label: string | null;
  external_intel_consent: boolean;
  is_simulated: boolean;
  source: string;
  created_at: string | null;
  completed_at: string | null;
}

export interface IntelInvestigationDetail extends IntelInvestigationSummary {
  result: IntelInvestigationResult;
  created_by: string | null;
}

export interface IntelHistoryResponse {
  items: IntelInvestigationSummary[];
  total: number;
  limit: number;
  offset: number;
  stats: { total: number; by_risk: Record<string, number>; by_category: Record<string, number> };
}

export interface IntelCompareItem extends IntelInvestigationSummary {
  top_categories: Array<{ key: string; label: string; risk_level: string; score: number; status: string }>;
  providers_contributed: string[];
  evidence_count: number;
}

export interface IntelCompareResponse {
  items: IntelCompareItem[];
  count: number;
  max_risk_score: number;
  min_risk_score: number;
  average_risk_score: number;
  is_simulated: boolean;
  note: string;
}

export interface IntelMapPoint {
  id: string;
  hostname: string;
  url: string;
  risk_level: string;
  risk_score: number;
  confidence: number;
  top_category: string | null;
  top_category_label: string | null;
  created_at: string | null;
  lat: number;
  lon: number;
  country: string;
  city: string | null;
  asn: string | null;
  org: string | null;
  hosting_ip: string | null;
}

export interface IntelMapResponse {
  points: IntelMapPoint[];
  total_investigations: number;
  points_without_geolocation: number;
  by_category: Record<string, number>;
  by_country: Record<string, number>;
  by_risk: Record<string, number>;
  is_simulated: boolean;
  note: string;
}

export interface IntelProviderSetting {
  key: string;
  label: string;
  requires_key: boolean;
  env_attr: string;
  description: string;
  homepage: string;
  enabled: boolean;
  has_key: boolean;
  key_source: "organization" | "environment" | null;
  updated_at: string | null;
}

export interface IntelProvidersResponse {
  providers: IntelProviderSetting[];
  key_storage: string;
  note: string;
}

export interface IntelDestinationsResponse {
  destinations: IntelDestination[];
  abuse_types: Record<string, string>;
  note: string;
}

export interface AbuseReportSummary {
  id: string;
  investigation_id: string;
  abuse_type: string;
  abuse_label: string;
  status: string;
  destination_key: string | null;
  destination_name: string | null;
  destination_url: string | null;
  title: string;
  description: string;
  comments: string;
  evidence_count: number;
  attachments_count: number;
  is_simulated: boolean;
  source: string;
  prepared_at: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface AbuseReportAttachment {
  name: string;
  data_url: string;
  size_chars?: number;
}

export interface AbuseReportDetail extends AbuseReportSummary {
  evidence: IntelEvidence[];
  attachments: AbuseReportAttachment[];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  report: Record<string, any>;
  investigation?: IntelInvestigationSummary | null;
}
