export interface SystemOverview {
  status: string;
  cpu_percent: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  disk_free_bytes: number;
  disk_total_bytes: number;
  active_firewall_rules: number;
  unacknowledged_incidents: number;
  quarantine_count: number;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  exe_path: string;
  cmd_line: string;
  cpu_percent: number;
  memory_bytes: number;
  signature_status: 'signed' | 'unsigned' | 'unknown' | string;
  suspicious: boolean;
  reason: string | null;
}

export interface NetworkConnection {
  protocol: string;
  local_addr: string;
  remote_addr: string;
  state: string;
  pid: number;
  process_name: string;
}

export interface StartupItem {
  id: string;
  name: string;
  command: string;
  location: string;
  enabled: boolean;
}

export interface SecurityIncident {
  id: number;
  incident_type: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  process_name: string | null;
  pid: number | null;
  command_line: string | null;
  target_path: string | null;
  action_taken: string;
  details: string;
  acknowledged: boolean;
  detected_at: string;
}

export interface QuarantineItem {
  id: number;
  original_path: string;
  vault_filename: string;
  sha256_hash: string;
  threat_name: string;
  file_size: number;
  quarantined_at: string;
  restored_at: string | null;
}

export interface FirewallRule {
  id: number;
  rule_name: string;
  direction: 'outbound' | 'inbound' | string;
  action: 'block' | 'allow' | string;
  program_path: string | null;
  remote_ip: string | null;
  remote_port: string | null;
  protocol: string;
  enabled: boolean;
  created_at: string;
}

export interface CleanCategoryPreview {
  category: string;
  label: string;
  file_count: number;
  total_bytes: number;
}

export interface CleanPreview {
  categories: CleanCategoryPreview[];
  total_files: number;
  total_bytes: number;
}

export interface CleanResult {
  files_deleted: number;
  bytes_reclaimed: number;
  skipped_locked: number;
}

export interface LargeFileItem {
  path: string;
  size_bytes: number;
}

export interface ScanProgressPayload {
  scan_id: number;
  files_scanned: number;
  current_path: string;
}

export interface ThreatFoundPayload {
  scan_id: number;
  file_path: string;
  sha256: string;
  threat_name: string;
}

export interface ScanCompletedPayload {
  scan_id: number;
  files_scanned: number;
  threats_found: number;
  duration_ms: number;
}

export interface HostsEntry {
  ip: string;
  domain: string;
  suspicious: boolean;
}

export interface ActiveDnsInfo {
  adapter: string;
  servers: string[];
}

export interface WhitelistItem {
  id: number;
  value: string;
  note: string | null;
  added_at: string;
}

export interface WhitelistBundle {
  processes: WhitelistItem[];
  cleaner_folders: WhitelistItem[];
}

export interface BrowserExtensionInfo {
  browser: string;
  id: string;
  name: string;
  version: string;
  permissions: string[];
  risky: boolean;
  risk_reason: string | null;
}

export interface SignatureStats {
  total_signatures: number;
  last_updated: string | null;
}

export interface SignatureSyncResult {
  total_signatures: number;
  newly_added: number;
}

export interface UsbDriveInfo {
  mount_point: string;
  name: string;
  total_bytes: number;
  available_bytes: number;
}

export interface UsbFinding {
  file_path: string;
  reason: string;
  severity: string;
}

export interface PrivacyTweak {
  id: string;
  label: string;
  description: string;
  enabled: boolean;
}

export interface ScanHistoryRecord {
  id: number;
  scan_type: string;
  target_path: string | null;
  files_scanned: number;
  threats_found: number;
  bytes_reclaimed: number;
  duration_ms: number;
  status: string;
  started_at: string;
  finished_at: string | null;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  release_notes: string | null;
  download_url: string | null;
  expected_sha256: string | null;
  status_message: string;
}

export interface RamOptimizeResult {
  trimmed_processes: number;
  freed_bytes: number;
}

export interface OptimizerState {
  transparency_disabled: boolean;
  animations_reduced: boolean;
  delivery_opt_disabled: boolean;
  power_plan: string;
}
