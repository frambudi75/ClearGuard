import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  CleanPreview,
  CleanResult,
  FirewallRule,
  LargeFileItem,
  NetworkConnection,
  ProcessInfo,
  QuarantineItem,
  SecurityIncident,
  StartupItem,
  SystemOverview,
  WhitelistBundle,
  HostsEntry,
  ActiveDnsInfo,
  BrowserExtensionInfo,
  SignatureStats,
  SignatureSyncResult,
  UsbDriveInfo,
  UsbFinding,
  PrivacyTweak,
  ScanHistoryRecord,
  UpdateCheckResult,
  RamOptimizeResult,
  OptimizerState,
} from './types';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val >= 10 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export const ipc = {
  getSystemOverview: () => invoke<SystemOverview>('get_system_overview'),
  getPrivilegeStatus: () => invoke<{ is_admin: boolean }>('get_privilege_status'),

  startScan: (mode: 'quick' | 'custom' | 'full', targetPath?: string) =>
    invoke<number>('start_scan', { mode, targetPath: targetPath ?? null }),
  cancelScan: () => invoke<void>('cancel_scan'),
  listScanHistory: () => invoke<ScanHistoryRecord[]>('list_scan_history'),
  getSignatureStats: () => invoke<SignatureStats>('get_signature_stats'),
  syncThreatSignatures: () => invoke<SignatureSyncResult>('sync_threat_signatures'),

  quarantineFile: (filePath: string, threatName: string) =>
    invoke<QuarantineItem>('quarantine_file', { filePath, threatName }),
  listQuarantine: () => invoke<QuarantineItem[]>('list_quarantine'),
  restoreQuarantine: (id: number) => invoke<void>('restore_quarantine', { id }),
  deleteQuarantine: (id: number) => invoke<void>('delete_quarantine', { id }),

  listProcesses: (onlySuspicious = false) =>
    invoke<ProcessInfo[]>('list_processes', { onlySuspicious }),
  listNetworkConnections: (pid?: number) =>
    invoke<NetworkConnection[]>('list_network_connections', { pid: pid ?? null }),
  killProcess: (pid: number) => invoke<void>('kill_process', { pid }),
  whitelistProcess: (executablePath: string, note?: string) =>
    invoke<void>('whitelist_process', { executablePath, note: note ?? null }),
  listStartupItems: () => invoke<StartupItem[]>('list_startup_items'),
  toggleStartupItem: (name: string, location: string, enabled: boolean) =>
    invoke<void>('toggle_startup_item', { name, location, enabled }),

  listIncidents: (onlyUnacknowledged = false) =>
    invoke<SecurityIncident[]>('list_incidents', { onlyUnacknowledged }),
  acknowledgeIncident: (id: number) => invoke<void>('acknowledge_incident', { id }),
  toggleRealtimeGuard: (
    guard: 'download' | 'cmd_phishing' | 'browser_shield' | 'ransomware',
    enabled: boolean
  ) => invoke<void>('toggle_realtime_guard', { guard, enabled }),
  getAutostart: () => invoke<boolean>('get_autostart'),
  setAutostart: (enabled: boolean) => invoke<void>('set_autostart', { enabled }),

  listFirewallRules: () => invoke<FirewallRule[]>('list_firewall_rules'),
  addFirewallRule: (rule: {
    rule_name: string;
    direction: 'outbound' | 'inbound';
    action: 'block' | 'allow';
    program_path?: string;
    remote_ip?: string;
    remote_port?: string;
    protocol?: string;
  }) => invoke<FirewallRule>('add_firewall_rule', { rule }),
  toggleFirewallRule: (id: number, enabled: boolean) =>
    invoke<void>('toggle_firewall_rule', { id, enabled }),
  deleteFirewallRule: (id: number) => invoke<void>('delete_firewall_rule', { id }),

  analyzeJunk: (categories: string[]) => invoke<CleanPreview>('analyze_junk', { categories }),
  executeClean: (categories: string[]) => invoke<CleanResult>('execute_clean', { categories }),
  findLargeFiles: (rootPath: string, minSizeMb: number) =>
    invoke<LargeFileItem[]>('find_large_files', { rootPath, minSizeMb }),
  deleteLargeFile: (filePath: string) =>
    invoke<number>('delete_large_file', { filePath }),
  getAutoClean: () => invoke<boolean>('get_auto_clean'),
  setAutoClean: (enabled: boolean) => invoke<void>('set_auto_clean', { enabled }),

  inspectHostsFile: () => invoke<HostsEntry[]>('inspect_hosts_file'),
  getActiveDns: () => invoke<ActiveDnsInfo[]>('get_active_dns'),
  setSafeDns: (provider: 'cloudflare_malware' | 'quad9' | 'dhcp') =>
    invoke<string>('set_safe_dns', { provider }),
  getWhitelists: () => invoke<WhitelistBundle>('get_whitelists'),
  addCleanerWhitelist: (folderPath: string) =>
    invoke<void>('add_cleaner_whitelist', { folderPath }),
  removeWhitelistItem: (kind: 'process' | 'cleaner', id: number) =>
    invoke<void>('remove_whitelist_item', { kind, id }),
  restartAsAdmin: () => invoke<void>('restart_as_admin'),
  scanBrowserExtensions: () => invoke<BrowserExtensionInfo[]>('scan_browser_extensions'),
  listUsbDrives: () => invoke<UsbDriveInfo[]>('list_usb_drives'),
  scanUsbDrive: (mountPoint: string) => invoke<UsbFinding[]>('scan_usb_drive', { mountPoint }),
  getPrivacyTweaks: () => invoke<PrivacyTweak[]>('get_privacy_tweaks'),
  setPrivacyTweak: (id: string, enabled: boolean) => invoke<void>('set_privacy_tweak', { id, enabled }),
  exportActivityReport: (format: 'csv' | 'json') => invoke<string>('export_activity_report', { format }),
  checkForUpdates: () => invoke<UpdateCheckResult>('check_for_updates'),
  downloadAndInstallUpdate: (downloadUrl: string, expectedSha256?: string | null) =>
    invoke<void>('download_and_install_update', {
      downloadUrl,
      expectedSha256: expectedSha256 ?? null,
    }),
  optimizeRam: () => invoke<RamOptimizeResult>('optimize_ram'),
  flushDns: () => invoke<string>('flush_dns'),
  getOptimizerState: () => invoke<OptimizerState>('get_optimizer_state'),
  setOptimizerTweak: (id: string, enabled: boolean) =>
    invoke<void>('set_optimizer_tweak', { id, enabled }),
  setPowerPlan: (plan: 'balanced' | 'high') => invoke<void>('set_power_plan', { plan }),

  listen<T>(event: string, handler: (payload: T) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) {
      return Promise.resolve(() => {});
    }
    return listen<T>(event, (e) => handler(e.payload));
  },
};
