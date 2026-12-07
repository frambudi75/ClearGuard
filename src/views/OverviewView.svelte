<script lang="ts">
  import { onMount } from 'svelte';
  import { ShieldCheck, ShieldAlert, Cpu, HardDrive, Activity, Check, Trash2, Search } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { SecurityIncident, SystemOverview } from '../lib/types';

  interface Props {
    onNavigate: (tab: 'overview' | 'scanner' | 'monitor' | 'firewall' | 'cleaner') => void;
  }

  let { onNavigate }: Props = $props();

  let overview = $state<SystemOverview | null>(null);
  let incidents = $state<SecurityIncident[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);

  let downloadGuard = $state(true);
  let cmdGuard = $state(true);
  let browserGuard = $state(true);
  let ransomwareGuard = $state(true);
  let autoStart = $state(true);

  async function loadData() {
    if (!isTauriRuntime()) {
      loading = false;
      overview = {
        status: 'Protected',
        cpu_percent: 4.2,
        memory_used_bytes: 6_400_000_000,
        memory_total_bytes: 16_000_000_000,
        disk_free_bytes: 142_000_000_000,
        disk_total_bytes: 512_000_000_000,
        active_firewall_rules: 0,
        unacknowledged_incidents: 0,
        quarantine_count: 0,
      };
      return;
    }

    try {
      const [ov, inc, auto] = await Promise.all([
        ipc.getSystemOverview(),
        ipc.listIncidents(false),
        ipc.getAutostart(),
      ]);
      overview = ov;
      incidents = inc;
      autoStart = auto;
      error = null;
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  async function ackIncident(id: number) {
    if (!isTauriRuntime()) return;
    await ipc.acknowledgeIncident(id);
    await loadData();
  }

  async function killIncidentProcess(pid: number | null, incId: number) {
    if (!isTauriRuntime() || !pid) return;
    error = null;
    try {
      await ipc.killProcess(pid);
      await ipc.acknowledgeIncident(incId);
      await loadData();
    } catch (e) {
      error = String(e);
    }
  }

  async function toggleGuard(guard: 'download' | 'cmd_phishing' | 'browser_shield' | 'ransomware', val: boolean) {
    if (guard === 'download') downloadGuard = val;
    if (guard === 'cmd_phishing') cmdGuard = val;
    if (guard === 'browser_shield') browserGuard = val;
    if (guard === 'ransomware') ransomwareGuard = val;
    if (isTauriRuntime()) {
      await ipc.toggleRealtimeGuard(guard, val);
    }
  }

  async function toggleAutostart(val: boolean) {
    autoStart = val;
    if (isTauriRuntime()) {
      await ipc.setAutostart(val);
    }
  }

  async function refreshMetricsOnly() {
    if (!isTauriRuntime()) return;
    try {
      overview = await ipc.getSystemOverview();
    } catch {
      // ignore transient polling errors
    }
  }

  onMount(() => {
    loadData();
    const timer = setInterval(refreshMetricsOnly, 2000);
    let unlisten: (() => void) | undefined;
    ipc.listen<SecurityIncident>('security:incident_detected', (inc) => {
      incidents = [inc, ...incidents];
      loadData();
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      clearInterval(timer);
      if (unlisten) unlisten();
    };
  });

  let ramPercent = $derived(
    overview && overview.memory_total_bytes > 0
      ? Math.round((overview.memory_used_bytes / overview.memory_total_bytes) * 100)
      : 0
  );
  let diskUsedPercent = $derived(
    overview && overview.disk_total_bytes > 0
      ? Math.round(((overview.disk_total_bytes - overview.disk_free_bytes) / overview.disk_total_bytes) * 100)
      : 0
  );
</script>

<div class="space-y-6">
  <!-- Factual Status Header -->
  <div class="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-[#1F2937] bg-[#111827] p-5">
    <div class="flex items-center gap-4">
      {#if overview?.unacknowledged_incidents && overview.unacknowledged_incidents > 0}
        <div class="flex h-11 w-11 items-center justify-center rounded-lg border border-[#F59E0B]/30 bg-[#F59E0B]/10 text-[#F59E0B]">
          <ShieldAlert class="h-6 w-6" />
        </div>
        <div>
          <h1 class="text-lg font-semibold text-[#F8FAFC]">Attention Needed</h1>
          <p class="text-sm text-[#94A3B8]">
            {overview.unacknowledged_incidents} unacknowledged security incident(s) recorded.
          </p>
        </div>
      {:else}
        <div class="flex h-11 w-11 items-center justify-center rounded-lg border border-[#10B981]/30 bg-[#10B981]/10 text-[#10B981]">
          <ShieldCheck class="h-6 w-6" />
        </div>
        <div>
          <h1 class="text-lg font-semibold text-[#F8FAFC]">Protected</h1>
          <p class="text-sm text-[#94A3B8]">
            Real-time watchers active · {overview?.active_firewall_rules ?? 0} firewall rules · {overview?.quarantine_count ?? 0} quarantined
          </p>
        </div>
      {/if}
    </div>

    <div class="flex items-center gap-2.5">
      <button
        onclick={() => onNavigate('scanner')}
        class="inline-flex items-center gap-2 rounded-md bg-[#10B981] px-3.5 py-2 text-sm font-medium text-[#0B0F19] transition hover:bg-[#059669] cursor-pointer"
      >
        <Search class="h-4 w-4" />
        Quick Scan
      </button>
      <button
        onclick={() => onNavigate('cleaner')}
        class="inline-flex items-center gap-2 rounded-md border border-[#1F2937] bg-[#1E293B] px-3.5 py-2 text-sm font-medium text-[#F8FAFC] transition hover:border-[#334155] cursor-pointer"
      >
        <Trash2 class="h-4 w-4 text-[#94A3B8]" />
        Analyze Junk
      </button>
    </div>
  </div>

  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  <!-- Resource Metrics -->
  <div class="grid grid-cols-1 gap-4 md:grid-cols-3">
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4">
      <div class="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-[#94A3B8]">
        <span>CPU Usage</span>
        <Cpu class="h-4 w-4" />
      </div>
      <div class="mono mt-2 text-2xl font-semibold text-[#F8FAFC]">
        {loading ? '—' : `${(overview?.cpu_percent ?? 0).toFixed(1)}%`}
      </div>
      <div class="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[#1E293B]">
        <div
          class="h-full bg-[#10B981] transition-all"
          style="width: {Math.min(100, Math.round(overview?.cpu_percent ?? 0))}%"
        ></div>
      </div>
    </div>

    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4">
      <div class="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-[#94A3B8]">
        <span>Memory</span>
        <Activity class="h-4 w-4" />
      </div>
      <div class="mono mt-2 text-2xl font-semibold text-[#F8FAFC]">
        {loading ? '—' : `${ramPercent}%`}
      </div>
      <p class="mono mt-1 text-xs text-[#94A3B8]">
        {overview ? `${formatBytes(overview.memory_used_bytes)} / ${formatBytes(overview.memory_total_bytes)}` : '—'}
      </p>
    </div>

    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4">
      <div class="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-[#94A3B8]">
        <span>System Drive</span>
        <HardDrive class="h-4 w-4" />
      </div>
      <div class="mono mt-2 text-2xl font-semibold text-[#F8FAFC]">
        {loading ? '—' : `${formatBytes(overview?.disk_free_bytes ?? 0)} free`}
      </div>
      <div class="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[#1E293B]">
        <div
          class="h-full bg-[#10B981] transition-all"
          style="width: {diskUsedPercent}%"
        ></div>
      </div>
    </div>
  </div>

  <!-- Real-Time Protection Guards -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-sm font-semibold text-[#F8FAFC]">Real-Time Protection Modules</h2>
      <label class="flex items-center gap-2 text-xs text-[#94A3B8] cursor-pointer">
        <input
          type="checkbox"
          checked={autoStart}
          onchange={(e) => toggleAutostart(e.currentTarget.checked)}
          class="h-3.5 w-3.5 accent-[#10B981]"
        />
        Start with Windows (Background Tray)
      </label>
    </div>
    <div class="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
      <label class="flex items-center justify-between rounded-md border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">Download Watcher</div>
          <div class="text-xs text-[#94A3B8]">Scan new files in Downloads & Temp</div>
        </div>
        <input
          type="checkbox"
          checked={downloadGuard}
          onchange={(e) => toggleGuard('download', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>

      <label class="flex items-center justify-between rounded-md border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">CMD / Phishing Guard</div>
          <div class="text-xs text-[#94A3B8]">Block suspicious shell & IEX payloads</div>
        </div>
        <input
          type="checkbox"
          checked={cmdGuard}
          onchange={(e) => toggleGuard('cmd_phishing', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>

      <label class="flex items-center justify-between rounded-md border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">Browser Data Shield</div>
          <div class="text-xs text-[#94A3B8]">Guard browser cache & profile data</div>
        </div>
        <input
          type="checkbox"
          checked={browserGuard}
          onchange={(e) => toggleGuard('browser_shield', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>

      <label class="flex items-center justify-between rounded-md border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">Ransomware Burst Guard</div>
          <div class="text-xs text-[#94A3B8]">Detect mass encryption in Documents & Desktop</div>
        </div>
        <input
          type="checkbox"
          checked={ransomwareGuard}
          onchange={(e) => toggleGuard('ransomware', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>
    </div>
  </div>

  <!-- Security Incident Report -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827]">
    <div class="flex items-center justify-between border-b border-[#1F2937] px-4 py-3">
      <h2 class="text-sm font-semibold text-[#F8FAFC]">Security Incident Report</h2>
      <span class="mono text-xs text-[#94A3B8]">{incidents.length} recorded</span>
    </div>
    {#if incidents.length === 0}
      <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
        No security incidents recorded. Background watchers are monitoring silently.
      </div>
    {:else}
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="border-b border-[#1F2937] text-xs uppercase text-[#94A3B8]">
            <tr>
              <th class="px-4 py-2.5">Severity</th>
              <th class="px-4 py-2.5">Type</th>
              <th class="px-4 py-2.5">Details</th>
              <th class="px-4 py-2.5">Action Taken</th>
              <th class="px-4 py-2.5 text-right">Ack</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#1F2937]">
            {#each incidents as inc}
              <tr class="hover:bg-[#1E293B]/40">
                <td class="px-4 py-2.5">
                  <span class="rounded px-2 py-0.5 text-xs font-medium uppercase {inc.severity === 'critical' || inc.severity === 'high' ? 'bg-[#EF4444]/15 text-[#F87171]' : 'bg-[#F59E0B]/15 text-[#FBBF24]'}">
                    {inc.severity}
                  </span>
                </td>
                <td class="mono px-4 py-2.5 text-xs text-[#F8FAFC]">{inc.incident_type}</td>
                <td class="px-4 py-2.5">
                  <div class="text-[#F8FAFC]">{inc.details}</div>
                  {#if inc.command_line}
                    <div class="mono mt-0.5 max-w-md truncate text-xs text-[#94A3B8]">{inc.command_line}</div>
                  {:else if inc.target_path}
                    <div class="mono mt-0.5 max-w-md truncate text-xs text-[#94A3B8]">{inc.target_path}</div>
                  {/if}
                </td>
                <td class="mono px-4 py-2.5 text-xs text-[#10B981]">{inc.action_taken}</td>
                <td class="px-4 py-2.5 text-right space-x-1.5">
                  {#if !inc.acknowledged && inc.pid && inc.action_taken === 'alerted'}
                    <button
                      onclick={() => killIncidentProcess(inc.pid, inc.id)}
                      class="inline-flex items-center gap-1 rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-2 py-1 text-xs text-[#F87171] hover:bg-[#EF4444]/25 cursor-pointer"
                    >
                      Kill PID {inc.pid}
                    </button>
                  {/if}
                  {#if !inc.acknowledged}
                    <button
                      onclick={() => ackIncident(inc.id)}
                      class="inline-flex items-center gap-1 rounded border border-[#1F2937] bg-[#1E293B] px-2 py-1 text-xs text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
                    >
                      <Check class="h-3.5 w-3.5" />
                      Ack
                    </button>
                  {:else}
                    <span class="text-xs text-[#64748B]">Done</span>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>
