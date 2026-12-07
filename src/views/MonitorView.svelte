<script lang="ts">
  import { onMount } from 'svelte';
  import { RefreshCw, ShieldCheck, ShieldAlert, XCircle, Ban } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { NetworkConnection, ProcessInfo, StartupItem } from '../lib/types';

  let subTab = $state<'processes' | 'network' | 'startup'>('processes');
  let onlySuspicious = $state(false);
  let searchQuery = $state('');
  let processes = $state<ProcessInfo[]>([]);
  let connections = $state<NetworkConnection[]>([]);
  let startupItems = $state<StartupItem[]>([]);
  let loading = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  async function refreshCurrent() {
    if (!isTauriRuntime()) return;
    loading = true;
    error = null;
    try {
      if (subTab === 'processes') {
        processes = await ipc.listProcesses(onlySuspicious);
      } else if (subTab === 'network') {
        connections = await ipc.listNetworkConnections();
      } else {
        startupItems = await ipc.listStartupItems();
      }
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  async function killProc(pid: number, name: string) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.killProcess(pid);
      message = `Terminated ${name} (PID ${pid}).`;
      await refreshCurrent();
    } catch (e) {
      error = String(e);
    }
  }

  async function trustProc(exePath: string) {
    if (!isTauriRuntime() || !exePath) return;
    try {
      await ipc.whitelistProcess(exePath, 'Trusted by user');
      message = `Added to whitelist: ${exePath}`;
      await refreshCurrent();
    } catch (e) {
      error = String(e);
    }
  }

  async function blockRemoteIp(ipAddr: string, procName: string) {
    if (!isTauriRuntime()) return;
    const ip = ipAddr.split(':')[0];
    if (!ip || ip === '0.0.0.0' || ip === '127.0.0.1' || ip === '[::]') return;
    try {
      await ipc.addFirewallRule({
        rule_name: `Block_${procName}_${ip}_${Date.now()}`,
        direction: 'outbound',
        action: 'block',
        remote_ip: ip,
      });
      message = `Blocked outbound IP ${ip} in Windows Firewall.`;
    } catch (e) {
      error = String(e);
    }
  }

  async function toggleStartup(item: StartupItem) {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.toggleStartupItem(item.name, item.location, !item.enabled);
      message = `${item.name} ${!item.enabled ? 'enabled' : 'disabled'} at startup.`;
      await refreshCurrent();
    } catch (e) {
      error = String(e);
    }
  }

  function formatStartupLocation(loc: string): string {
    const up = loc.toUpperCase();
    if (up.includes('STARTUP')) return 'Startup Folder';
    if (up.includes('HKLM')) return 'System Registry (HKLM)';
    if (up.includes('HKCU') || up.includes('HKU\\')) return 'User Registry (HKCU)';
    return loc;
  }

  onMount(() => {
    refreshCurrent();
  });

  let filteredProcesses = $derived(
    processes.filter((p) => {
      const q = searchQuery.trim().toLowerCase();
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        String(p.pid).includes(q)
      );
    })
  );
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">Process, Network & Startup Monitor</h1>
      <p class="text-sm text-[#94A3B8]">Inspect background executables, digital signatures, active sockets, and startup entries.</p>
    </div>

    <div class="flex items-center gap-2">
      <div class="flex rounded-md border border-[#1F2937] bg-[#111827] p-0.5">
        <button
          onclick={() => { subTab = 'processes'; refreshCurrent(); }}
          class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {subTab === 'processes' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
        >
          Processes
        </button>
        <button
          onclick={() => { subTab = 'network'; refreshCurrent(); }}
          class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {subTab === 'network' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
        >
          Network
        </button>
        <button
          onclick={() => { subTab = 'startup'; refreshCurrent(); }}
          class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {subTab === 'startup' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
        >
          Startup Items
        </button>
      </div>

      <button
        onclick={refreshCurrent}
        disabled={loading}
        class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#111827] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#334155] cursor-pointer"
      >
        <RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
        Refresh
      </button>
    </div>
  </div>

  {#if message}
    <div class="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-4 py-2 text-xs text-[#A7F3D0]">
      {message}
    </div>
  {/if}
  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2 text-xs text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  {#if subTab === 'processes'}
    <div class="flex flex-wrap items-center justify-between gap-3">
      <input
        type="text"
        bind:value={searchQuery}
        placeholder="Filter by process name, PID, or path..."
        class="w-72 rounded-md border border-[#1F2937] bg-[#111827] px-3 py-1.5 text-sm text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
      />
      <label class="flex items-center gap-2 text-xs text-[#94A3B8] cursor-pointer">
        <input
          type="checkbox"
          bind:checked={onlySuspicious}
          onchange={refreshCurrent}
          class="h-4 w-4 accent-[#F59E0B]"
        />
        Show Suspicious / Unsigned Only
      </label>
    </div>

    <div class="overflow-hidden rounded-lg border border-[#1F2937] bg-[#111827]">
      <div class="max-h-[470px] overflow-y-auto">
        <table class="w-full text-left text-xs">
          <thead class="sticky top-0 border-b border-[#1F2937] bg-[#111827] uppercase text-[#94A3B8]">
            <tr>
              <th class="px-3 py-2.5">PID</th>
              <th class="px-3 py-2.5">Process</th>
              <th class="px-3 py-2.5">Signature</th>
              <th class="px-3 py-2.5">RAM</th>
              <th class="px-3 py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#1F2937]">
            {#each filteredProcesses.slice(0, 150) as proc}
              <tr class="hover:bg-[#1E293B]/40 {proc.suspicious ? 'bg-[#F59E0B]/5' : ''}">
                <td class="mono px-3 py-2 text-[#94A3B8]">{proc.pid}</td>
                <td class="px-3 py-2">
                  <div class="font-medium text-[#F8FAFC]">{proc.name}</div>
                  <div class="mono max-w-md truncate text-[11px] text-[#64748B]">{proc.exe_path || '—'}</div>
                  {#if proc.reason}
                    <div class="mt-0.5 text-[11px] text-[#FBBF24]">{proc.reason}</div>
                  {/if}
                </td>
                <td class="px-3 py-2">
                  {#if proc.signature_status === 'signed'}
                    <span class="inline-flex items-center gap-1 text-[#10B981]">
                      <ShieldCheck class="h-3.5 w-3.5" /> Signed
                    </span>
                  {:else if proc.signature_status === 'unsigned'}
                    <span class="inline-flex items-center gap-1 text-[#F59E0B]">
                      <ShieldAlert class="h-3.5 w-3.5" /> Unsigned
                    </span>
                  {:else}
                    <span class="text-[#64748B]">Unknown</span>
                  {/if}
                </td>
                <td class="mono px-3 py-2 text-[#F8FAFC]">{formatBytes(proc.memory_bytes)}</td>
                <td class="px-3 py-2 text-right space-x-1.5">
                  {#if proc.suspicious && proc.exe_path}
                    <button
                      onclick={() => trustProc(proc.exe_path)}
                      class="rounded border border-[#1F2937] bg-[#1E293B] px-2 py-1 text-[11px] text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
                    >
                      Trust
                    </button>
                  {/if}
                  <button
                    onclick={() => killProc(proc.pid, proc.name)}
                    class="inline-flex items-center gap-1 rounded border border-[#EF4444]/30 bg-[#EF4444]/10 px-2 py-1 text-[11px] text-[#F87171] hover:bg-[#EF4444]/20 cursor-pointer"
                  >
                    <XCircle class="h-3 w-3" />
                    Kill
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {:else if subTab === 'network'}
    <div class="overflow-hidden rounded-lg border border-[#1F2937] bg-[#111827]">
      <div class="max-h-[500px] overflow-y-auto">
        <table class="w-full text-left text-xs">
          <thead class="sticky top-0 border-b border-[#1F2937] bg-[#111827] uppercase text-[#94A3B8]">
            <tr>
              <th class="px-3 py-2.5">Process</th>
              <th class="px-3 py-2.5">PID</th>
              <th class="px-3 py-2.5">Local Address</th>
              <th class="px-3 py-2.5">Remote Address</th>
              <th class="px-3 py-2.5">State</th>
              <th class="px-3 py-2.5 text-right">Action</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#1F2937]">
            {#each connections.slice(0, 150) as conn}
              <tr class="hover:bg-[#1E293B]/40">
                <td class="px-3 py-2 font-medium text-[#F8FAFC]">{conn.process_name}</td>
                <td class="mono px-3 py-2 text-[#94A3B8]">{conn.pid}</td>
                <td class="mono px-3 py-2 text-[#94A3B8]">{conn.local_addr}</td>
                <td class="mono px-3 py-2 text-[#F8FAFC]">{conn.remote_addr}</td>
                <td class="mono px-3 py-2 text-[#10B981]">{conn.state}</td>
                <td class="px-3 py-2 text-right">
                  <button
                    onclick={() => blockRemoteIp(conn.remote_addr, conn.process_name)}
                    class="inline-flex items-center gap-1 rounded border border-[#EF4444]/30 bg-[#EF4444]/10 px-2 py-1 text-[11px] text-[#F87171] hover:bg-[#EF4444]/20 cursor-pointer"
                  >
                    <Ban class="h-3 w-3" />
                    Block IP
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <div class="overflow-hidden rounded-lg border border-[#1F2937] bg-[#111827]">
      <div class="max-h-[500px] overflow-y-auto">
        <table class="w-full table-fixed text-left text-xs">
          <thead class="sticky top-0 border-b border-[#1F2937] bg-[#111827] uppercase text-[#94A3B8]">
            <tr>
              <th class="w-[38%] px-4 py-2.5">Application</th>
              <th class="w-[30%] px-4 py-2.5">Location</th>
              <th class="w-[16%] px-4 py-2.5">Status</th>
              <th class="w-[16%] px-4 py-2.5 text-right">Action</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#1F2937]">
            {#each startupItems as item}
              <tr class="hover:bg-[#1E293B]/40" title={item.command}>
                <td class="truncate px-4 py-2.5 font-medium text-[#F8FAFC]">{item.name}</td>
                <td class="truncate px-4 py-2.5 text-[#94A3B8]" title={item.location}>
                  {formatStartupLocation(item.location)}
                </td>
                <td class="px-4 py-2.5">
                  <span class="rounded px-2 py-0.5 text-[11px] {item.enabled ? 'bg-[#10B981]/15 text-[#10B981]' : 'bg-[#1E293B] text-[#64748B]'}">
                    {item.enabled ? 'Enabled' : 'Disabled'}
                  </span>
                </td>
                <td class="px-4 py-2.5 text-right">
                  <button
                    onclick={() => toggleStartup(item)}
                    class="rounded border border-[#1F2937] bg-[#1E293B] px-2.5 py-1 text-[11px] font-medium text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
                  >
                    {item.enabled ? 'Disable' : 'Enable'}
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {/if}
</div>
