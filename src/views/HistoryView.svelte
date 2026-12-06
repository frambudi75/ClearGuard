<script lang="ts">
  import { onMount } from 'svelte';
  import { History, Download, RefreshCw } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { ScanHistoryRecord } from '../lib/types';

  let history = $state<ScanHistoryRecord[]>([]);
  let loading = $state(false);
  let exportMsg = $state<string | null>(null);
  let error = $state<string | null>(null);

  async function loadHistory() {
    if (!isTauriRuntime()) return;
    loading = true;
    error = null;
    try {
      history = await ipc.listScanHistory();
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  async function exportReport(format: 'csv' | 'json') {
    if (!isTauriRuntime()) return;
    error = null;
    exportMsg = null;
    try {
      const savedPath = await ipc.exportActivityReport(format);
      exportMsg = `Report exported to ${savedPath}`;
    } catch (e) {
      error = String(e);
    }
  }

  onMount(() => {
    loadHistory();
  });

  let totalReclaimed = $derived(history.reduce((sum, r) => sum + (r.bytes_reclaimed || 0), 0));
  let totalFilesScanned = $derived(history.reduce((sum, r) => sum + (r.files_scanned || 0), 0));
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">Activity History & Reports</h1>
      <p class="text-sm text-[#94A3B8]">Audit past malware scans, disk cleanups, and export reports to CSV or JSON.</p>
    </div>

    <div class="flex items-center gap-2">
      <button
        onclick={() => exportReport('csv')}
        class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
      >
        <Download class="h-3.5 w-3.5" />
        Export CSV
      </button>
      <button
        onclick={() => exportReport('json')}
        class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
      >
        <Download class="h-3.5 w-3.5" />
        Export JSON
      </button>
      <button
        onclick={loadHistory}
        disabled={loading}
        class="inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-3 py-1.5 text-xs font-medium text-[#0B0F19] hover:bg-[#059669] cursor-pointer"
      >
        <RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
        Refresh
      </button>
    </div>
  </div>

  {#if exportMsg}
    <div class="mono rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-4 py-2.5 text-xs text-[#A7F3D0]">
      {exportMsg}
    </div>
  {/if}
  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-xs text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4">
      <div class="text-xs uppercase text-[#94A3B8]">Total Files Audited</div>
      <div class="mono mt-1 text-2xl font-semibold text-[#F8FAFC]">{totalFilesScanned.toLocaleString()}</div>
    </div>
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4">
      <div class="text-xs uppercase text-[#94A3B8]">Total Disk Space Reclaimed</div>
      <div class="mono mt-1 text-2xl font-semibold text-[#10B981]">{formatBytes(totalReclaimed)}</div>
    </div>
  </div>

  <div class="overflow-hidden rounded-lg border border-[#1F2937] bg-[#111827]">
    <div class="flex items-center gap-2 border-b border-[#1F2937] px-4 py-3 text-sm font-semibold text-[#F8FAFC]">
      <History class="h-4 w-4 text-[#94A3B8]" />
      <span>Recent Activity ({history.length})</span>
    </div>
    {#if history.length === 0}
      <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
        No scan or cleanup history recorded yet.
      </div>
    {:else}
      <div class="max-h-[380px] overflow-y-auto">
        <table class="w-full text-left text-xs">
          <thead class="sticky top-0 border-b border-[#1F2937] bg-[#111827] uppercase text-[#94A3B8]">
            <tr>
              <th class="px-4 py-2.5">Type</th>
              <th class="px-4 py-2.5">Files</th>
              <th class="px-4 py-2.5">Threats / Reclaimed</th>
              <th class="px-4 py-2.5">Duration</th>
              <th class="px-4 py-2.5">Status</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#1F2937]">
            {#each history as item}
              <tr class="hover:bg-[#1E293B]/40">
                <td class="mono px-4 py-2.5 font-medium uppercase text-[#F8FAFC]">{item.scan_type}</td>
                <td class="mono px-4 py-2.5 text-[#94A3B8]">{item.files_scanned}</td>
                <td class="mono px-4 py-2.5">
                  {#if item.scan_type === 'cleaner'}
                    <span class="text-[#10B981]">{formatBytes(item.bytes_reclaimed)}</span>
                  {:else}
                    <span class={item.threats_found > 0 ? 'text-[#F87171]' : 'text-[#94A3B8]'}>
                      {item.threats_found} threat(s)
                    </span>
                  {/if}
                </td>
                <td class="mono px-4 py-2.5 text-[#94A3B8]">{(item.duration_ms / 1000).toFixed(2)}s</td>
                <td class="mono px-4 py-2.5 text-[#10B981]">{item.status}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>
