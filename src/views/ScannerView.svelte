<script lang="ts">
  import { onMount } from 'svelte';
  import { Search, ShieldAlert, Square, RotateCcw, Trash2, Archive, RefreshCw } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type {
    QuarantineItem,
    ScanCompletedPayload,
    ScanProgressPayload,
    SignatureStats,
    SignatureSyncResult,
    ThreatFoundPayload,
  } from '../lib/types';

  let activeSubTab = $state<'scan' | 'quarantine'>('scan');
  let customPath = $state('');
  let scanning = $state(false);
  let filesScanned = $state(0);
  let currentPath = $state('');
  let lastSummary = $state<string | null>(null);
  let threats = $state<ThreatFoundPayload[]>([]);
  let quarantineItems = $state<QuarantineItem[]>([]);
  let sigStats = $state<SignatureStats | null>(null);
  let syncingSigs = $state(false);
  let error = $state<string | null>(null);

  function formatLastSync(iso: string | null | undefined): string {
    if (!iso) return 'Not synced yet';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString();
  }

  async function loadSignatureStats() {
    if (!isTauriRuntime()) return;
    try {
      sigStats = await ipc.getSignatureStats();
    } catch {
      // ignore
    }
  }

  async function syncSignatures() {
    if (!isTauriRuntime()) return;
    syncingSigs = true;
    error = null;
    try {
      const res = await ipc.syncThreatSignatures();
      sigStats = { total_signatures: res.total_signatures, last_updated: new Date().toISOString() };
      lastSummary = `Threat database updated: +${res.newly_added} new SHA-256 signatures (${res.total_signatures} total).`;
    } catch (e) {
      error = String(e);
    } finally {
      syncingSigs = false;
    }
  }

  async function loadQuarantine() {
    if (!isTauriRuntime()) return;
    try {
      quarantineItems = await ipc.listQuarantine();
    } catch (e) {
      error = String(e);
    }
  }

  async function runScan(mode: 'quick' | 'custom' | 'full') {
    error = null;
    if (mode === 'custom' && !customPath.trim()) {
      error = 'Please enter a folder path for Custom Scan.';
      return;
    }
    if (!isTauriRuntime()) {
      lastSummary = `Preview mode: ${mode} scan requires Tauri Windows runtime.`;
      return;
    }
    try {
      scanning = true;
      filesScanned = 0;
      currentPath = '';
      threats = [];
      lastSummary = null;
      await ipc.startScan(mode, mode === 'custom' ? customPath.trim() : undefined);
    } catch (e) {
      scanning = false;
      error = String(e);
    }
  }

  async function stopScan() {
    if (!isTauriRuntime()) return;
    await ipc.cancelScan();
    scanning = false;
  }

  async function moveToQuarantine(threat: ThreatFoundPayload) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.quarantineFile(threat.file_path, threat.threat_name);
      threats = threats.filter((t) => t.file_path !== threat.file_path);
      await loadQuarantine();
    } catch (e) {
      error = String(e);
    }
  }

  function ignoreThreat(filePath: string) {
    threats = threats.filter((t) => t.file_path !== filePath);
  }

  async function restoreItem(id: number) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.restoreQuarantine(id);
      await loadQuarantine();
    } catch (e) {
      error = String(e);
    }
  }

  async function deleteItem(id: number) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.deleteQuarantine(id);
      await loadQuarantine();
    } catch (e) {
      error = String(e);
    }
  }

  onMount(() => {
    loadQuarantine();
    loadSignatureStats();
    const unlisteners: Array<() => void> = [];

    ipc.listen<ScanProgressPayload>('scan:progress', (p) => {
      filesScanned = p.files_scanned;
      currentPath = p.current_path;
    }).then((u) => unlisteners.push(u));

    ipc.listen<ThreatFoundPayload>('scan:threat_found', (t) => {
      threats = [t, ...threats];
    }).then((u) => unlisteners.push(u));

    ipc.listen<ScanCompletedPayload>('scan:completed', (c) => {
      scanning = false;
      filesScanned = c.files_scanned;
      lastSummary = `Completed: ${c.files_scanned} files scanned, ${c.threats_found} threat(s) found in ${(c.duration_ms / 1000).toFixed(2)}s.`;
    }).then((u) => unlisteners.push(u));

    ipc.listen<SignatureSyncResult>('scanner:signatures_updated', (res) => {
      sigStats = {
        total_signatures: res.total_signatures,
        last_updated: new Date().toISOString(),
      };
    }).then((u) => unlisteners.push(u));

    return () => {
      unlisteners.forEach((u) => u());
    };
  });
</script>

<div class="space-y-5">
  <div class="flex items-center justify-between">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">Malware Scanner & Quarantine</h1>
      <p class="text-sm text-[#94A3B8]">Parallel SHA-256 & heuristic inspection with safe isolation.</p>
    </div>

    <div class="flex rounded-md border border-[#1F2937] bg-[#111827] p-0.5">
      <button
        onclick={() => (activeSubTab = 'scan')}
        class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {activeSubTab === 'scan' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
      >
        Scanner
      </button>
      <button
        onclick={() => { activeSubTab = 'quarantine'; loadQuarantine(); }}
        class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {activeSubTab === 'quarantine' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
      >
        Quarantine Vault ({quarantineItems.length})
      </button>
    </div>
  </div>

  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-sm text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  {#if activeSubTab === 'scan'}
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-4">
      <div class="flex flex-wrap items-center gap-2.5">
        <button
          disabled={scanning}
          onclick={() => runScan('quick')}
          class="inline-flex items-center gap-2 rounded-md bg-[#10B981] px-4 py-2 text-sm font-medium text-[#0B0F19] hover:bg-[#059669] disabled:opacity-50 cursor-pointer"
        >
          <Search class="h-4 w-4" />
          Quick Scan (Downloads, Temp, Startup)
        </button>

        <button
          disabled={scanning}
          onclick={() => runScan('full')}
          class="rounded-md border border-[#1F2937] bg-[#1E293B] px-4 py-2 text-sm font-medium text-[#F8FAFC] hover:border-[#334155] disabled:opacity-50 cursor-pointer"
        >
          Full Drive Scan
        </button>

        <button
          disabled={syncingSigs || scanning}
          onclick={syncSignatures}
          class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2 text-xs font-medium text-[#94A3B8] hover:border-[#10B981] hover:text-[#F8FAFC] disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw class="h-3.5 w-3.5 {syncingSigs ? 'animate-spin' : ''}" />
          {syncingSigs ? 'Syncing...' : `Update Signatures (${sigStats?.total_signatures ?? 1})`}
        </button>

        {#if sigStats?.last_updated}
          <span class="text-xs text-[#64748B]">
            Last sync: {formatLastSync(sigStats.last_updated)}
          </span>
        {/if}

        {#if scanning}
          <button
            onclick={stopScan}
            class="inline-flex items-center gap-1.5 rounded-md border border-[#EF4444]/40 bg-[#EF4444]/15 px-3.5 py-2 text-sm font-medium text-[#F87171] cursor-pointer"
          >
            <Square class="h-3.5 w-3.5" />
            Stop
          </button>
        {/if}
      </div>

      <div class="flex gap-2">
        <input
          type="text"
          bind:value={customPath}
          placeholder="Custom folder path, e.g. C:\Users\Lenovo\Downloads"
          class="mono flex-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-sm text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
        />
        <button
          disabled={scanning}
          onclick={() => runScan('custom')}
          class="rounded-md border border-[#1F2937] bg-[#1E293B] px-4 py-2 text-sm font-medium text-[#F8FAFC] hover:border-[#10B981] disabled:opacity-50 cursor-pointer"
        >
          Scan Folder
        </button>
      </div>

      {#if scanning}
        <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3">
          <div class="flex items-center justify-between text-xs text-[#94A3B8]">
            <span>Scanning...</span>
            <span class="mono text-[#10B981]">{filesScanned} files</span>
          </div>
          <div class="mono mt-1 truncate text-xs text-[#64748B]">{currentPath || 'Enumerating files...'}</div>
        </div>
      {:else if lastSummary}
        <div class="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-3.5 py-2.5 text-sm text-[#A7F3D0]">
          {lastSummary}
        </div>
      {/if}
    </div>

    <!-- Threats Found -->
    <div class="rounded-lg border border-[#1F2937] bg-[#111827]">
      <div class="border-b border-[#1F2937] px-4 py-3 text-sm font-semibold text-[#F8FAFC]">
        Detected Threats ({threats.length})
      </div>
      {#if threats.length === 0}
        <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
          No active threats detected in current scan session.
        </div>
      {:else}
        <div class="divide-y divide-[#1F2937]">
          {#each threats as t}
            <div class="flex items-center justify-between gap-4 px-4 py-3">
              <div class="min-w-0">
                <div class="flex items-center gap-2">
                  <ShieldAlert class="h-4 w-4 text-[#EF4444]" />
                  <span class="text-sm font-medium text-[#F8FAFC]">{t.threat_name}</span>
                </div>
                <div class="mono mt-0.5 truncate text-xs text-[#94A3B8]">{t.file_path}</div>
                <div class="mono text-[11px] text-[#64748B]">SHA-256: {t.sha256}</div>
              </div>
              <div class="flex shrink-0 items-center gap-2">
                <button
                  onclick={() => ignoreThreat(t.file_path)}
                  class="rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
                >
                  Ignore
                </button>
                <button
                  onclick={() => moveToQuarantine(t)}
                  class="inline-flex items-center gap-1.5 rounded-md bg-[#EF4444]/15 px-3 py-1.5 text-xs font-medium text-[#F87171] hover:bg-[#EF4444]/25 cursor-pointer"
                >
                  <Archive class="h-3.5 w-3.5" />
                  Quarantine
                </button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {:else}
    <!-- Quarantine Vault -->
    <div class="rounded-lg border border-[#1F2937] bg-[#111827]">
      <div class="border-b border-[#1F2937] px-4 py-3 text-sm font-semibold text-[#F8FAFC]">
        Isolated Files
      </div>
      {#if quarantineItems.length === 0}
        <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
          Quarantine Vault is empty.
        </div>
      {:else}
        <div class="overflow-x-auto">
          <table class="w-full text-left text-sm">
            <thead class="border-b border-[#1F2937] text-xs uppercase text-[#94A3B8]">
              <tr>
                <th class="px-4 py-2.5">Threat</th>
                <th class="px-4 py-2.5">Original Path</th>
                <th class="px-4 py-2.5">Size</th>
                <th class="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#1F2937]">
              {#each quarantineItems as item}
                <tr>
                  <td class="px-4 py-2.5 font-medium text-[#F87171]">{item.threat_name}</td>
                  <td class="mono max-w-sm truncate px-4 py-2.5 text-xs text-[#94A3B8]">{item.original_path}</td>
                  <td class="mono px-4 py-2.5 text-xs text-[#F8FAFC]">{formatBytes(item.file_size)}</td>
                  <td class="px-4 py-2.5 text-right space-x-2">
                    <button
                      onclick={() => restoreItem(item.id)}
                      class="inline-flex items-center gap-1 rounded border border-[#1F2937] bg-[#1E293B] px-2.5 py-1 text-xs text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
                    >
                      <RotateCcw class="h-3 w-3" />
                      Restore
                    </button>
                    <button
                      onclick={() => deleteItem(item.id)}
                      class="inline-flex items-center gap-1 rounded border border-[#EF4444]/30 bg-[#EF4444]/10 px-2.5 py-1 text-xs text-[#F87171] hover:bg-[#EF4444]/20 cursor-pointer"
                    >
                      <Trash2 class="h-3 w-3" />
                      Delete
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}
</div>
