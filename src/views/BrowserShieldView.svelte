<script lang="ts">
  import { onMount } from 'svelte';
  import { GlobeLock, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { BrowserExtensionInfo } from '../lib/types';

  let extensions = $state<BrowserExtensionInfo[]>([]);
  let riskyOnly = $state(false);
  let loading = $state(false);
  let cleaningCache = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  async function loadExtensions() {
    if (!isTauriRuntime()) return;
    loading = true;
    error = null;
    try {
      extensions = await ipc.scanBrowserExtensions();
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  async function cleanBrowserCache() {
    if (!isTauriRuntime()) return;
    cleaningCache = true;
    error = null;
    message = null;
    try {
      const res = await ipc.executeClean(['browser_cache']);
      message = `Cleared ${formatBytes(res.bytes_reclaimed)} of browser cache (${res.files_deleted} files).`;
    } catch (e) {
      error = String(e);
    } finally {
      cleaningCache = false;
    }
  }

  onMount(() => {
    loadExtensions();
  });

  let filtered = $derived(riskyOnly ? extensions.filter((e) => e.risky) : extensions);
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">Browser & Extension Shield</h1>
      <p class="text-sm text-[#94A3B8]">Audit Chrome & Edge extensions for sensitive permissions and clear cached browser data.</p>
    </div>

    <div class="flex items-center gap-2">
      <button
        onclick={cleanBrowserCache}
        disabled={cleaningCache}
        class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] disabled:opacity-50 cursor-pointer"
      >
        <Trash2 class="h-3.5 w-3.5 text-[#94A3B8]" />
        {cleaningCache ? 'Cleaning...' : 'Clear Browser Cache'}
      </button>

      <button
        onclick={loadExtensions}
        disabled={loading}
        class="inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-3 py-1.5 text-xs font-medium text-[#0B0F19] hover:bg-[#059669] disabled:opacity-50 cursor-pointer"
      >
        <RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
        Scan Extensions
      </button>
    </div>
  </div>

  {#if message}
    <div class="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-4 py-2.5 text-xs text-[#A7F3D0]">
      {message}
    </div>
  {/if}
  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-xs text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  <div class="flex items-center justify-between rounded-lg border border-[#1F2937] bg-[#111827] px-4 py-3">
    <div class="flex items-center gap-2 text-sm text-[#F8FAFC]">
      <GlobeLock class="h-4 w-4 text-[#10B981]" />
      <span>Detected Extensions ({filtered.length})</span>
    </div>
    <label class="flex items-center gap-2 text-xs text-[#94A3B8] cursor-pointer">
      <input type="checkbox" bind:checked={riskyOnly} class="h-4 w-4 accent-[#F59E0B]" />
      Sensitive Permissions Only
    </label>
  </div>

  <div class="overflow-hidden rounded-lg border border-[#1F2937] bg-[#111827]">
    {#if filtered.length === 0}
      <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
        {loading ? 'Scanning browser extensions...' : 'No extensions found matching the current filter.'}
      </div>
    {:else}
      <div class="max-h-[470px] overflow-y-auto divide-y divide-[#1F2937]">
        {#each filtered as ext}
          <div class="flex items-start justify-between gap-4 px-4 py-3 hover:bg-[#1E293B]/30">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="rounded bg-[#1E293B] px-1.5 py-0.5 text-[11px] font-medium text-[#94A3B8]">
                  {ext.browser}
                </span>
                <span class="text-sm font-medium text-[#F8FAFC]">{ext.name}</span>
                <span class="mono text-xs text-[#64748B]">v{ext.version}</span>
              </div>
              <div class="mono mt-0.5 text-[11px] text-[#64748B]">ID: {ext.id}</div>
              {#if ext.risk_reason}
                <div class="mt-1 text-xs text-[#FBBF24]">{ext.risk_reason}</div>
              {/if}
            </div>
            <div class="shrink-0">
              {#if ext.risky}
                <span class="inline-flex items-center gap-1 rounded bg-[#F59E0B]/15 px-2 py-0.5 text-xs text-[#FBBF24]">
                  <ShieldAlert class="h-3.5 w-3.5" />
                  High Permission
                </span>
              {:else}
                <span class="inline-flex items-center gap-1 rounded bg-[#10B981]/15 px-2 py-0.5 text-xs text-[#10B981]">
                  <ShieldCheck class="h-3.5 w-3.5" />
                  Standard
                </span>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>
