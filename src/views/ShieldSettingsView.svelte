<script lang="ts">
  import { onMount } from 'svelte';
  import { Globe, ShieldCheck, Trash2, Plus, KeyRound } from 'lucide-svelte';
  import { ipc, isTauriRuntime } from '../lib/ipc';
  import type { ActiveDnsInfo, HostsEntry, WhitelistBundle } from '../lib/types';

  interface Props {
    isAdmin: boolean;
  }

  let { isAdmin }: Props = $props();

  let hostsEntries = $state<HostsEntry[]>([]);
  let activeDns = $state<ActiveDnsInfo[]>([]);
  let whitelists = $state<WhitelistBundle>({ processes: [], cleaner_folders: [] });
  let newFolder = $state('');
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  async function loadAll() {
    if (!isTauriRuntime()) return;
    try {
      const [h, d, w] = await Promise.all([
        ipc.inspectHostsFile(),
        ipc.getActiveDns(),
        ipc.getWhitelists(),
      ]);
      hostsEntries = h;
      activeDns = d;
      whitelists = w;
    } catch (e) {
      error = String(e);
    }
  }

  async function applyDns(provider: 'cloudflare_malware' | 'quad9' | 'dhcp') {
    if (!isTauriRuntime()) return;
    error = null;
    message = null;
    try {
      message = await ipc.setSafeDns(provider);
      activeDns = await ipc.getActiveDns();
    } catch (e) {
      error = String(e);
    }
  }

  async function addFolderWhitelist() {
    if (!newFolder.trim() || !isTauriRuntime()) return;
    error = null;
    try {
      await ipc.addCleanerWhitelist(newFolder.trim());
      newFolder = '';
      await loadAll();
    } catch (e) {
      error = String(e);
    }
  }

  async function removeWhitelist(kind: 'process' | 'cleaner', id: number) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.removeWhitelistItem(kind, id);
      await loadAll();
    } catch (e) {
      error = String(e);
    }
  }

  async function elevateAdmin() {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.restartAsAdmin();
    } catch (e) {
      error = String(e);
    }
  }

  onMount(() => {
    loadAll();
  });
</script>

<div class="space-y-5">
  <div>
    <h1 class="text-lg font-semibold text-[#F8FAFC]">DNS Guard & Settings</h1>
    <p class="text-sm text-[#94A3B8]">Protect against phishing domains, inspect Windows hosts file, and manage whitelists.</p>
  </div>

  {#if message}
    <div class="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-4 py-2.5 text-sm text-[#A7F3D0]">
      {message}
    </div>
  {/if}
  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-sm text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  <!-- DNS & Hosts Guard -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-2">
        <Globe class="h-4 w-4 text-[#10B981]" />
        <h2 class="text-sm font-semibold text-[#F8FAFC]">DNS Anti-Phishing & Hosts File Guard</h2>
      </div>
      <div class="flex flex-wrap gap-2">
        <button
          onclick={() => applyDns('cloudflare_malware')}
          class="rounded-md bg-[#10B981] px-3 py-1.5 text-xs font-medium text-[#0B0F19] hover:bg-[#059669] cursor-pointer"
        >
          Cloudflare Security (1.1.1.2)
        </button>
        <button
          onclick={() => applyDns('quad9')}
          class="rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
        >
          Quad9 (9.9.9.9)
        </button>
        <button
          onclick={() => applyDns('dhcp')}
          class="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 text-xs text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
        >
          Reset DHCP
        </button>
      </div>
    </div>

    <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3 space-y-2">
      <div class="text-xs font-medium text-[#94A3B8]">Current Active DNS</div>
      {#if activeDns.length === 0}
        <div class="text-xs text-[#64748B]">No active network adapters detected.</div>
      {:else}
        <div class="grid grid-cols-1 gap-2 md:grid-cols-2">
          {#each activeDns as d}
            <div class="flex items-center justify-between rounded border border-[#1F2937] px-2.5 py-1.5 text-xs">
              <span class="text-[#F8FAFC]">{d.adapter}</span>
              <span class="mono text-[#10B981]">{d.servers.length > 0 ? d.servers.join(', ') : 'DHCP / Auto'}</span>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3">
      <div class="text-xs font-medium text-[#94A3B8]">
        Active Hosts Entries ({hostsEntries.length})
      </div>
      {#if hostsEntries.length === 0}
        <div class="mt-2 text-xs text-[#64748B]">No custom entries in Windows hosts file (clean).</div>
      {:else}
        <div class="mt-2 max-h-36 overflow-y-auto divide-y divide-[#1F2937] text-xs">
          {#each hostsEntries as entry}
            <div class="flex items-center justify-between py-1.5">
              <span class="mono text-[#F8FAFC]">{entry.ip} → {entry.domain}</span>
              <span class="rounded px-2 py-0.5 text-[11px] {entry.suspicious ? 'bg-[#F59E0B]/15 text-[#FBBF24]' : 'bg-[#1E293B] text-[#94A3B8]'}">
                {entry.suspicious ? 'Suspicious Redirect' : 'Standard'}
              </span>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  </div>

  <!-- Whitelist Manager -->
  <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
      <div class="flex items-center gap-2 text-sm font-semibold text-[#F8FAFC]">
        <ShieldCheck class="h-4 w-4 text-[#10B981]" />
        Trusted Processes ({whitelists.processes.length})
      </div>
      {#if whitelists.processes.length === 0}
        <div class="text-xs text-[#64748B]">No processes whitelisted yet.</div>
      {:else}
        <div class="max-h-48 overflow-y-auto divide-y divide-[#1F2937]">
          {#each whitelists.processes as item}
            <div class="flex items-center justify-between gap-2 py-2 text-xs">
              <span class="mono truncate text-[#94A3B8]" title={item.value}>{item.value}</span>
              <button
                onclick={() => removeWhitelist('process', item.id)}
                class="text-[#F87171] hover:text-[#FCA5A5] cursor-pointer"
              >
                <Trash2 class="h-3.5 w-3.5" />
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
      <div class="text-sm font-semibold text-[#F8FAFC]">
        Protected Cleaner Folders ({whitelists.cleaner_folders.length})
      </div>
      <div class="flex gap-2">
        <input
          type="text"
          bind:value={newFolder}
          placeholder="Folder path to never clean..."
          class="mono flex-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-2.5 py-1.5 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
        />
        <button
          onclick={addFolderWhitelist}
          class="inline-flex items-center gap-1 rounded-md border border-[#1F2937] bg-[#1E293B] px-2.5 py-1.5 text-xs text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
        >
          <Plus class="h-3.5 w-3.5" />
          Add
        </button>
      </div>
      {#if whitelists.cleaner_folders.length === 0}
        <div class="text-xs text-[#64748B]">No custom folder exclusions added.</div>
      {:else}
        <div class="max-h-40 overflow-y-auto divide-y divide-[#1F2937]">
          {#each whitelists.cleaner_folders as item}
            <div class="flex items-center justify-between gap-2 py-2 text-xs">
              <span class="mono truncate text-[#94A3B8]" title={item.value}>{item.value}</span>
              <button
                onclick={() => removeWhitelist('cleaner', item.id)}
                class="text-[#F87171] hover:text-[#FCA5A5] cursor-pointer"
              >
                <Trash2 class="h-3.5 w-3.5" />
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  </div>

  <!-- Privilege -->
  <div class="flex items-center justify-between rounded-lg border border-[#1F2937] bg-[#111827] p-4">
    <div>
      <div class="text-sm font-semibold text-[#F8FAFC]">Administrator Privileges</div>
      <div class="text-xs text-[#94A3B8]">
        {isAdmin
          ? 'ClearGuard is running with full Administrator rights.'
          : 'Running as Standard User. Elevate for Windows Firewall rules, DNS updates, and HKLM startup.'}
      </div>
    </div>
    {#if !isAdmin}
      <button
        onclick={elevateAdmin}
        class="inline-flex items-center gap-1.5 rounded-md border border-[#10B981]/40 bg-[#10B981]/15 px-3.5 py-2 text-xs font-medium text-[#10B981] hover:bg-[#10B981]/25 cursor-pointer"
      >
        <KeyRound class="h-3.5 w-3.5" />
        Restart as Admin
      </button>
    {/if}
  </div>
</div>
