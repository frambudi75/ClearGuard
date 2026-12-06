<script lang="ts">
  import { onMount } from 'svelte';
  import { Plus, Trash2, ShieldBan } from 'lucide-svelte';
  import { ipc, isTauriRuntime } from '../lib/ipc';
  import type { FirewallRule } from '../lib/types';

  let rules = $state<FirewallRule[]>([]);
  let ruleName = $state('');
  let direction = $state<'outbound' | 'inbound'>('outbound');
  let action = $state<'block' | 'allow'>('block');
  let programPath = $state('');
  let remoteIp = $state('');
  let remotePort = $state('');
  let error = $state<string | null>(null);

  async function loadRules() {
    if (!isTauriRuntime()) return;
    try {
      rules = await ipc.listFirewallRules();
    } catch (e) {
      error = String(e);
    }
  }

  async function createRule(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (!ruleName.trim()) {
      error = 'Rule name is required.';
      return;
    }
    if (!isTauriRuntime()) return;

    try {
      await ipc.addFirewallRule({
        rule_name: ruleName.trim(),
        direction,
        action,
        program_path: programPath.trim() || undefined,
        remote_ip: remoteIp.trim() || undefined,
        remote_port: remotePort.trim() || undefined,
        protocol: remotePort.trim() ? 'TCP' : 'ANY',
      });
      ruleName = '';
      programPath = '';
      remoteIp = '';
      remotePort = '';
      await loadRules();
    } catch (err) {
      error = String(err);
    }
  }

  async function toggleRule(rule: FirewallRule) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.toggleFirewallRule(rule.id, !rule.enabled);
      await loadRules();
    } catch (err) {
      error = String(err);
    }
  }

  async function removeRule(id: number) {
    if (!isTauriRuntime()) return;
    try {
      await ipc.deleteFirewallRule(id);
      await loadRules();
    } catch (err) {
      error = String(err);
    }
  }

  onMount(() => {
    loadRules();
  });
</script>

<div class="space-y-5">
  <div>
    <h1 class="text-lg font-semibold text-[#F8FAFC]">Firewall Rule Manager</h1>
    <p class="text-sm text-[#94A3B8]">Manage outbound and inbound rules via Windows Defender Firewall.</p>
  </div>

  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-sm text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  <form onsubmit={createRule} class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
    <div class="text-sm font-semibold text-[#F8FAFC]">Add Firewall Rule</div>
    <div class="grid grid-cols-1 gap-3 md:grid-cols-3">
      <input
        type="text"
        bind:value={ruleName}
        placeholder="Rule name (e.g. Block_UnknownApp)"
        class="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-sm text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
      />
      <select
        bind:value={direction}
        class="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-sm text-[#F8FAFC] focus:border-[#10B981] focus:outline-none"
      >
        <option value="outbound">Outbound</option>
        <option value="inbound">Inbound</option>
      </select>
      <select
        bind:value={action}
        class="rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-sm text-[#F8FAFC] focus:border-[#10B981] focus:outline-none"
      >
        <option value="block">Block</option>
        <option value="allow">Allow</option>
      </select>
    </div>

    <div class="grid grid-cols-1 gap-3 md:grid-cols-3">
      <input
        type="text"
        bind:value={programPath}
        placeholder="Program path (.exe) — optional"
        class="mono rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
      />
      <input
        type="text"
        bind:value={remoteIp}
        placeholder="Remote IP (e.g. 185.220.101.1) — optional"
        class="mono rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
      />
      <div class="flex gap-2">
        <input
          type="text"
          bind:value={remotePort}
          placeholder="Port (e.g. 4444)"
          class="mono flex-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-xs text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
        />
        <button
          type="submit"
          class="inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-4 py-2 text-sm font-medium text-[#0B0F19] hover:bg-[#059669] cursor-pointer"
        >
          <Plus class="h-4 w-4" />
          Add
        </button>
      </div>
    </div>
  </form>

  <div class="rounded-lg border border-[#1F2937] bg-[#111827]">
    <div class="flex items-center justify-between border-b border-[#1F2937] px-4 py-3">
      <span class="text-sm font-semibold text-[#F8FAFC]">Managed Rules ({rules.length})</span>
      <ShieldBan class="h-4 w-4 text-[#94A3B8]" />
    </div>
    {#if rules.length === 0}
      <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
        No custom ClearGuard firewall rules configured yet.
      </div>
    {:else}
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[#1F2937] uppercase text-[#94A3B8]">
            <tr>
              <th class="px-4 py-2.5">Rule</th>
              <th class="px-4 py-2.5">Direction</th>
              <th class="px-4 py-2.5">Action</th>
              <th class="px-4 py-2.5">Target</th>
              <th class="px-4 py-2.5">Status</th>
              <th class="px-4 py-2.5 text-right">Delete</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#1F2937]">
            {#each rules as rule}
              <tr class="hover:bg-[#1E293B]/40">
                <td class="px-4 py-2.5 font-medium text-[#F8FAFC]">{rule.rule_name}</td>
                <td class="px-4 py-2.5 uppercase text-[#94A3B8]">{rule.direction}</td>
                <td class="px-4 py-2.5">
                  <span class="rounded px-2 py-0.5 uppercase {rule.action === 'block' ? 'bg-[#EF4444]/15 text-[#F87171]' : 'bg-[#10B981]/15 text-[#10B981]'}">
                    {rule.action}
                  </span>
                </td>
                <td class="mono max-w-xs truncate px-4 py-2.5 text-[#94A3B8]">
                  {rule.program_path || rule.remote_ip || rule.remote_port || 'All'}
                </td>
                <td class="px-4 py-2.5">
                  <button
                    onclick={() => toggleRule(rule)}
                    class="rounded border border-[#1F2937] px-2 py-0.5 text-[11px] cursor-pointer {rule.enabled ? 'bg-[#10B981]/15 text-[#10B981]' : 'bg-[#1E293B] text-[#64748B]'}"
                  >
                    {rule.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </td>
                <td class="px-4 py-2.5 text-right">
                  <button
                    onclick={() => removeRule(rule.id)}
                    class="inline-flex items-center gap-1 rounded border border-[#EF4444]/30 bg-[#EF4444]/10 px-2 py-1 text-[11px] text-[#F87171] hover:bg-[#EF4444]/20 cursor-pointer"
                  >
                    <Trash2 class="h-3 w-3" />
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</div>
