<script lang="ts">
  import { onMount } from 'svelte';
  import { Zap, RefreshCw, XCircle, Sliders, Wifi } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { OptimizerState, ProcessInfo } from '../lib/types';

  let heavyApps = $state<ProcessInfo[]>([]);
  let optState = $state<OptimizerState>({
    transparency_disabled: false,
    animations_reduced: false,
    delivery_opt_disabled: false,
    power_plan: 'balanced',
  });
  let trimming = $state(false);
  let loadingApps = $state(false);
  let message = $state<string | null>(null);
  let error = $state<string | null>(null);

  const SYSTEM_KEEP = new Set([
    'system',
    'idle',
    'svchost.exe',
    'csrss.exe',
    'wininit.exe',
    'services.exe',
    'lsass.exe',
    'winlogon.exe',
    'dwm.exe',
    'explorer.exe',
    'clearguard.exe',
    'msedgewebview2.exe',
  ]);

  async function loadAll() {
    if (!isTauriRuntime()) return;
    loadingApps = true;
    error = null;
    try {
      const [procs, state] = await Promise.all([
        ipc.listProcesses(false),
        ipc.getOptimizerState(),
      ]);
      heavyApps = procs
        .filter((p) => !SYSTEM_KEEP.has(p.name.toLowerCase()) && p.memory_bytes > 50 * 1024 * 1024)
        .slice(0, 10);
      optState = state;
    } catch (e) {
      error = String(e);
    } finally {
      loadingApps = false;
    }
  }

  async function runRamTrim() {
    if (!isTauriRuntime()) return;
    trimming = true;
    error = null;
    message = null;
    try {
      const res = await ipc.optimizeRam();
      message = `Trimmed idle working set on ${res.trimmed_processes} processes (${formatBytes(res.freed_bytes)} reclaimed).`;
      await loadAll();
    } catch (e) {
      error = String(e);
    } finally {
      trimming = false;
    }
  }

  async function runFlushDns() {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      message = await ipc.flushDns();
    } catch (e) {
      error = String(e);
    }
  }

  async function toggleTweak(id: string, enabled: boolean) {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.setOptimizerTweak(id, enabled);
      await loadAll();
    } catch (e) {
      error = String(e);
    }
  }

  async function switchPowerPlan(plan: 'balanced' | 'high') {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.setPowerPlan(plan);
      optState = { ...optState, power_plan: plan };
      message = `Power plan switched to ${plan === 'high' ? 'High Performance' : 'Balanced'}.`;
    } catch (e) {
      error = String(e);
    }
  }

  async function endHeavyApp(pid: number, name: string) {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.killProcess(pid);
      message = `Closed ${name} (PID ${pid}).`;
      await loadAll();
    } catch (e) {
      error = String(e);
    }
  }

  onMount(() => {
    loadAll();
  });
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">Windows Optimizer</h1>
      <p class="text-sm text-[#94A3B8]">Trim idle RAM, reduce heavy visual effects, and close memory-hungry background apps.</p>
    </div>

    <div class="flex items-center gap-2">
      <button
        onclick={runFlushDns}
        class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
      >
        <Wifi class="h-3.5 w-3.5 text-[#94A3B8]" />
        Flush DNS
      </button>
      <button
        disabled={trimming}
        onclick={runRamTrim}
        class="inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-3.5 py-1.5 text-xs font-medium text-[#0B0F19] hover:bg-[#059669] disabled:opacity-50 cursor-pointer"
      >
        <Zap class="h-3.5 w-3.5" />
        {trimming ? 'Optimizing...' : 'Trim Idle RAM'}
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

  <!-- Visual & Performance Tweaks -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-2 text-sm font-semibold text-[#F8FAFC]">
        <Sliders class="h-4 w-4 text-[#10B981]" />
        <span>Performance & Visual Tweaks</span>
      </div>
      <div class="flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#0B0F19] p-0.5 text-xs">
        <button
          onclick={() => switchPowerPlan('balanced')}
          class="rounded px-2.5 py-1 cursor-pointer {optState.power_plan === 'balanced' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
        >
          Balanced
        </button>
        <button
          onclick={() => switchPowerPlan('high')}
          class="rounded px-2.5 py-1 cursor-pointer {optState.power_plan === 'high' ? 'bg-[#10B981]/20 text-[#10B981]' : 'text-[#94A3B8]'}"
        >
          High Performance
        </button>
      </div>
    </div>

    <div class="divide-y divide-[#1F2937]">
      <label class="flex items-center justify-between py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">Disable Transparency Effects</div>
          <div class="text-xs text-[#94A3B8]">Turns off Acrylic/Mica blur effects to reduce GPU & DWM memory usage.</div>
        </div>
        <input
          type="checkbox"
          checked={optState.transparency_disabled}
          onchange={(e) => toggleTweak('transparency', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>

      <label class="flex items-center justify-between py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">Reduce Window Animations</div>
          <div class="text-xs text-[#94A3B8]">Disables minimize/maximize window animations for snappier responsiveness.</div>
        </div>
        <input
          type="checkbox"
          checked={optState.animations_reduced}
          onchange={(e) => toggleTweak('animations', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>

      <label class="flex items-center justify-between py-2.5 cursor-pointer">
        <div>
          <div class="text-sm font-medium text-[#F8FAFC]">Disable Windows Update P2P (Delivery Optimization)</div>
          <div class="text-xs text-[#94A3B8]">Prevents Windows from uploading update files to other PCs in the background.</div>
        </div>
        <input
          type="checkbox"
          checked={optState.delivery_opt_disabled}
          onchange={(e) => toggleTweak('delivery_opt', e.currentTarget.checked)}
          class="h-4 w-4 accent-[#10B981]"
        />
      </label>
    </div>
  </div>

  <!-- Heavy Apps -->
  <div class="overflow-hidden rounded-lg border border-[#1F2937] bg-[#111827]">
    <div class="flex items-center justify-between border-b border-[#1F2937] px-4 py-3">
      <span class="text-sm font-semibold text-[#F8FAFC]">Top Heavy Background Apps (&gt; 50 MB RAM)</span>
      <button
        onclick={loadAll}
        disabled={loadingApps}
        class="inline-flex items-center gap-1 text-xs text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer"
      >
        <RefreshCw class="h-3.5 w-3.5 {loadingApps ? 'animate-spin' : ''}" />
        Refresh
      </button>
    </div>
    {#if heavyApps.length === 0}
      <div class="px-4 py-8 text-center text-sm text-[#94A3B8]">
        No heavy non-system applications above 50 MB detected.
      </div>
    {:else}
      <table class="w-full text-left text-xs">
        <thead class="border-b border-[#1F2937] uppercase text-[#94A3B8]">
          <tr>
            <th class="px-4 py-2.5">Application</th>
            <th class="px-4 py-2.5">PID</th>
            <th class="px-4 py-2.5">RAM</th>
            <th class="px-4 py-2.5 text-right">Action</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-[#1F2937]">
          {#each heavyApps as app}
            <tr class="hover:bg-[#1E293B]/40">
              <td class="px-4 py-2.5">
                <div class="font-medium text-[#F8FAFC]">{app.name}</div>
                <div class="mono max-w-md truncate text-[11px] text-[#64748B]">{app.exe_path || '—'}</div>
              </td>
              <td class="mono px-4 py-2.5 text-[#94A3B8]">{app.pid}</td>
              <td class="mono px-4 py-2.5 font-medium text-[#F8FAFC]">{formatBytes(app.memory_bytes)}</td>
              <td class="px-4 py-2.5 text-right">
                <button
                  onclick={() => endHeavyApp(app.pid, app.name)}
                  class="inline-flex items-center gap-1 rounded border border-[#EF4444]/30 bg-[#EF4444]/10 px-2.5 py-1 text-[11px] text-[#F87171] hover:bg-[#EF4444]/20 cursor-pointer"
                >
                  <XCircle class="h-3 w-3" />
                  End App
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>
</div>
