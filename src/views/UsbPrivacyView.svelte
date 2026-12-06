<script lang="ts">
  import { onMount } from 'svelte';
  import { Usb, RefreshCw, ShieldAlert, Lock, Search } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { PrivacyTweak, UsbDriveInfo, UsbFinding } from '../lib/types';

  let subTab = $state<'usb' | 'privacy'>('usb');
  let drives = $state<UsbDriveInfo[]>([]);
  let findings = $state<UsbFinding[]>([]);
  let scanningDrive = $state<string | null>(null);
  let scanCompleted = $state(false);
  let tweaks = $state<PrivacyTweak[]>([]);
  let error = $state<string | null>(null);

  async function refreshDrives() {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      drives = await ipc.listUsbDrives();
    } catch (e) {
      error = String(e);
    }
  }

  async function scanDrive(mountPoint: string) {
    if (!isTauriRuntime()) return;
    scanningDrive = mountPoint;
    scanCompleted = false;
    findings = [];
    error = null;
    try {
      findings = await ipc.scanUsbDrive(mountPoint);
      scanCompleted = true;
    } catch (e) {
      error = String(e);
    } finally {
      scanningDrive = null;
    }
  }

  async function loadTweaks() {
    if (!isTauriRuntime()) return;
    try {
      tweaks = await ipc.getPrivacyTweaks();
    } catch (e) {
      error = String(e);
    }
  }

  async function toggleTweak(tweak: PrivacyTweak) {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.setPrivacyTweak(tweak.id, !tweak.enabled);
      await loadTweaks();
    } catch (e) {
      error = String(e);
    }
  }

  onMount(() => {
    refreshDrives();
    loadTweaks();
  });
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">USB Drive Guard & Windows Privacy</h1>
      <p class="text-sm text-[#94A3B8]">Inspect removable drives for autorun/shortcut threats and disable Windows background bloat.</p>
    </div>

    <div class="flex rounded-md border border-[#1F2937] bg-[#111827] p-0.5">
      <button
        onclick={() => { subTab = 'usb'; refreshDrives(); }}
        class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {subTab === 'usb' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
      >
        USB Guard
      </button>
      <button
        onclick={() => { subTab = 'privacy'; loadTweaks(); }}
        class="rounded px-3 py-1.5 text-xs font-medium cursor-pointer {subTab === 'privacy' ? 'bg-[#1E293B] text-[#F8FAFC]' : 'text-[#94A3B8]'}"
      >
        Privacy & Bloat
      </button>
    </div>
  </div>

  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-xs text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  {#if subTab === 'usb'}
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-4">
      <div class="flex items-center justify-between">
        <div class="flex items-center gap-2 text-sm font-semibold text-[#F8FAFC]">
          <Usb class="h-4 w-4 text-[#10B981]" />
          <span>Removable Drives ({drives.length})</span>
        </div>
        <button
          onclick={refreshDrives}
          class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
        >
          <RefreshCw class="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {#if drives.length === 0}
        <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] px-4 py-6 text-center text-sm text-[#94A3B8]">
          No removable USB drives detected. Plug in a flash drive and click Refresh.
        </div>
      {:else}
        <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
          {#each drives as d}
            <div class="flex items-center justify-between rounded-md border border-[#1F2937] bg-[#0B0F19] p-3.5">
              <div>
                <div class="text-sm font-medium text-[#F8FAFC]">
                  {d.mount_point} {d.name ? `(${d.name})` : ''}
                </div>
                <div class="mono mt-0.5 text-xs text-[#94A3B8]">
                  {formatBytes(d.available_bytes)} free / {formatBytes(d.total_bytes)}
                </div>
              </div>
              <button
                disabled={scanningDrive === d.mount_point}
                onclick={() => scanDrive(d.mount_point)}
                class="inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-3 py-1.5 text-xs font-medium text-[#0B0F19] hover:bg-[#059669] disabled:opacity-50 cursor-pointer"
              >
                <Search class="h-3.5 w-3.5" />
                {scanningDrive === d.mount_point ? 'Scanning...' : 'Scan USB'}
              </button>
            </div>
          {/each}
        </div>
      {/if}

      {#if scanCompleted}
        <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3.5">
          <div class="text-xs font-semibold text-[#F8FAFC]">USB Scan Results ({findings.length})</div>
          {#if findings.length === 0}
            <div class="mt-2 text-xs text-[#10B981]">Clean — no autorun.inf, suspicious shortcuts, or known malware found.</div>
          {:else}
            <div class="mt-2 divide-y divide-[#1F2937]">
              {#each findings as f}
                <div class="flex items-start gap-2.5 py-2 text-xs">
                  <ShieldAlert class="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
                  <div>
                    <div class="font-medium text-[#F8FAFC]">{f.reason}</div>
                    <div class="mono text-[#94A3B8]">{f.file_path}</div>
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      {/if}
    </div>
  {:else}
    <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
      <div class="flex items-center gap-2 text-sm font-semibold text-[#F8FAFC]">
        <Lock class="h-4 w-4 text-[#10B981]" />
        <span>Safe Windows Privacy & Bloat Toggles (Reversible)</span>
      </div>
      <div class="divide-y divide-[#1F2937]">
        {#each tweaks as t}
          <label class="flex items-center justify-between gap-4 py-3 cursor-pointer">
            <div>
              <div class="text-sm font-medium text-[#F8FAFC]">{t.label}</div>
              <div class="text-xs text-[#94A3B8]">{t.description}</div>
            </div>
            <input
              type="checkbox"
              checked={t.enabled}
              onchange={() => toggleTweak(t)}
              class="h-4 w-4 accent-[#10B981]"
            />
          </label>
        {/each}
      </div>
    </div>
  {/if}
</div>
