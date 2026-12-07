<script lang="ts">
  import { Shield, Activity, ShieldBan, HardDrive, GlobeLock, Globe, Code2, ExternalLink, RefreshCw, Download } from 'lucide-svelte';
  import logoImg from '../assets/logo.jpg';
  import { ipc, isTauriRuntime } from '../lib/ipc';
  import type { UpdateCheckResult } from '../lib/types';

  let checkingUpdate = $state(false);
  let installingUpdate = $state(false);
  let updateResult = $state<UpdateCheckResult | null>(null);
  let updateError = $state<string | null>(null);

  async function checkUpdates() {
    if (!isTauriRuntime()) return;
    checkingUpdate = true;
    updateError = null;
    try {
      updateResult = await ipc.checkForUpdates();
    } catch (e) {
      updateError = String(e);
    } finally {
      checkingUpdate = false;
    }
  }

  async function installUpdate() {
    if (!isTauriRuntime() || !updateResult?.download_url) return;
    installingUpdate = true;
    updateError = null;
    try {
      await ipc.downloadAndInstallUpdate(updateResult.download_url, updateResult.expected_sha256);
    } catch (e) {
      updateError = String(e);
      installingUpdate = false;
    }
  }

  const features = [
    {
      icon: Shield,
      title: 'Antimalware & Real-Time Guards',
      desc: 'Parallel SHA-256 & heuristic file scanner, Quarantine Vault, Download Watcher, and CMD/PowerShell Phishing Guard.',
    },
    {
      icon: Activity,
      title: 'Process, Network & Startup Monitor',
      desc: 'Live process inspection with Windows Digital Signature verification, active TCP sockets, and Startup Enable/Disable.',
    },
    {
      icon: ShieldBan,
      title: 'Firewall Rule Manager',
      desc: 'Create, toggle, and remove outbound/inbound block rules directly through Windows Defender Firewall.',
    },
    {
      icon: HardDrive,
      title: 'Safe Storage Cleaner',
      desc: 'Mandatory Dry-Run preview for temp/cache cleanup plus Large File Finder with direct delete and safe-list protection.',
    },
    {
      icon: GlobeLock,
      title: 'Browser & Extension Shield',
      desc: 'Audit Chrome & Edge extensions for sensitive permissions and clear cached browser data.',
    },
    {
      icon: Globe,
      title: 'DNS & Hosts Guard',
      desc: 'Inspect Windows hosts file for suspicious redirects and switch to anti-phishing DNS (1.1.1.2 / 9.9.9.9).',
    },
  ];
</script>

<div class="space-y-5">
  <!-- App Header -->
  <div class="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-[#1F2937] bg-[#111827] p-5">
    <div class="flex items-center gap-4">
      <img
        src={logoImg}
        alt="ClearGuard Logo"
        class="h-14 w-14 rounded-lg border border-[#1F2937] object-cover"
      />
      <div>
        <div class="flex items-center gap-2.5">
          <h1 class="text-xl font-semibold text-[#F8FAFC]">ClearGuard</h1>
          <span class="mono rounded border border-[#10B981]/30 bg-[#10B981]/10 px-2 py-0.5 text-xs text-[#10B981]">
            v0.5.3
          </span>
        </div>
        <p class="mt-1 text-sm text-[#94A3B8]">
          Lightweight Windows Security, Firewall, Process Monitor & Safe Storage Cleaner
        </p>
      </div>
    </div>

    <div class="mono text-right text-xs text-[#64748B]">
      <div>Tauri v2 · Rust · Svelte 5</div>
      <div>SQLite WAL · Windows 10/11 x64</div>
    </div>
  </div>

  <!-- Software Updates -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 class="text-sm font-semibold text-[#F8FAFC]">Software Updates (GitHub Releases)</h2>
        <p class="text-xs text-[#94A3B8]">
          {updateResult ? updateResult.status_message : 'Check for newer ClearGuard releases directly from GitHub.'}
        </p>
      </div>
      <div class="flex items-center gap-2">
        <button
          disabled={checkingUpdate || installingUpdate}
          onclick={checkUpdates}
          class="inline-flex items-center gap-1.5 rounded-md border border-[#1F2937] bg-[#1E293B] px-3 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw class="h-3.5 w-3.5 {checkingUpdate ? 'animate-spin' : ''}" />
          {checkingUpdate ? 'Checking...' : 'Check for Updates'}
        </button>

        {#if updateResult?.update_available && updateResult.download_url}
          <button
            disabled={installingUpdate}
            onclick={installUpdate}
            class="inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-3 py-1.5 text-xs font-medium text-[#0B0F19] hover:bg-[#059669] disabled:opacity-50 cursor-pointer"
          >
            <Download class="h-3.5 w-3.5" />
            {installingUpdate ? 'Downloading...' : `Update to ${updateResult.latest_version}`}
          </button>
        {/if}
      </div>
    </div>

    {#if updateError}
      <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#FCA5A5]">
        {updateError}
      </div>
    {/if}
    {#if updateResult?.update_available && updateResult.release_notes}
      <div class="mono max-h-28 overflow-y-auto whitespace-pre-wrap rounded-md border border-[#1F2937] bg-[#0B0F19] p-3 text-xs text-[#94A3B8]">
        {updateResult.release_notes}
      </div>
    {/if}
  </div>

  <!-- Core Features -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
    <h2 class="text-sm font-semibold text-[#F8FAFC]">Core Features</h2>
    <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
      {#each features as feat}
        {@const Icon = feat.icon}
        <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3.5">
          <div class="flex items-center gap-2 text-sm font-medium text-[#F8FAFC]">
            <Icon class="h-4 w-4 text-[#10B981]" />
            <span>{feat.title}</span>
          </div>
          <p class="mt-1.5 text-xs leading-relaxed text-[#94A3B8]">{feat.desc}</p>
        </div>
      {/each}
    </div>
  </div>

  <!-- Developer Information -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
    <div class="flex items-center gap-2 text-sm font-semibold text-[#F8FAFC]">
      <Code2 class="h-4 w-4 text-[#10B981]" />
      <span>Developer & Repository</span>
    </div>

    <div class="grid grid-cols-1 gap-3 text-xs md:grid-cols-3">
      <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3">
        <div class="text-[#64748B]">Developer</div>
        <div class="mono mt-1 text-sm font-medium text-[#F8FAFC]">frambudi75</div>
      </div>

      <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3 md:col-span-2">
        <div class="text-[#64748B]">GitHub</div>
        <a
          href="https://github.com/frambudi75"
          target="_blank"
          rel="noopener noreferrer"
          class="mono mt-1 inline-flex items-center gap-1.5 text-sm text-[#10B981] hover:underline"
        >
          <span>https://github.com/frambudi75</span>
          <ExternalLink class="h-3.5 w-3.5" />
        </a>
      </div>
    </div>
  </div>
</div>
