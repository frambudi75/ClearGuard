<script lang="ts">
  import { onMount } from 'svelte';
  import { LayoutDashboard, Shield, Activity, ShieldBan, HardDrive, GlobeLock, Usb, Zap, History, Settings, Info } from 'lucide-svelte';
  import OverviewView from './views/OverviewView.svelte';
  import ScannerView from './views/ScannerView.svelte';
  import MonitorView from './views/MonitorView.svelte';
  import FirewallView from './views/FirewallView.svelte';
  import CleanerView from './views/CleanerView.svelte';
  import BrowserShieldView from './views/BrowserShieldView.svelte';
  import UsbPrivacyView from './views/UsbPrivacyView.svelte';
  import OptimizerView from './views/OptimizerView.svelte';
  import HistoryView from './views/HistoryView.svelte';
  import ShieldSettingsView from './views/ShieldSettingsView.svelte';
  import AboutView from './views/AboutView.svelte';
  import { ipc, isTauriRuntime } from './lib/ipc';
  import logoImg from './assets/logo.jpg';

  type TabId = 'overview' | 'scanner' | 'monitor' | 'firewall' | 'cleaner' | 'browser' | 'usb' | 'optimizer' | 'history' | 'settings' | 'about';

  let activeTab = $state<TabId>('overview');
  let isAdmin = $state(false);

  const navItems: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'scanner', label: 'Malware Scan', icon: Shield },
    { id: 'monitor', label: 'Process & Network', icon: Activity },
    { id: 'firewall', label: 'Firewall', icon: ShieldBan },
    { id: 'cleaner', label: 'Storage Cleaner', icon: HardDrive },
    { id: 'browser', label: 'Browser Shield', icon: GlobeLock },
    { id: 'usb', label: 'USB & Privacy', icon: Usb },
    { id: 'optimizer', label: 'Optimizer', icon: Zap },
    { id: 'history', label: 'Activity History', icon: History },
    { id: 'settings', label: 'DNS & Settings', icon: Settings },
    { id: 'about', label: 'About', icon: Info },
  ];

  onMount(async () => {
    if (isTauriRuntime()) {
      try {
        const res = await ipc.getPrivilegeStatus();
        isAdmin = res.is_admin;
      } catch {
        isAdmin = false;
      }
    }
  });
</script>

<div class="flex h-screen w-screen overflow-hidden bg-[#0B0F19] text-[#F8FAFC]">
  <!-- Fixed Sidebar -->
  <aside class="flex w-[220px] shrink-0 flex-col justify-between border-r border-[#1F2937] bg-[#111827] p-3">
    <div class="space-y-5">
      <!-- Brand -->
      <div class="flex items-center gap-2.5 px-2 pt-1">
        <img
          src={logoImg}
          alt="ClearGuard"
          class="h-7 w-7 rounded-md border border-[#1F2937] object-cover"
        />
        <div>
          <div class="text-sm font-semibold tracking-tight text-[#F8FAFC]">ClearGuard</div>
          <div class="text-[11px] text-[#64748B]">Windows Security</div>
        </div>
      </div>

      <!-- Navigation -->
      <nav class="space-y-1">
        {#each navItems as item}
          {@const Icon = item.icon}
          <button
            onclick={() => (activeTab = item.id)}
            class="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm transition cursor-pointer {activeTab === item.id
              ? 'bg-[#1E293B] font-medium text-[#F8FAFC]'
              : 'text-[#94A3B8] hover:bg-[#1E293B]/50 hover:text-[#F8FAFC]'}"
          >
            <Icon class="h-4 w-4 {activeTab === item.id ? 'text-[#10B981]' : 'text-[#64748B]'}" />
            <span>{item.label}</span>
          </button>
        {/each}
      </nav>
    </div>

    <!-- Footer Status -->
    <div class="border-t border-[#1F2937] pt-3 px-2 space-y-1">
      <div class="flex items-center justify-between text-[11px]">
        <span class="text-[#64748B]">Privilege</span>
        <span class="mono {isAdmin ? 'text-[#10B981]' : 'text-[#94A3B8]'}">
          {isAdmin ? 'Administrator' : 'Standard User'}
        </span>
      </div>
      <div class="flex items-center justify-between text-[11px]">
        <span class="text-[#64748B]">Version</span>
        <span class="mono text-[#64748B]">v0.6.0</span>
      </div>
    </div>
  </aside>

  <!-- Main Workspace (keep views mounted so running scans/cleaners never reset on tab switch) -->
  <main class="flex-1 overflow-y-auto p-6">
    <div class="mx-auto max-w-5xl">
      <div class:hidden={activeTab !== 'overview'}>
        <OverviewView onNavigate={(tab) => (activeTab = tab)} />
      </div>
      <div class:hidden={activeTab !== 'scanner'}>
        <ScannerView />
      </div>
      <div class:hidden={activeTab !== 'monitor'}>
        <MonitorView />
      </div>
      <div class:hidden={activeTab !== 'firewall'}>
        <FirewallView />
      </div>
      <div class:hidden={activeTab !== 'cleaner'}>
        <CleanerView />
      </div>
      <div class:hidden={activeTab !== 'browser'}>
        <BrowserShieldView />
      </div>
      <div class:hidden={activeTab !== 'usb'}>
        <UsbPrivacyView />
      </div>
      <div class:hidden={activeTab !== 'optimizer'}>
        <OptimizerView />
      </div>
      <div class:hidden={activeTab !== 'history'}>
        <HistoryView />
      </div>
      <div class:hidden={activeTab !== 'settings'}>
        <ShieldSettingsView {isAdmin} />
      </div>
      <div class:hidden={activeTab !== 'about'}>
        <AboutView />
      </div>
    </div>
  </main>
</div>
