<script lang="ts">
  import { onMount } from 'svelte';
  import { Search, Trash2, FolderSearch } from 'lucide-svelte';
  import { formatBytes, ipc, isTauriRuntime } from '../lib/ipc';
  import type { CleanPreview, CleanResult, LargeFileItem } from '../lib/types';

  const CATEGORIES = [
    { id: 'user_temp', label: 'User Temporary Files (%TEMP%)' },
    { id: 'windows_temp', label: 'Windows Temporary Files (C:\\Windows\\Temp)' },
    { id: 'browser_cache', label: 'Browser Cache (Chrome / Edge)' },
    { id: 'crash_dumps', label: 'Application Crash Dumps' },
    { id: 'thumbnail_cache', label: 'Windows Thumbnail Cache' },
    { id: 'windows_update', label: 'Windows Update Download Cache' },
    { id: 'dev_caches', label: 'Developer Package Caches (npm / pip)' },
    { id: 'recycle_bin', label: 'Windows Recycle Bin' },
  ];

  let selected = $state<string[]>(['user_temp', 'browser_cache', 'crash_dumps', 'thumbnail_cache']);
  let autoClean = $state(false);
  let preview = $state<CleanPreview | null>(null);
  let cleanResult = $state<CleanResult | null>(null);
  let analyzing = $state(false);
  let cleaning = $state(false);

  let largeRoot = $state('C:\\Users');
  let minSizeMb = $state(500);
  let largeFiles = $state<LargeFileItem[]>([]);
  let searchingLarge = $state(false);
  let pendingDeletePath = $state<string | null>(null);
  let error = $state<string | null>(null);

  function toggleCategory(id: string) {
    if (selected.includes(id)) {
      selected = selected.filter((c) => c !== id);
    } else {
      selected = [...selected, id];
    }
    preview = null;
    cleanResult = null;
  }

  async function runDryRun() {
    error = null;
    cleanResult = null;
    if (selected.length === 0) {
      error = 'Select at least one category to analyze.';
      return;
    }
    if (!isTauriRuntime()) {
      preview = {
        categories: selected.map((c) => ({ category: c, label: c, file_count: 0, total_bytes: 0 })),
        total_files: 0,
        total_bytes: 0,
      };
      return;
    }
    analyzing = true;
    try {
      preview = await ipc.analyzeJunk(selected);
    } catch (e) {
      error = String(e);
    } finally {
      analyzing = false;
    }
  }

  async function runClean() {
    if (!isTauriRuntime() || !preview) return;
    cleaning = true;
    error = null;
    try {
      cleanResult = await ipc.executeClean(selected);
      preview = null;
    } catch (e) {
      error = String(e);
    } finally {
      cleaning = false;
    }
  }

  async function scanLargeFiles() {
    if (!isTauriRuntime()) return;
    searchingLarge = true;
    error = null;
    try {
      largeFiles = await ipc.findLargeFiles(largeRoot.trim(), minSizeMb);
    } catch (e) {
      error = String(e);
    } finally {
      searchingLarge = false;
    }
  }

  async function removeLargeFile(filePath: string) {
    if (!isTauriRuntime()) return;
    error = null;
    try {
      await ipc.deleteLargeFile(filePath);
      largeFiles = largeFiles.filter((f) => f.path !== filePath);
      pendingDeletePath = null;
    } catch (e) {
      error = String(e);
    }
  }

  async function toggleAutoClean(val: boolean) {
    autoClean = val;
    if (isTauriRuntime()) {
      try {
        await ipc.setAutoClean(val);
      } catch (e) {
        error = String(e);
      }
    }
  }

  onMount(async () => {
    if (isTauriRuntime()) {
      try {
        autoClean = await ipc.getAutoClean();
      } catch {
        // ignore
      }
    }
  });
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-lg font-semibold text-[#F8FAFC]">Storage Analyzer & Safe Junk Cleaner</h1>
      <p class="text-sm text-[#94A3B8]">Disk Cleanup categories with mandatory Dry-Run preview. System directories and .git folders are protected.</p>
    </div>

    <label class="flex items-center gap-2 rounded-md border border-[#1F2937] bg-[#111827] px-3 py-2 text-xs text-[#F8FAFC] cursor-pointer">
      <input
        type="checkbox"
        checked={autoClean}
        onchange={(e) => toggleAutoClean(e.currentTarget.checked)}
        class="h-4 w-4 accent-[#10B981]"
      />
      Auto-Clean Weekly (Temp & Cache)
    </label>
  </div>

  {#if error}
    <div class="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-sm text-[#FCA5A5]">
      {error}
    </div>
  {/if}

  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-4">
    <div class="grid grid-cols-1 gap-2.5 md:grid-cols-2">
      {#each CATEGORIES as cat}
        <label class="flex items-center gap-3 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 cursor-pointer">
          <input
            type="checkbox"
            checked={selected.includes(cat.id)}
            onchange={() => toggleCategory(cat.id)}
            class="h-4 w-4 accent-[#10B981]"
          />
          <span class="text-sm text-[#F8FAFC]">{cat.label}</span>
        </label>
      {/each}
    </div>

    <div class="flex flex-wrap items-center gap-3">
      <button
        disabled={analyzing || cleaning}
        onclick={runDryRun}
        class="inline-flex items-center gap-2 rounded-md border border-[#1F2937] bg-[#1E293B] px-4 py-2 text-sm font-medium text-[#F8FAFC] hover:border-[#10B981] disabled:opacity-50 cursor-pointer"
      >
        <Search class="h-4 w-4" />
        {analyzing ? 'Analyzing...' : 'Analyze (Dry-Run)'}
      </button>

      {#if preview}
        <button
          disabled={cleaning || preview.total_files === 0}
          onclick={runClean}
          class="inline-flex items-center gap-2 rounded-md bg-[#10B981] px-4 py-2 text-sm font-medium text-[#0B0F19] hover:bg-[#059669] disabled:opacity-50 cursor-pointer"
        >
          <Trash2 class="h-4 w-4" />
          {cleaning ? 'Cleaning...' : `Clean Now (${formatBytes(preview.total_bytes)})`}
        </button>
      {/if}
    </div>

    {#if preview}
      <div class="rounded-md border border-[#1F2937] bg-[#0B0F19] p-3 space-y-2">
        <div class="flex items-center justify-between text-sm font-medium text-[#F8FAFC]">
          <span>Dry-Run Preview</span>
          <span class="mono text-[#10B981]">{preview.total_files} files · {formatBytes(preview.total_bytes)}</span>
        </div>
        <div class="divide-y divide-[#1F2937] text-xs">
          {#each preview.categories as cat}
            <div class="flex items-center justify-between py-1.5 text-[#94A3B8]">
              <span>{cat.label}</span>
              <span class="mono">{cat.file_count} files ({formatBytes(cat.total_bytes)})</span>
            </div>
          {/each}
        </div>
      </div>
    {/if}

    {#if cleanResult}
      <div class="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-4 py-3 text-sm text-[#A7F3D0]">
        Reclaimed <span class="mono font-semibold">{formatBytes(cleanResult.bytes_reclaimed)}</span> ({cleanResult.files_deleted} files deleted, {cleanResult.skipped_locked} in-use files skipped).
      </div>
    {/if}
  </div>

  <!-- Large File Finder -->
  <div class="rounded-lg border border-[#1F2937] bg-[#111827] p-4 space-y-3">
    <div class="flex items-center gap-2 text-sm font-semibold text-[#F8FAFC]">
      <FolderSearch class="h-4 w-4 text-[#94A3B8]" />
      Large File Finder
    </div>
    <div class="flex flex-wrap gap-2">
      <input
        type="text"
        bind:value={largeRoot}
        placeholder="Root folder path"
        class="mono flex-1 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 text-xs text-[#F8FAFC] focus:border-[#10B981] focus:outline-none"
      />
      <input
        type="number"
        bind:value={minSizeMb}
        min="50"
        class="mono w-28 rounded-md border border-[#1F2937] bg-[#0B0F19] px-3 py-1.5 text-xs text-[#F8FAFC] focus:border-[#10B981] focus:outline-none"
      />
      <button
        disabled={searchingLarge}
        onclick={scanLargeFiles}
        class="rounded-md border border-[#1F2937] bg-[#1E293B] px-3.5 py-1.5 text-xs font-medium text-[#F8FAFC] hover:border-[#10B981] cursor-pointer"
      >
        {searchingLarge ? 'Searching...' : `Find > ${minSizeMb} MB`}
      </button>
    </div>

    {#if largeFiles.length > 0}
      <div class="max-h-56 overflow-y-auto rounded border border-[#1F2937] bg-[#0B0F19] divide-y divide-[#1F2937]">
        {#each largeFiles as lf}
          <div class="flex items-center justify-between gap-4 px-3 py-2 text-xs">
            <span class="mono min-w-0 flex-1 truncate text-[#94A3B8]" title={lf.path}>{lf.path}</span>
            <span class="mono shrink-0 text-[#F8FAFC]">{formatBytes(lf.size_bytes)}</span>
            {#if pendingDeletePath === lf.path}
              <div class="flex shrink-0 items-center gap-1.5">
                <button
                  onclick={() => removeLargeFile(lf.path)}
                  class="rounded bg-[#EF4444] px-2 py-1 text-[11px] font-medium text-white hover:bg-[#DC2626] cursor-pointer"
                >
                  Confirm
                </button>
                <button
                  onclick={() => (pendingDeletePath = null)}
                  class="rounded border border-[#1F2937] px-2 py-1 text-[11px] text-[#94A3B8] cursor-pointer"
                >
                  Cancel
                </button>
              </div>
            {:else}
              <button
                onclick={() => (pendingDeletePath = lf.path)}
                class="inline-flex shrink-0 items-center gap-1 rounded border border-[#EF4444]/30 bg-[#EF4444]/10 px-2 py-1 text-[11px] text-[#F87171] hover:bg-[#EF4444]/20 cursor-pointer"
              >
                <Trash2 class="h-3 w-3" />
                Delete
              </button>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>
