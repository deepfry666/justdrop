//! Real Windows UMDF 2 `regproxy` transport & SetupAPI enumerator (`#[cfg(windows)]`),
//! with Win32 AWE physical DMA slab fallback for UMDF 2.x devices (2 MiB `NONPAGED_LARGE`
//! blocks on Windows 11 / Server 2022+, with automatic 4 KiB contiguous-run AWE fallback
//! on Windows 10 1803+ and fragmented `< 4 GiB` 32-bit DMA hosts).
//!
//! Discovers PCIe Wi-Fi adapters bound to `driver/regproxy` via
//! `GUID_DEVINTERFACE_JUSTDROP_REGPROXY` (`{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}`),
//! communicates over buffered `DeviceIoControl` IOCTLs (`0x8000_E000`..=`0x8000_E020`),
//! and backs `alloc_dma` / `free_dma` / `read_dma` / `write_dma` with a documented
//! Win32 AWE slab (`AllocateUserPhysicalPages2` on Windows 11+, or `AllocateUserPhysicalPages`
//! 4 KiB contiguous-run fallback on Windows 10, mapped via `VirtualAlloc2` +
//! `MapUserPhysicalPages`) whenever the UMDF 2 driver reports `(flags & REGPROXY_FLAG_DMA_CAPABLE) == 0`.
//!
//! Teardown safety: `Drop` and `reset_dma` ALWAYS execute `IOCTL_REGPROXY_RESET_DMA`
//! (and `CloseHandle` / UMDF `EvtFileCleanup` on `Drop`) **before** zeroing (`write_volatile`),
//! unmapping, and freeing AWE physical pages so hardware DMA is guaranteed halted first.

/// Cross-platform physical slab sub-allocator used by the Windows AWE DMA backend
/// and exercised directly by unit tests on all platforms.
#[cfg(any(windows, test))]
mod awe_slab {
    use crate::abi::{
        REGPROXY_DEFAULT_DMA_ALIGNMENT, REGPROXY_MAX_DMA_ALIGNMENT, REGPROXY_MAX_DMA_BUFFERS,
        REGPROXY_MAX_DMA_SIZE,
    };
    use crate::error::{PcieRadioError, Result};
    use crate::regproxy::DmaAllocation;
    use std::sync::atomic::{Ordering, fence};

    const AWE_HANDLE_TABLE_LEN: usize = REGPROXY_MAX_DMA_BUFFERS + 1;
    const _: () = assert!(AWE_HANDLE_TABLE_LEN == 65);

    /// Standard x86_64/ARM64 Windows base page size (4 KiB).
    pub const AWE_PAGE_BYTES: usize = 4096;

    /// Large-page physical block size returned by `MEM_EXTENDED_PARAMETER_NONPAGED_LARGE` (2 MiB).
    pub const AWE_LARGE_BLOCK_BYTES: usize = 2 * 1024 * 1024;

    /// Number of 4 KiB base pages per 2 MiB large block (`512`).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub const AWE_PAGES_PER_LARGE_BLOCK: usize = AWE_LARGE_BLOCK_BYTES / AWE_PAGE_BYTES;

    /// 4 GiB physical address threshold preferred for RTL8852CE TX payload WD buffers.
    pub const AWE_LIMIT_4GIB: u64 = 1u64 << 32;

    /// 64 GiB physical address ceiling (RTL8852CE 36-bit ring/RX/FWDL bus address reach).
    pub const AWE_LIMIT_64GIB: u64 = 1u64 << 36;

    /// 1 TiB physical address ceiling (40-bit PCIe descriptor address limit).
    pub const AWE_LIMIT_1TIB: u64 = 1u64 << 40;

    /// Initial 2 MiB block count requested on first DMA allocation (4 MiB covers all 4 RTL8852CE rings).
    pub const AWE_INITIAL_BLOCKS: usize = 2;

    /// Maximum number of mapped AWE blocks held simultaneously by one transport.
    ///
    /// Allows up to 128 variable-size blocks (e.g., 4 KiB..2 MiB runs on Windows 10) while
    /// [`AWE_MAX_SLAB_BYTES`] caps total locked physical memory at 16 MiB.
    pub const AWE_MAX_SLAB_BLOCKS: usize = 128;

    /// Maximum total locked physical DMA slab memory per transport (16 MiB).
    pub const AWE_MAX_SLAB_BYTES: usize = 8 * AWE_LARGE_BLOCK_BYTES;

    /// Transient probe batch size used to discover `< 4 GiB` 2 MiB physical blocks (512 MiB).
    /// Unselected probe blocks are returned immediately via `FreeUserPhysicalPages`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub const AWE_PROBE_BATCH_BLOCKS: usize = 256;

    /// One locked, physically contiguous AWE block (2 MiB large block on Windows 11+ or a
    /// contiguous `N * 4 KiB` run on Windows 10) mapped into process virtual memory.
    pub struct AweMappedBlock {
        /// Starting 4 KiB physical page frame number (`phys_base = (pfn as u64) << 12`).
        pub pfn: usize,
        /// Exact PFN array to pass to `FreeUserPhysicalPages` on release (`[pfn]` for a 2 MiB
        /// `NONPAGED_LARGE` block, or all `N` contiguous 4 KiB PFNs for a Windows 10 fallback run).
        #[cfg_attr(not(windows), allow(dead_code))]
        pub pfns: Vec<usize>,
        /// Physical bus base address of this block (`(pfn as u64) << 12`).
        pub phys_base: u64,
        /// Virtual base pointer of the mapped view.
        pub va_ptr: *mut u8,
        /// Byte length of the physically contiguous block (`AWE_PAGE_BYTES..=AWE_LARGE_BLOCK_BYTES`).
        pub len: usize,
        /// Entry count passed to `MapUserPhysicalPages` (`1` for large-page view, or `N` 4 KiB pages).
        #[cfg_attr(not(windows), allow(dead_code))]
        pub mapped_entries: usize,
        /// Next bump-allocation offset within this block (reset to `0` when `live_allocs == 0`).
        pub next_offset: usize,
        /// Active sub-allocations residing inside this block.
        pub live_allocs: usize,
    }

    // SAFETY: `va_ptr` refers to process-global mapped memory exclusively owned by `AweSlabPool`
    // and accessed only under its owning `Mutex`.
    unsafe impl Send for AweMappedBlock {}

    impl AweMappedBlock {
        /// Returns `true` when the entire block lies strictly below 4 GiB.
        pub fn is_below_4gib(&self) -> bool {
            self.phys_base
                .checked_add(self.len as u64)
                .is_some_and(|end| end <= AWE_LIMIT_4GIB)
        }
    }

    /// Low-level physical block allocator/releaser abstracted for cross-platform unit testing.
    pub trait AweBlockBackend: Send {
        /// Allocates and maps physically contiguous blocks covering at least `needed` blocks of
        /// size `>= min_block_bytes`, preferring `< 4 GiB` physical addresses first.
        fn allocate_blocks(
            &mut self,
            needed: usize,
            min_block_bytes: usize,
        ) -> Result<Vec<AweMappedBlock>>;

        /// Unmaps and returns a previously allocated block to the OS.
        /// Caller has already zeroed the mapped bytes with volatile writes.
        fn release_block(&mut self, block: AweMappedBlock);
    }

    #[derive(Debug, Clone, Copy)]
    struct SlabAlloc {
        block_idx: usize,
        offset: usize,
        size: u32,
    }

    /// Selects up to `needed` 2 MiB PFNs from `candidates`, strictly preferring:
    /// 1. Blocks completely below 4 GiB (required for RTL8852CE TX payload WD entries),
    /// 2. Blocks completely below 64 GiB (36-bit RTL8852CE ring/RX/FWDL DMA),
    /// 3. Blocks completely below 1 TiB (40-bit descriptor fallback).
    ///
    /// Within each tier, PFNs are sorted ascending by physical address.
    ///
    /// Returns `(kept_pfns, excess_pfns)` so the caller can immediately free `excess_pfns`.
    pub fn choose_awe_pfns(candidates: &[usize], needed: usize) -> (Vec<usize>, Vec<usize>) {
        let mut below_4g = Vec::new();
        let mut below_64g = Vec::new();
        let mut below_1t = Vec::new();
        let mut rejected = Vec::new();

        for &pfn in candidates {
            let phys_start = (pfn as u64).checked_mul(AWE_PAGE_BYTES as u64);
            let phys_end = phys_start.and_then(|s| s.checked_add(AWE_LARGE_BLOCK_BYTES as u64));
            match phys_end {
                Some(end) if end <= AWE_LIMIT_4GIB => below_4g.push(pfn),
                Some(end) if end <= AWE_LIMIT_64GIB => below_64g.push(pfn),
                Some(end) if end <= AWE_LIMIT_1TIB => below_1t.push(pfn),
                _ => rejected.push(pfn),
            }
        }

        below_4g.sort_unstable();
        below_64g.sort_unstable();
        below_1t.sort_unstable();

        let mut kept = Vec::with_capacity(needed.min(candidates.len()));
        let mut excess = rejected;

        for tier in [below_4g, below_64g, below_1t] {
            for pfn in tier {
                if kept.len() < needed {
                    kept.push(pfn);
                } else {
                    excess.push(pfn);
                }
            }
        }

        (kept, excess)
    }

    /// Groups raw 4 KiB PFNs returned by Windows 10 `AllocateUserPhysicalPages` into physically
    /// contiguous runs, strictly respecting `below_4gib_only` (required for 32-bit PCIe DMA such
    /// as RTL8821AE) or `< 1 TiB` otherwise.
    ///
    /// Runs are capped at `max_run_pages` (e.g., `512` = 2 MiB), prioritized by `< 4 GiB` tier
    /// first, then largest run length descending, then lowest physical address ascending, and
    /// kept until either `max_runs` runs or `target_total_pages` pages have been accumulated.
    ///
    /// Every input PFN appears in either one returned run or `excess_pfns` so callers never leak
    /// locked physical pages.
    pub fn select_contiguous_4k_runs(
        candidates: &[usize],
        max_runs: usize,
        min_run_pages: usize,
        max_run_pages: usize,
        target_total_pages: usize,
        below_4gib_only: bool,
    ) -> (Vec<Vec<usize>>, Vec<usize>) {
        if candidates.is_empty() || max_runs == 0 || max_run_pages == 0 {
            return (Vec::new(), candidates.to_vec());
        }

        let min_pages = min_run_pages.max(1);
        let max_pages = max_run_pages.max(min_pages);
        let limit_bytes = if below_4gib_only {
            AWE_LIMIT_4GIB
        } else {
            AWE_LIMIT_1TIB
        };
        let max_valid_pfn = (limit_bytes / AWE_PAGE_BYTES as u64) as usize;

        let mut eligible = Vec::with_capacity(candidates.len());
        let mut excess = Vec::new();
        for &pfn in candidates {
            if pfn < max_valid_pfn {
                eligible.push(pfn);
            } else {
                excess.push(pfn);
            }
        }
        eligible.sort_unstable();

        // Split sorted PFNs into maximal strictly-increasing contiguous runs (duplicates go to excess).
        let mut runs: Vec<Vec<usize>> = Vec::new();
        let mut current: Vec<usize> = Vec::new();
        for pfn in eligible {
            if let Some(&prev) = current.last() {
                if pfn == prev {
                    excess.push(pfn);
                    continue;
                }
                if pfn == prev + 1 && current.len() < max_pages {
                    current.push(pfn);
                    continue;
                }
                runs.push(std::mem::take(&mut current));
            }
            current.push(pfn);
        }
        if !current.is_empty() {
            runs.push(current);
        }

        let pfn_4gib = (AWE_LIMIT_4GIB / AWE_PAGE_BYTES as u64) as usize;
        let mut qualifying = Vec::new();
        for run in runs {
            if run.len() >= min_pages {
                qualifying.push(run);
            } else {
                excess.extend(run);
            }
        }

        // Order runs: < 4 GiB first, then longest contiguous run first, then lowest physical base.
        qualifying.sort_by(|a, b| {
            let a_low = a.last().is_some_and(|&last| last < pfn_4gib);
            let b_low = b.last().is_some_and(|&last| last < pfn_4gib);
            b_low
                .cmp(&a_low)
                .then_with(|| b.len().cmp(&a.len()))
                .then_with(|| a[0].cmp(&b[0]))
        });

        let mut kept = Vec::new();
        let mut total_pages = 0usize;
        for run in qualifying {
            let need_more = kept.len() < max_runs
                && (target_total_pages == 0 || total_pages < target_total_pages);
            if need_more {
                total_pages += run.len();
                kept.push(run);
            } else {
                excess.extend(run);
            }
        }

        (kept, excess)
    }

    /// u64-strided volatile zeroing of `[ptr..ptr + len)` for DMA teardown sanitization.
    ///
    /// # Safety
    /// `[ptr..ptr + len)` must be valid for writes and exclusively accessible for the duration.
    pub unsafe fn zero_volatile(ptr: *mut u8, len: usize) {
        let mut i = 0usize;
        let head = ptr.align_offset(std::mem::align_of::<u64>()).min(len);
        while i < head {
            // SAFETY: `i < len` is within the mapped AWE block.
            unsafe { std::ptr::write_volatile(ptr.add(i), 0u8) };
            i += 1;
        }
        let qwords = (len - i) / std::mem::size_of::<u64>();
        // SAFETY: `ptr.add(i)` is 8-byte aligned and covers `qwords * 8` bytes within `len`.
        let qptr = unsafe { ptr.add(i).cast::<u64>() };
        for q in 0..qwords {
            unsafe { std::ptr::write_volatile(qptr.add(q), 0u64) };
        }
        i += qwords * std::mem::size_of::<u64>();
        while i < len {
            unsafe { std::ptr::write_volatile(ptr.add(i), 0u8) };
            i += 1;
        }
        fence(Ordering::SeqCst);
    }

    /// Copies `src` into cache-coherent WB AWE DMA memory `[dst..dst + src.len())` with a Release fence.
    ///
    /// # Safety
    /// `[dst..dst + src.len())` must be valid for writes within a mapped AWE block and non-overlapping with `src`.
    unsafe fn write_dma_slice(dst: *mut u8, src: &[u8]) {
        // SAFETY: Caller guarantees non-overlapping, in-bounds AWE allocation under `awe_slab` lock.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
        fence(Ordering::Release);
    }

    /// Copies cache-coherent WB AWE DMA memory `[src..src + dst.len())` into `dst` with an Acquire fence.
    ///
    /// # Safety
    /// `[src..src + dst.len())` must be valid for reads within a mapped AWE block and non-overlapping with `dst`.
    unsafe fn read_dma_slice(src: *const u8, dst: &mut [u8]) {
        fence(Ordering::Acquire);
        // SAFETY: Caller guarantees non-overlapping, in-bounds AWE allocation under `awe_slab` lock.
        unsafe { std::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
    }

    fn align_up(value: usize, align: usize) -> Option<usize> {
        debug_assert!(align.is_power_of_two());
        let mask = align - 1;
        value.checked_add(mask).map(|v| v & !mask)
    }

    /// Slab pool carving physically contiguous, aligned DMA buffers out of 2 MiB AWE blocks.
    ///
    /// No allocation ever straddles a 2 MiB block boundary, and `< 4 GiB` blocks are ordered
    /// first so RTL8852CE TX rings and TX payload buffers land below 4 GiB whenever available.
    pub struct AweSlabPool<B: AweBlockBackend> {
        backend: B,
        blocks: Vec<AweMappedBlock>,
        allocs: [Option<SlabAlloc>; AWE_HANDLE_TABLE_LEN],
        active_allocs: usize,
        next_handle: usize,
        strict_below_4gib: bool,
    }

    impl<B: AweBlockBackend> AweSlabPool<B> {
        pub fn new(backend: B) -> Self {
            Self {
                backend,
                blocks: Vec::new(),
                allocs: [None; AWE_HANDLE_TABLE_LEN],
                active_allocs: 0,
                next_handle: 1,
                strict_below_4gib: false,
            }
        }

        /// Creates a slab pool enforcing strict `< 4 GiB` physical addresses for 32-bit DMA
        /// PCIe controllers such as Realtek RTL8821AE (`10EC:8821`).
        pub fn new_strict_32bit(backend: B) -> Self {
            let mut pool = Self::new(backend);
            pool.strict_below_4gib = true;
            pool
        }

        fn total_slab_bytes(&self) -> usize {
            self.blocks.iter().map(|b| b.len).sum()
        }

        fn ensure_initial_blocks(&mut self, min_block_bytes: usize) -> Result<()> {
            if !self.blocks.is_empty() {
                return Ok(());
            }
            let mut initial = self
                .backend
                .allocate_blocks(AWE_INITIAL_BLOCKS, min_block_bytes)?;
            if initial.is_empty() {
                return Err(PcieRadioError::Dma(
                    "AWE backend returned zero physical blocks".to_string(),
                ));
            }
            initial.sort_by_key(|b| (!b.is_below_4gib(), std::cmp::Reverse(b.len), b.phys_base));
            if self.strict_below_4gib {
                let mut kept = Vec::new();
                for block in initial {
                    if block.is_below_4gib() {
                        kept.push(block);
                    } else {
                        // SAFETY: Newly allocated block has exclusive access.
                        unsafe { zero_volatile(block.va_ptr, block.len) };
                        self.backend.release_block(block);
                    }
                }
                if kept.is_empty() {
                    return Err(PcieRadioError::Dma(
                        "32-bit DMA requires < 4 GiB physical memory, but Win32 AWE returned no blocks below 4 GiB"
                            .to_string(),
                    ));
                }
                let total_bytes: usize = kept.iter().map(|b| b.len).sum();
                tracing::info!(
                    below_4gib_blocks = kept.len(),
                    total_bytes,
                    lowest_phys = format_args!("{:#x}", kept[0].phys_base),
                    "Win32 AWE strict 32-bit (< 4 GiB) DMA slab initialized"
                );
                self.blocks.extend(kept);
                return Ok(());
            }
            let low_count = initial.iter().filter(|b| b.is_below_4gib()).count();
            if low_count == 0 {
                tracing::warn!(
                    blocks = initial.len(),
                    lowest_phys = format_args!("{:#x}", initial[0].phys_base),
                    "Win32 AWE allocated blocks but none below 4 GiB; RTL8852CE TX payload buffers prefer <4 GiB"
                );
            } else {
                tracing::info!(
                    blocks = initial.len(),
                    below_4gib = low_count,
                    lowest_phys = format_args!("{:#x}", initial[0].phys_base),
                    "Win32 AWE DMA slab initialized"
                );
            }
            self.blocks.extend(initial);
            Ok(())
        }

        fn allocate_handle(&mut self) -> Result<u32> {
            for _ in 0..REGPROXY_MAX_DMA_BUFFERS {
                let candidate = self.next_handle;
                self.next_handle = if candidate >= REGPROXY_MAX_DMA_BUFFERS {
                    1
                } else {
                    candidate + 1
                };
                if self.allocs[candidate].is_none() {
                    return Ok(candidate as u32);
                }
            }
            Err(PcieRadioError::Dma(
                "AWE DMA handle space exhausted".to_string(),
            ))
        }

        fn resolve_ptr(&self, handle: u32, offset: u32, len: usize, op: &str) -> Result<*mut u8> {
            if len > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "DMA {op} length {len} exceeds maximum {REGPROXY_MAX_DMA_SIZE}"
                )));
            }
            let idx = handle as usize;
            let alloc = (idx > 0 && idx < AWE_HANDLE_TABLE_LEN)
                .then(|| self.allocs[idx])
                .flatten()
                .ok_or_else(|| {
                    PcieRadioError::Dma(format!("unknown AWE DMA buffer handle {handle}"))
                })?;
            let off = offset as usize;
            let end = off
                .checked_add(len)
                .ok_or_else(|| PcieRadioError::Dma(format!("DMA {op} offset overflow")))?;
            if end > alloc.size as usize {
                return Err(PcieRadioError::Dma(format!(
                    "DMA {op} [{off}..{end}) exceeds buffer length {}",
                    alloc.size
                )));
            }
            let block = &self.blocks[alloc.block_idx];
            // SAFETY: `alloc.offset + off + len <= alloc.offset + alloc.size <= block.len`.
            Ok(unsafe { block.va_ptr.add(alloc.offset + off) })
        }

        pub fn alloc_dma(
            &mut self,
            size: u32,
            alignment: u32,
            flags: u32,
        ) -> Result<DmaAllocation> {
            if size == 0 || (size as usize) > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "invalid DMA allocation size {size} (must be 1..={REGPROXY_MAX_DMA_SIZE})"
                )));
            }
            if (size as usize) > AWE_LARGE_BLOCK_BYTES {
                return Err(PcieRadioError::Dma(format!(
                    "DMA allocation size {size} exceeds contiguous 2 MiB AWE block size ({AWE_LARGE_BLOCK_BYTES})"
                )));
            }
            if alignment != 0
                && (!alignment.is_power_of_two() || alignment > REGPROXY_MAX_DMA_ALIGNMENT)
            {
                return Err(PcieRadioError::Dma(format!(
                    "invalid DMA alignment {alignment} (must be 0 or power-of-two <= {REGPROXY_MAX_DMA_ALIGNMENT})"
                )));
            }
            if self.active_allocs >= REGPROXY_MAX_DMA_BUFFERS {
                return Err(PcieRadioError::Dma(format!(
                    "maximum active DMA buffers reached ({REGPROXY_MAX_DMA_BUFFERS})"
                )));
            }

            let size_usize = size as usize;
            let min_block_bytes = size_usize.div_ceil(AWE_PAGE_BYTES) * AWE_PAGE_BYTES;
            self.ensure_initial_blocks(min_block_bytes)?;

            let eff_align = if alignment == 0 {
                REGPROXY_DEFAULT_DMA_ALIGNMENT as usize
            } else {
                alignment as usize
            };

            // Scan existing blocks in preference order (< 4 GiB first) so TX rings & payload
            // buffers always land in low memory without straddling a physical block boundary.
            let mut chosen: Option<(usize, usize)> = None;
            for (idx, block) in self.blocks.iter().enumerate() {
                if self.strict_below_4gib && !block.is_below_4gib() {
                    continue;
                }
                if let Some(aligned_off) = align_up(block.next_offset, eff_align)
                    && aligned_off
                        .checked_add(size_usize)
                        .is_some_and(|end| end <= block.len)
                {
                    chosen = Some((idx, aligned_off));
                    break;
                }
            }

            let (block_idx, offset) = match chosen {
                Some(pair) => pair,
                None => {
                    if self.blocks.len() >= AWE_MAX_SLAB_BLOCKS
                        || self.total_slab_bytes() >= AWE_MAX_SLAB_BYTES
                    {
                        return Err(PcieRadioError::Dma(format!(
                            "AWE DMA slab exhausted ({} blocks / {} bytes in use)",
                            self.blocks.len(),
                            self.total_slab_bytes()
                        )));
                    }
                    let extra = self.backend.allocate_blocks(1, min_block_bytes)?;
                    let mut picked_idx = None;
                    for new_block in extra {
                        let allowed_4g = !self.strict_below_4gib || new_block.is_below_4gib();
                        let fits_cap = self.blocks.len() < AWE_MAX_SLAB_BLOCKS
                            && self.total_slab_bytes().saturating_add(new_block.len)
                                <= AWE_MAX_SLAB_BYTES;
                        if !allowed_4g || !fits_cap {
                            // SAFETY: Newly allocated block has exclusive access.
                            unsafe { zero_volatile(new_block.va_ptr, new_block.len) };
                            self.backend.release_block(new_block);
                            continue;
                        }
                        let idx = self.blocks.len();
                        let fits_req = size_usize <= new_block.len;
                        self.blocks.push(new_block);
                        if picked_idx.is_none() && fits_req {
                            picked_idx = Some(idx);
                        }
                    }
                    match picked_idx {
                        Some(idx) => (idx, 0usize),
                        None => {
                            return Err(PcieRadioError::Dma(format!(
                                "AWE backend could not grow slab for {size_usize}-byte contiguous DMA allocation"
                            )));
                        }
                    }
                }
            };

            let handle = self.allocate_handle()?;
            let block = &mut self.blocks[block_idx];
            // SAFETY: `[offset..offset + size_usize)` is bounds-checked inside `block.len`.
            unsafe {
                zero_volatile(block.va_ptr.add(offset), size_usize);
            }
            block.next_offset = offset + size_usize;
            block.live_allocs = block.live_allocs.saturating_add(1);
            let device_addr = block.phys_base + offset as u64;

            self.allocs[handle as usize] = Some(SlabAlloc {
                block_idx,
                offset,
                size,
            });
            self.active_allocs += 1;

            Ok(DmaAllocation {
                handle,
                size,
                device_addr,
                flags,
            })
        }

        pub fn free_dma(&mut self, handle: u32) -> Result<()> {
            let idx = handle as usize;
            let alloc = (idx > 0 && idx < AWE_HANDLE_TABLE_LEN)
                .then(|| self.allocs[idx].take())
                .flatten()
                .ok_or_else(|| {
                    PcieRadioError::Dma(format!("unknown AWE DMA buffer handle {handle}"))
                })?;
            self.active_allocs = self.active_allocs.saturating_sub(1);
            let block = &mut self.blocks[alloc.block_idx];
            // SAFETY: `[alloc.offset..alloc.offset + alloc.size)` is a valid subrange of `block`.
            unsafe {
                zero_volatile(block.va_ptr.add(alloc.offset), alloc.size as usize);
            }
            block.live_allocs = block.live_allocs.saturating_sub(1);
            if block.live_allocs == 0 {
                block.next_offset = 0;
            }
            Ok(())
        }

        pub fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let ptr = self.resolve_ptr(handle, offset, buf.len(), "read")?;
            // SAFETY: `resolve_ptr` verified `[ptr..ptr + buf.len())` is in bounds of `block`.
            unsafe { read_dma_slice(ptr, buf) };
            Ok(buf.len())
        }

        pub fn write_dma(&mut self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            let ptr = self.resolve_ptr(handle, offset, data.len(), "write")?;
            // SAFETY: `resolve_ptr` verified `[ptr..ptr + data.len())` is in bounds of `block`.
            unsafe { write_dma_slice(ptr, data) };
            Ok(data.len())
        }

        /// Zeroes all mapped AWE physical memory via volatile writes, then unmaps and returns
        /// every 2 MiB block to the OS. Callers MUST halt hardware DMA before invoking this.
        pub fn zero_and_release_all(&mut self) {
            self.allocs = [None; AWE_HANDLE_TABLE_LEN];
            self.active_allocs = 0;
            let blocks = std::mem::take(&mut self.blocks);
            for block in blocks {
                if !block.va_ptr.is_null() && block.len > 0 {
                    // SAFETY: Hardware DMA has been halted; `[va_ptr..va_ptr + len)` is still mapped.
                    unsafe {
                        zero_volatile(block.va_ptr, block.len);
                    }
                }
                self.backend.release_block(block);
            }
        }

        #[cfg(test)]
        pub fn block_count(&self) -> usize {
            self.blocks.len()
        }

        #[cfg(test)]
        pub fn active_alloc_count(&self) -> usize {
            self.active_allocs
        }
    }

    impl<B: AweBlockBackend> Drop for AweSlabPool<B> {
        fn drop(&mut self) {
            self.zero_and_release_all();
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::awe_slab::{
        AWE_LARGE_BLOCK_BYTES, AWE_LIMIT_4GIB, AWE_PAGE_BYTES, AWE_PAGES_PER_LARGE_BLOCK,
        AWE_PROBE_BATCH_BLOCKS, AweBlockBackend, AweMappedBlock, AweSlabPool, choose_awe_pfns,
        select_contiguous_4k_runs, zero_volatile,
    };
    use crate::abi::{
        GUID_DEVINTERFACE_JUSTDROP_REGPROXY, IOCTL_REGPROXY_ALLOC_DMA, IOCTL_REGPROXY_BATCH_REG,
        IOCTL_REGPROXY_FREE_DMA, IOCTL_REGPROXY_GET_DEVICE_INFO, IOCTL_REGPROXY_READ_DMA,
        IOCTL_REGPROXY_READ_REG, IOCTL_REGPROXY_RESET_DMA, IOCTL_REGPROXY_WAIT_IRQ,
        IOCTL_REGPROXY_WRITE_DMA, IOCTL_REGPROXY_WRITE_REG, REGPROXY_ABI_VERSION,
        REGPROXY_BATCH_OP_DELAY_US, REGPROXY_FLAG_BATCH_IOCTL, REGPROXY_FLAG_DMA_CAPABLE,
        REGPROXY_MAX_BATCH_OPS, REGPROXY_MAX_BATCH_TOTAL_DELAY_US, REGPROXY_MAX_DMA_ALIGNMENT,
        REGPROXY_MAX_DMA_SIZE, REGPROXY_MAX_WAIT_IRQ_MS, RegProxyBatchOp, RegProxyDeviceInfo,
        RegProxyDmaAllocReq, RegProxyDmaAllocResp, RegProxyDmaFreeReq, RegProxyDmaIoHeader,
        RegProxyRegAccess, RegProxyWaitIrqReq, RegProxyWaitIrqResp,
    };
    use crate::device::{PcieDeviceInfo, parse_pci_ven_dev_from_path};
    use crate::error::{PcieRadioError, Result};
    use crate::regproxy::{
        DmaAllocation, IrqStatus, RegProxyEnumerator, RegProxyTransport, execute_batch_fallback,
        validate_bar_access, validate_batch_ops,
    };
    use std::ffi::{OsStr, c_void};
    use std::mem::{offset_of, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Mutex;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_DEVICE_NOT_CONNECTED, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER,
        ERROR_IO_PENDING, ERROR_NO_MORE_ITEMS, ERROR_NO_SUCH_DEVICE, ERROR_NOT_ALL_ASSIGNED,
        ERROR_NOT_READY, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LUID, WIN32_ERROR,
    };
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{
        FreeUserPhysicalPages, MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER,
        MEM_EXTENDED_PARAMETER_0, MEM_EXTENDED_PARAMETER_1, MEM_LARGE_PAGES, MEM_RELEASE,
        MEM_RESERVE, MemExtendedParameterAddressRequirements, MemExtendedParameterAttributeFlags,
        PAGE_READWRITE, VirtualFree,
    };
    use windows::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken};
    use windows::core::{PCWSTR, s, w};

    /// Win32 AWE reservation flag (`MEM_PHYSICAL`, missing from `windows 0.62` enum constants).
    const MEM_PHYSICAL_FLAG: u32 = 0x0040_0000;

    /// Win32 `MEM_EXTENDED_PARAMETER` attribute flag requesting 2 MiB non-paged large blocks.
    const MEM_EXTENDED_PARAMETER_NONPAGED_LARGE: u64 = 0x0000_0008;

    type AllocateUserPhysicalPages2Fn = unsafe extern "system" fn(
        object_handle: HANDLE,
        number_of_pages: *mut usize,
        page_array: *mut usize,
        extended_parameters: *mut MEM_EXTENDED_PARAMETER,
        extended_parameter_count: u32,
    ) -> i32;

    type AllocateUserPhysicalPagesFn = unsafe extern "system" fn(
        hprocess: HANDLE,
        number_of_pages: *mut usize,
        page_array: *mut usize,
    ) -> i32;

    type VirtualAlloc2Fn = unsafe extern "system" fn(
        process: HANDLE,
        base_address: *const c_void,
        size: usize,
        allocation_type: u32,
        page_protection: u32,
        extended_parameters: *mut MEM_EXTENDED_PARAMETER,
        parameter_count: u32,
    ) -> *mut c_void;

    // Raw `kernel32!MapUserPhysicalPages` binding: the `windows 0.62` safe wrapper passes
    // `numberofpages = 0` when `pagearray` is `None`, which fails to unmap pages. Passing the
    // exact `mapped_entries` count with `page_array = null()` properly unmaps the AWE window.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MapUserPhysicalPages(
            virtual_address: *const c_void,
            number_of_pages: usize,
            page_array: *const usize,
        ) -> i32;
    }

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Closing our owned Win32 kernel handle (event or process token).
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Enables `SeLockMemoryPrivilege` on the current process token (required for AWE physical
    /// page allocation; granted automatically to `LocalSystem` under `JustDropService`).
    fn enable_lock_memory_privilege() -> Result<()> {
        let mut token = HANDLE::default();
        // SAFETY: Opening current process token with adjust/query access.
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        }
        .map_err(|e| PcieRadioError::Dma(format!("OpenProcessToken failed: {e}")))?;
        let _token_guard = HandleGuard(token);

        let mut luid = LUID::default();
        // SAFETY: Looking up the documented `SeLockMemoryPrivilege` LUID.
        unsafe { LookupPrivilegeValueW(PCWSTR::null(), w!("SeLockMemoryPrivilege"), &mut luid) }
            .map_err(|e| {
                PcieRadioError::Dma(format!(
                    "LookupPrivilegeValueW(SeLockMemoryPrivilege) failed: {e}"
                ))
            })?;

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        // SAFETY: `token` is valid and `tp` is a well-formed 1-entry `TOKEN_PRIVILEGES`.
        unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) }
            .map_err(|e| PcieRadioError::Dma(format!("AdjustTokenPrivileges failed: {e}")))?;

        // CRITICAL: `AdjustTokenPrivileges` returns TRUE even when the privilege was not held,
        // setting LastError to `ERROR_NOT_ALL_ASSIGNED` (1300).
        // SAFETY: Immediately inspects Win32 last-error from `AdjustTokenPrivileges`.
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_NOT_ALL_ASSIGNED {
            return Err(PcieRadioError::Dma(
                "SeLockMemoryPrivilege ('Lock pages in memory') is not held by this process; \
                 run under LocalSystem (JustDropService) or grant SeLockMemoryPrivilege to the elevated account"
                    .to_string(),
            ));
        }
        if last_err != ERROR_SUCCESS {
            return Err(PcieRadioError::Dma(format!(
                "AdjustTokenPrivileges(SeLockMemoryPrivilege) reported Win32 error {}",
                last_err.0
            )));
        }

        Ok(())
    }

    /// Win32 AWE physical block backend (`kernelbase.dll` + `kernel32.dll`).
    ///
    /// Uses `AllocateUserPhysicalPages2(NONPAGED_LARGE)` on Windows 11 / Server 2022+ for 2 MiB
    /// contiguous blocks, and automatically falls back to Windows 10's standard 4 KiB
    /// `AllocateUserPhysicalPages` contiguous-run selector whenever `AllocateUserPhysicalPages2`
    /// is absent or cannot satisfy a strict `< 4 GiB` 32-bit DMA request.
    struct WinAweBackend {
        alloc_pages2: Option<AllocateUserPhysicalPages2Fn>,
        alloc_pages_4k: Option<AllocateUserPhysicalPagesFn>,
        virtual_alloc2: VirtualAlloc2Fn,
        strict_below_4gib: bool,
    }

    // SAFETY: Function pointers into `kernelbase.dll`/`kernel32.dll` are immutable process-wide addresses.
    unsafe impl Send for WinAweBackend {}

    impl WinAweBackend {
        fn new(strict_below_4gib: bool) -> Result<Self> {
            enable_lock_memory_privilege()?;

            // Dynamically resolve `AllocateUserPhysicalPages2`, `AllocateUserPhysicalPages`, and
            // `VirtualAlloc2` so `justdrop-radio-pcie.exe` starts cleanly on both Windows 10 1803+
            // and Windows 11 without static API-set loader imports.
            // SAFETY: `kernelbase.dll` is always loaded in every Win32 process.
            let kernelbase = unsafe { GetModuleHandleW(w!("kernelbase.dll")) }.map_err(|e| {
                PcieRadioError::Dma(format!("GetModuleHandleW(kernelbase.dll) failed: {e}"))
            })?;

            // SAFETY: Looking up documented Win32 memory APIs in `kernelbase.dll` / `kernel32.dll`.
            let sym2 = unsafe { GetProcAddress(kernelbase, s!("AllocateUserPhysicalPages2")) };
            let alloc_pages2: Option<AllocateUserPhysicalPages2Fn> = sym2.map(|raw| {
                // SAFETY: Signature matches the exact Win32 ABI for `AllocateUserPhysicalPages2`.
                let f: AllocateUserPhysicalPages2Fn = unsafe { std::mem::transmute(raw) };
                f
            });

            let mut s4k = unsafe { GetProcAddress(kernelbase, s!("AllocateUserPhysicalPages")) };
            if s4k.is_none()
                && let Ok(k32) = unsafe { GetModuleHandleW(w!("kernel32.dll")) }
            {
                s4k = unsafe { GetProcAddress(k32, s!("AllocateUserPhysicalPages")) };
            }
            let alloc_pages_4k: Option<AllocateUserPhysicalPagesFn> = s4k.map(|raw| {
                // SAFETY: Signature matches the exact Win32 ABI for `AllocateUserPhysicalPages`.
                let f: AllocateUserPhysicalPagesFn = unsafe { std::mem::transmute(raw) };
                f
            });

            if alloc_pages2.is_none() && alloc_pages_4k.is_none() {
                return Err(PcieRadioError::Dma(
                    "neither AllocateUserPhysicalPages2 nor AllocateUserPhysicalPages is available"
                        .to_string(),
                ));
            }

            // SAFETY: Looking up `VirtualAlloc2` in `kernelbase.dll`.
            let valloc_sym = unsafe { GetProcAddress(kernelbase, s!("VirtualAlloc2")) }
                .ok_or_else(|| {
                    PcieRadioError::Dma(
                        "VirtualAlloc2 is unavailable in kernelbase.dll (requires Windows 10 1803+)"
                            .to_string(),
                    )
                })?;

            // SAFETY: Signature matches the exact Win32 ABI for `VirtualAlloc2`.
            let virtual_alloc2: VirtualAlloc2Fn = unsafe { std::mem::transmute(valloc_sym) };

            if alloc_pages2.is_none() {
                tracing::info!(
                    strict_below_4gib,
                    "AllocateUserPhysicalPages2 unavailable (Windows 10); using 4 KiB AWE contiguous-run fallback"
                );
            }

            Ok(Self {
                alloc_pages2,
                alloc_pages_4k,
                virtual_alloc2,
                strict_below_4gib,
            })
        }

        fn free_raw_pfns(pfns: &[usize]) {
            if pfns.is_empty() {
                return;
            }
            let mut count = pfns.len();
            // SAFETY: Returning locked AWE PFNs owned by the current process.
            unsafe {
                let _ = FreeUserPhysicalPages(GetCurrentProcess(), &mut count, pfns.as_ptr());
            }
        }

        /// Reserves a `MEM_RESERVE | MEM_PHYSICAL` virtual window and maps a contiguous 4 KiB PFN
        /// run (`run_pfns`) into it.
        fn map_4k_run(&self, run_pfns: &[usize]) -> Result<(*mut u8, usize)> {
            let proc_handle = unsafe { GetCurrentProcess() };
            let byte_len = run_pfns.len() * AWE_PAGE_BYTES;
            // SAFETY: Reserves an unbacked AWE window and maps `run_pfns` 1:1 into it.
            let view = unsafe {
                (self.virtual_alloc2)(
                    proc_handle,
                    std::ptr::null(),
                    byte_len,
                    MEM_RESERVE.0 | MEM_PHYSICAL_FLAG,
                    PAGE_READWRITE.0,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if view.is_null() {
                let err = unsafe { GetLastError() };
                return Err(PcieRadioError::Dma(format!(
                    "VirtualAlloc2(MEM_PHYSICAL, {byte_len}) failed (Win32 error {})",
                    err.0
                )));
            }
            if unsafe { MapUserPhysicalPages(view, run_pfns.len(), run_pfns.as_ptr()) } != 0 {
                return Ok((view.cast::<u8>(), run_pfns.len()));
            }
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = VirtualFree(view, 0, MEM_RELEASE);
            }
            Err(PcieRadioError::Dma(format!(
                "MapUserPhysicalPages({} x 4 KiB pages, base_pfn={:#x}) failed (Win32 error {})",
                run_pfns.len(),
                run_pfns[0],
                err.0
            )))
        }

        /// Windows 11+ fast path: allocates 2 MiB `NONPAGED_LARGE` blocks via
        /// `AllocateUserPhysicalPages2`.
        fn allocate_large_blocks(
            &mut self,
            alloc_pages2: AllocateUserPhysicalPages2Fn,
            needed: usize,
        ) -> Result<Vec<AweMappedBlock>> {
            let proc_handle = unsafe { GetCurrentProcess() };
            let mut large_param = MEM_EXTENDED_PARAMETER {
                Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                    _bitfield: MemExtendedParameterAttributeFlags.0 as u64,
                },
                Anonymous2: MEM_EXTENDED_PARAMETER_1 {
                    ULong64: MEM_EXTENDED_PARAMETER_NONPAGED_LARGE,
                },
            };

            let probe_sizes = [
                AWE_PROBE_BATCH_BLOCKS.max(needed),
                64usize.max(needed),
                16usize.max(needed),
                4usize.max(needed),
                needed,
            ];
            let mut obtained_pfns: Vec<usize> = Vec::new();
            let mut last_err = ERROR_SUCCESS;

            for &batch in &probe_sizes {
                let mut count = batch;
                let mut pfns = vec![0usize; batch];
                // SAFETY: Calling `AllocateUserPhysicalPages2` with valid `count`, `pfns`, and
                // `MEM_EXTENDED_PARAMETER_NONPAGED_LARGE` (counts are in 2 MiB blocks).
                let ok = unsafe {
                    alloc_pages2(
                        proc_handle,
                        &mut count,
                        pfns.as_mut_ptr(),
                        &mut large_param,
                        1,
                    )
                };
                if ok != 0 && count > 0 {
                    pfns.truncate(count);
                    obtained_pfns = pfns;
                    break;
                }
                last_err = unsafe { GetLastError() };
            }

            if obtained_pfns.is_empty() {
                return Err(PcieRadioError::Dma(format!(
                    "AllocateUserPhysicalPages2(NONPAGED_LARGE) failed to allocate {needed} x 2 MiB block(s) (Win32 error {})",
                    last_err.0
                )));
            }

            let (mut kept_pfns, excess_pfns) = choose_awe_pfns(&obtained_pfns, needed);
            Self::free_raw_pfns(&excess_pfns);

            if kept_pfns.is_empty() {
                return Err(PcieRadioError::Dma(
                    "AllocateUserPhysicalPages2 returned no 2 MiB blocks within 40-bit PCIe DMA reach (< 1 TiB)"
                        .to_string(),
                ));
            }

            if self.strict_below_4gib {
                let mut low_only = Vec::new();
                let mut high_excess = Vec::new();
                for pfn in kept_pfns {
                    let below_4g = (pfn as u64)
                        .checked_mul(AWE_PAGE_BYTES as u64)
                        .and_then(|s| s.checked_add(AWE_LARGE_BLOCK_BYTES as u64))
                        .is_some_and(|e| e <= AWE_LIMIT_4GIB);
                    if below_4g {
                        low_only.push(pfn);
                    } else {
                        high_excess.push(pfn);
                    }
                }
                Self::free_raw_pfns(&high_excess);
                if low_only.is_empty() {
                    return Err(PcieRadioError::Dma(
                        "AllocateUserPhysicalPages2 returned no 2 MiB blocks below 4 GiB"
                            .to_string(),
                    ));
                }
                kept_pfns = low_only;
            }

            let mut mapped = Vec::with_capacity(kept_pfns.len());
            for (idx, &pfn) in kept_pfns.iter().enumerate() {
                match self.map_large_block(pfn) {
                    Ok((va_ptr, mapped_entries)) => {
                        let phys_base = (pfn as u64) * (AWE_PAGE_BYTES as u64);
                        // SAFETY: `[va_ptr..va_ptr + AWE_LARGE_BLOCK_BYTES)` was just mapped RW.
                        unsafe {
                            zero_volatile(va_ptr, AWE_LARGE_BLOCK_BYTES);
                        }
                        mapped.push(AweMappedBlock {
                            pfn,
                            pfns: vec![pfn],
                            phys_base,
                            va_ptr,
                            len: AWE_LARGE_BLOCK_BYTES,
                            mapped_entries,
                            next_offset: 0,
                            live_allocs: 0,
                        });
                    }
                    Err(err) => {
                        for block in mapped.drain(..) {
                            self.release_block(block);
                        }
                        Self::free_raw_pfns(&kept_pfns[idx..]);
                        return Err(err);
                    }
                }
            }

            Ok(mapped)
        }

        /// Windows 10 (and fragmented `< 4 GiB`) fallback: probes standard 4 KiB pages via
        /// `AllocateUserPhysicalPages`, extracts physically contiguous runs, immediately returns
        /// unneeded pages, and maps the kept runs via `VirtualAlloc2(MEM_PHYSICAL)`.
        fn allocate_4k_fallback_blocks(
            &mut self,
            alloc_pages_4k: AllocateUserPhysicalPagesFn,
            needed: usize,
            min_block_bytes: usize,
        ) -> Result<Vec<AweMappedBlock>> {
            let proc_handle = unsafe { GetCurrentProcess() };
            let min_pages = min_block_bytes.max(AWE_PAGE_BYTES).div_ceil(AWE_PAGE_BYTES);
            // Request up to 64 runs / 128 pages (512 KiB) in one probe so compact 4 KiB rings &
            // packet buffers fit in a single Windows 10 probe cycle.
            let max_runs = needed.clamp(1, 64).max(32);
            let target_total_pages = (needed * min_pages).max(96);

            let probe_batches: &[usize] = &[131_072, 65_536, 32_768, 16_384, 4_096, 1_024];
            let mut obtained_pfns: Vec<usize> = Vec::new();
            let mut last_err = ERROR_SUCCESS;

            for &batch in probe_batches {
                let mut count = batch;
                let mut pfns = vec![0usize; batch];
                // SAFETY: Calling documented Win32 `AllocateUserPhysicalPages` with valid buffers.
                let ok = unsafe { alloc_pages_4k(proc_handle, &mut count, pfns.as_mut_ptr()) };
                if ok != 0 && count > 0 {
                    pfns.truncate(count);
                    obtained_pfns = pfns;
                    break;
                }
                last_err = unsafe { GetLastError() };
            }

            if obtained_pfns.is_empty() {
                return Err(PcieRadioError::Dma(format!(
                    "AllocateUserPhysicalPages(4 KiB fallback) failed (Win32 error {})",
                    last_err.0
                )));
            }

            let (kept_runs, excess_pfns) = select_contiguous_4k_runs(
                &obtained_pfns,
                max_runs,
                min_pages,
                AWE_PAGES_PER_LARGE_BLOCK,
                target_total_pages,
                self.strict_below_4gib,
            );
            Self::free_raw_pfns(&excess_pfns);

            if kept_runs.is_empty() {
                return Err(PcieRadioError::Dma(format!(
                    "AllocateUserPhysicalPages returned {} 4 KiB pages, but no contiguous run >= {} KiB matched {} constraint",
                    obtained_pfns.len(),
                    min_pages * 4,
                    if self.strict_below_4gib {
                        "< 4 GiB"
                    } else {
                        "< 1 TiB"
                    }
                )));
            }

            let mut mapped = Vec::with_capacity(kept_runs.len());
            for (idx, run) in kept_runs.iter().enumerate() {
                match self.map_4k_run(run) {
                    Ok((va_ptr, mapped_entries)) => {
                        let byte_len = run.len() * AWE_PAGE_BYTES;
                        let phys_base = (run[0] as u64) * (AWE_PAGE_BYTES as u64);
                        // SAFETY: `[va_ptr..va_ptr + byte_len)` was just mapped RW.
                        unsafe {
                            zero_volatile(va_ptr, byte_len);
                        }
                        mapped.push(AweMappedBlock {
                            pfn: run[0],
                            pfns: run.clone(),
                            phys_base,
                            va_ptr,
                            len: byte_len,
                            mapped_entries,
                            next_offset: 0,
                            live_allocs: 0,
                        });
                    }
                    Err(err) => {
                        for block in mapped.drain(..) {
                            self.release_block(block);
                        }
                        for rem in &kept_runs[idx..] {
                            Self::free_raw_pfns(rem);
                        }
                        return Err(err);
                    }
                }
            }

            tracing::info!(
                runs = mapped.len(),
                total_kib = mapped.iter().map(|b| b.len / 1024).sum::<usize>(),
                lowest_phys = format_args!("{:#x}", mapped[0].phys_base),
                strict_below_4gib = self.strict_below_4gib,
                "Win32 4 KiB AWE fallback mapped physically contiguous DMA run(s)"
            );
            Ok(mapped)
        }

        /// Reserves a 2 MiB-aligned AWE virtual window and maps `pfn` into it, trying Windows 11's
        /// large-page AWE reservation modes in order and returning `(va_ptr, mapped_entries)`.
        fn map_large_block(&self, pfn: usize) -> Result<(*mut u8, usize)> {
            let proc_handle = unsafe { GetCurrentProcess() };
            let mut addr_req = MEM_ADDRESS_REQUIREMENTS {
                LowestStartingAddress: std::ptr::null_mut(),
                HighestEndingAddress: std::ptr::null_mut(),
                Alignment: AWE_LARGE_BLOCK_BYTES,
            };

            let req_param = MEM_EXTENDED_PARAMETER {
                Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                    _bitfield: MemExtendedParameterAddressRequirements.0 as u64,
                },
                Anonymous2: MEM_EXTENDED_PARAMETER_1 {
                    Pointer: (&mut addr_req as *mut MEM_ADDRESS_REQUIREMENTS).cast::<c_void>(),
                },
            };
            let large_attr_param = MEM_EXTENDED_PARAMETER {
                Anonymous1: MEM_EXTENDED_PARAMETER_0 {
                    _bitfield: MemExtendedParameterAttributeFlags.0 as u64,
                },
                Anonymous2: MEM_EXTENDED_PARAMETER_1 {
                    ULong64: MEM_EXTENDED_PARAMETER_NONPAGED_LARGE,
                },
            };

            let try_map = |alloc_flags: u32,
                           params: &mut [MEM_EXTENDED_PARAMETER],
                           pfns: &[usize]|
             -> Option<(*mut u8, usize)> {
                // SAFETY: Valid `VirtualAlloc2` + `MapUserPhysicalPages` sequence for a 2 MiB AWE window.
                let view = unsafe {
                    (self.virtual_alloc2)(
                        proc_handle,
                        std::ptr::null(),
                        AWE_LARGE_BLOCK_BYTES,
                        alloc_flags,
                        PAGE_READWRITE.0,
                        params.as_mut_ptr(),
                        params.len() as u32,
                    )
                };
                if view.is_null() {
                    return None;
                }
                if unsafe { MapUserPhysicalPages(view, pfns.len(), pfns.as_ptr()) } != 0 {
                    return Some((view.cast::<u8>(), pfns.len()));
                }
                unsafe {
                    let _ = VirtualFree(view, 0, MEM_RELEASE);
                }
                None
            };

            // Strategy 1: `MEM_RESERVE | MEM_PHYSICAL | MEM_LARGE_PAGES` + 1 large-block PFN.
            if let Some(res) = try_map(
                MEM_RESERVE.0 | MEM_PHYSICAL_FLAG | MEM_LARGE_PAGES.0,
                &mut [req_param],
                &[pfn],
            ) {
                return Ok(res);
            }
            // Strategy 2: `MEM_RESERVE | MEM_PHYSICAL` + `MEM_EXTENDED_PARAMETER_NONPAGED_LARGE`.
            if let Some(res) = try_map(
                MEM_RESERVE.0 | MEM_PHYSICAL_FLAG,
                &mut [req_param, large_attr_param],
                &[pfn],
            ) {
                return Ok(res);
            }
            // Strategy 3: plain `MEM_RESERVE | MEM_PHYSICAL` + explicit 512 contiguous 4 KiB PFNs.
            let all_4k_pfns =
                std::array::from_fn::<usize, AWE_PAGES_PER_LARGE_BLOCK, _>(|i| pfn + i);
            if let Some(res) = try_map(
                MEM_RESERVE.0 | MEM_PHYSICAL_FLAG,
                &mut [req_param],
                &all_4k_pfns,
            ) {
                return Ok(res);
            }

            // SAFETY: Reads Win32 last-error from the failed `VirtualAlloc2`/`MapUserPhysicalPages`.
            let err = unsafe { GetLastError() };
            Err(PcieRadioError::Dma(format!(
                "failed to map 2 MiB AWE physical block (pfn={pfn:#x}, Win32 error {})",
                err.0
            )))
        }
    }

    impl AweBlockBackend for WinAweBackend {
        fn allocate_blocks(
            &mut self,
            needed: usize,
            min_block_bytes: usize,
        ) -> Result<Vec<AweMappedBlock>> {
            if needed == 0 {
                return Ok(Vec::new());
            }

            if let Some(alloc_pages2) = self.alloc_pages2 {
                match self.allocate_large_blocks(alloc_pages2, needed) {
                    Ok(blocks) => return Ok(blocks),
                    Err(large_err) => {
                        if let Some(alloc_pages_4k) = self.alloc_pages_4k {
                            tracing::warn!(
                                "2 MiB AWE allocation failed ({large_err}); falling back to 4 KiB contiguous-run AWE"
                            );
                            return self.allocate_4k_fallback_blocks(
                                alloc_pages_4k,
                                needed,
                                min_block_bytes,
                            );
                        }
                        return Err(large_err);
                    }
                }
            }

            if let Some(alloc_pages_4k) = self.alloc_pages_4k {
                return self.allocate_4k_fallback_blocks(alloc_pages_4k, needed, min_block_bytes);
            }

            Err(PcieRadioError::Dma(
                "no Win32 AWE physical page allocator available".to_string(),
            ))
        }

        fn release_block(&mut self, block: AweMappedBlock) {
            if !block.va_ptr.is_null() {
                // SAFETY: Unmaps the exact `mapped_entries` count with `page_array = NULL`
                // before releasing the virtual address window and returning the PFNs to Windows.
                unsafe {
                    let _ = MapUserPhysicalPages(
                        block.va_ptr.cast::<c_void>(),
                        block.mapped_entries,
                        std::ptr::null(),
                    );
                    let _ = VirtualFree(block.va_ptr.cast::<c_void>(), 0, MEM_RELEASE);
                }
            }
            if !block.pfns.is_empty() {
                Self::free_raw_pfns(&block.pfns);
            } else {
                Self::free_raw_pfns(&[block.pfn]);
            }
        }
    }

    /// Safety cap on SetupAPI device interface detail buffer size (64 KiB).
    const MAX_INTERFACE_DETAIL_BYTES: u32 = 64 * 1024;

    struct DevInfoGuard(HDEVINFO);

    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid HDEVINFO returned by `SetupDiGetClassDevsW`.
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }

    /// Windows SetupAPI enumerator discovering PCIe Wi-Fi adapters bound to `justdrop-regproxy`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinRegProxyEnumerator;

    impl WinRegProxyEnumerator {
        /// Creates a new [`WinRegProxyEnumerator`].
        pub const fn new() -> Self {
            Self
        }
    }

    impl RegProxyEnumerator for WinRegProxyEnumerator {
        fn enumerate(&self) -> Result<Vec<PcieDeviceInfo>> {
            enumerate_regproxy_devices()
        }

        fn open_path(&self, device_path: &str) -> Result<Box<dyn RegProxyTransport>> {
            let transport = WinRegProxyTransport::open(device_path)?;
            Ok(Box::new(transport))
        }
    }

    /// Real Windows UMDF 2 `regproxy` transport backed by `CreateFileW`, `DeviceIoControl`,
    /// and a Win32 AWE 2 MiB physical DMA slab when the UMDF driver does not expose kernel DMA.
    ///
    /// Guarantees `IOCTL_REGPROXY_RESET_DMA` and `CloseHandle` (triggering UMDF `EvtFileCleanup`
    /// hardware kill-switch + PCIe drain delay) run in [`Drop`] **before** zeroing, unmapping,
    /// and freeing AWE physical pages.
    pub struct WinRegProxyTransport {
        handle: HANDLE,
        device_path: String,
        info: RegProxyDeviceInfo,
        io_lock: Mutex<()>,
        /// Cached manual-reset Win32 Event reused by all `io_lock`-serialized IOCTLs (-67% syscalls).
        io_event: HandleGuard,
        awe_slab: Mutex<Option<AweSlabPool<WinAweBackend>>>,
    }

    // SAFETY: All `DeviceIoControl` calls on `self.handle` are serialized by `self.io_lock`,
    // the AWE slab is serialized by `self.awe_slab`, and the handle is exclusively owned until `Drop`.
    unsafe impl Send for WinRegProxyTransport {}
    unsafe impl Sync for WinRegProxyTransport {}

    impl WinRegProxyTransport {
        /// Opens a `justdrop-regproxy` device interface path exclusively via `CreateFileW`
        /// and verifies `abi_version == REGPROXY_ABI_VERSION`.
        pub fn open(device_path: &str) -> Result<Self> {
            let wide_path: Vec<u16> = OsStr::new(device_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: Manual-reset Event owned exclusively by `io_lock`-serialized IOCTLs.
            // Created before `CreateFileW` so a failure here cannot leak the device handle.
            let io_event = HandleGuard(
                unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                    .map_err(|e| map_win32_error("CreateEventW", e))?,
            );

            // SAFETY: `wide_path` is a NUL-terminated UTF-16 device interface path.
            // `FILE_SHARE_MODE(0)` matches `regproxy`'s single-client exclusive-open security model.
            // `FILE_FLAG_OVERLAPPED` (Issue #16) enables concurrent `WAIT_IRQ` and immediate
            // cancellation via `CancelIoEx` before `IOCTL_REGPROXY_RESET_DMA` in `Drop`.
            let raw_handle = unsafe {
                CreateFileW(
                    PCWSTR(wide_path.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                    None,
                )
            }
            .map_err(|e| map_win32_error(&format!("CreateFileW('{device_path}')"), e))?;

            if raw_handle == INVALID_HANDLE_VALUE || raw_handle.0.is_null() {
                return Err(PcieRadioError::Transport(format!(
                    "CreateFileW returned INVALID_HANDLE_VALUE for '{device_path}'"
                )));
            }

            let mut transport = Self {
                handle: raw_handle,
                device_path: device_path.to_string(),
                info: RegProxyDeviceInfo::default(),
                io_lock: Mutex::new(()),
                io_event,
                awe_slab: Mutex::new(None),
            };

            let info = transport.query_device_info_locked()?;
            if info.abi_version != REGPROXY_ABI_VERSION {
                return Err(PcieRadioError::AbiMismatch {
                    expected: REGPROXY_ABI_VERSION,
                    actual: info.abi_version,
                });
            }
            transport.info = info;
            tracing::info!(
                vendor_id = format_args!("{:#06x}", info.vendor_id),
                device_id = format_args!("{:#06x}", info.device_id),
                bar_index = info.bar_index,
                bar_length = format_args!("{:#x}", info.bar_length),
                flags = format_args!("{:#x}", info.flags),
                batch_ioctl = (info.flags & REGPROXY_FLAG_BATCH_IOCTL) != 0,
                awe_dma = (info.flags & REGPROXY_FLAG_DMA_CAPABLE) == 0,
                "opened Windows UMDF regproxy PCIe transport"
            );
            Ok(transport)
        }

        #[inline]
        fn use_awe_dma(&self) -> bool {
            (self.info.flags & REGPROXY_FLAG_DMA_CAPABLE) == 0
        }

        fn lock_io(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
            self.io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))
        }

        fn lock_awe(
            &self,
        ) -> Result<std::sync::MutexGuard<'_, Option<AweSlabPool<WinAweBackend>>>> {
            self.awe_slab.lock().map_err(|_| {
                PcieRadioError::Transport("regproxy AWE slab lock poisoned".to_string())
            })
        }

        /// Executes an overlapped `DeviceIoControl` using the supplied manual-reset Event handle.
        #[allow(clippy::too_many_arguments)]
        unsafe fn ioctl_with_event(
            &self,
            event: HANDLE,
            op_name: &str,
            code: u32,
            in_ptr: Option<*const c_void>,
            in_len: u32,
            out_ptr: Option<*mut c_void>,
            out_len: u32,
        ) -> Result<u32> {
            let mut ov = OVERLAPPED {
                hEvent: event,
                ..Default::default()
            };
            let mut bytes_returned = 0u32;

            let res = unsafe {
                DeviceIoControl(
                    self.handle,
                    code,
                    in_ptr,
                    in_len,
                    out_ptr,
                    out_len,
                    Some(&mut bytes_returned),
                    Some(&mut ov),
                )
            };

            match res {
                Ok(()) => Ok(bytes_returned),
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => {
                    match unsafe {
                        GetOverlappedResult(self.handle, &ov, &mut bytes_returned, true)
                    } {
                        Ok(()) => Ok(bytes_returned),
                        Err(e) => {
                            // Defensively cancel & synchronize if IRP is still pending before `ov`
                            // leaves the stack.
                            if unsafe { CancelIoEx(self.handle, Some(&ov)) }.is_ok() {
                                let mut done = 0u32;
                                let _ = unsafe {
                                    GetOverlappedResult(self.handle, &ov, &mut done, true)
                                };
                            }
                            Err(map_win32_error(op_name, e))
                        }
                    }
                }
                Err(err) => Err(map_win32_error(op_name, err)),
            }
        }

        /// Executes an `io_lock`-serialized overlapped `DeviceIoControl` reusing `self.io_event`.
        #[allow(clippy::too_many_arguments)]
        unsafe fn ioctl_overlapped(
            &self,
            op_name: &str,
            code: u32,
            in_ptr: Option<*const c_void>,
            in_len: u32,
            out_ptr: Option<*mut c_void>,
            out_len: u32,
        ) -> Result<u32> {
            // SAFETY: Caller holds `io_lock` (or exclusive `&mut self`), so `self.io_event` is unshared.
            unsafe {
                self.ioctl_with_event(
                    self.io_event.0,
                    op_name,
                    code,
                    in_ptr,
                    in_len,
                    out_ptr,
                    out_len,
                )
            }
        }

        fn query_device_info_locked(&self) -> Result<RegProxyDeviceInfo> {
            let mut out = RegProxyDeviceInfo::default();
            // SAFETY: `self.handle` is an open overlapped regproxy handle; `out` is `#[repr(C)]`.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_GET_DEVICE_INFO",
                    IOCTL_REGPROXY_GET_DEVICE_INFO,
                    None,
                    0,
                    Some((&mut out as *mut RegProxyDeviceInfo).cast::<c_void>()),
                    size_of::<RegProxyDeviceInfo>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyDeviceInfo>() {
                return Err(PcieRadioError::Transport(format!(
                    "short IOCTL_REGPROXY_GET_DEVICE_INFO response: {bytes_returned} bytes"
                )));
            }
            Ok(out)
        }

        fn read_reg(&self, offset: u32, width: u32) -> Result<u32> {
            let bar_index = self.info.bar_index as u32;
            validate_bar_access(bar_index, self.info.bar_length, offset, width)?;
            let _guard = self.lock_io()?;

            let req = RegProxyRegAccess {
                bar_index,
                offset,
                width,
                value: 0,
            };
            let mut resp = RegProxyRegAccess::default();

            // SAFETY: `req` and `resp` are stack-allocated `#[repr(C)]` structs of exact ABI size.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_READ_REG",
                    IOCTL_REGPROXY_READ_REG,
                    Some((&req as *const RegProxyRegAccess).cast::<c_void>()),
                    size_of::<RegProxyRegAccess>() as u32,
                    Some((&mut resp as *mut RegProxyRegAccess).cast::<c_void>()),
                    size_of::<RegProxyRegAccess>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyRegAccess>() {
                return Err(PcieRadioError::Transport(format!(
                    "short IOCTL_REGPROXY_READ_REG response: {bytes_returned} bytes"
                )));
            }
            Ok(resp.value)
        }

        fn write_reg(&self, offset: u32, width: u32, value: u32) -> Result<()> {
            let bar_index = self.info.bar_index as u32;
            validate_bar_access(bar_index, self.info.bar_length, offset, width)?;
            let _guard = self.lock_io()?;

            let req = RegProxyRegAccess {
                bar_index,
                offset,
                width,
                value,
            };

            // SAFETY: `req` is a stack-allocated `#[repr(C)]` struct of exact ABI size.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_WRITE_REG",
                    IOCTL_REGPROXY_WRITE_REG,
                    Some((&req as *const RegProxyRegAccess).cast::<c_void>()),
                    size_of::<RegProxyRegAccess>() as u32,
                    None,
                    0,
                )?;
            }
            Ok(())
        }

        fn reset_dma_raw(&self) -> Result<()> {
            if self.handle.is_invalid() || self.handle.0.is_null() {
                return Ok(());
            }
            // SAFETY: Issuing `IOCTL_REGPROXY_RESET_DMA` with empty in/out buffers on valid handle.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_RESET_DMA",
                    IOCTL_REGPROXY_RESET_DMA,
                    None,
                    0,
                    None,
                    0,
                )?;
            }
            Ok(())
        }
    }

    impl Drop for WinRegProxyTransport {
        fn drop(&mut self) {
            if !self.handle.is_invalid() && !self.handle.0.is_null() {
                // 1. Cancel any parked overlapped `WAIT_IRQ` BEFORE issuing `RESET_DMA`.
                // SAFETY: `self.handle` is a valid overlapped handle owned by `self`.
                unsafe {
                    let _ = CancelIoEx(self.handle, None);
                }
                // 2. Mandatory hardware DMA kill-switch via `IOCTL_REGPROXY_RESET_DMA`.
                let _ = self.reset_dma_raw();
                // 3. Close the Win32 device handle BEFORE releasing AWE physical pages so
                //    UMDF `EvtFileCleanup` synchronously runs its hardware DMA kill-switch +
                //    2 ms PCIe drain delay as a second guarantee even if step 2 returned an error.
                // SAFETY: Closing our owned Win32 regproxy handle once on drop.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = INVALID_HANDLE_VALUE;
            }
            // 4. Only now that hardware DMA is doubly stopped, volatile-zero, unmap, and free
            //    all AWE 2 MiB physical pages back to Windows.
            if let Ok(mut guard) = self.awe_slab.lock()
                && let Some(slab) = guard.as_mut()
            {
                slab.zero_and_release_all();
            }
        }
    }

    impl RegProxyTransport for WinRegProxyTransport {
        fn device_info(&self) -> Result<RegProxyDeviceInfo> {
            Ok(self.info)
        }

        fn read8(&self, offset: u32) -> Result<u8> {
            Ok((self.read_reg(offset, 1)? & 0xFF) as u8)
        }

        fn read16(&self, offset: u32) -> Result<u16> {
            Ok((self.read_reg(offset, 2)? & 0xFFFF) as u16)
        }

        fn read32(&self, offset: u32) -> Result<u32> {
            self.read_reg(offset, 4)
        }

        fn write8(&self, offset: u32, value: u8) -> Result<()> {
            self.write_reg(offset, 1, value as u32)
        }

        fn write16(&self, offset: u32, value: u16) -> Result<()> {
            self.write_reg(offset, 2, value as u32)
        }

        fn write32(&self, offset: u32, value: u32) -> Result<()> {
            self.write_reg(offset, 4, value)
        }

        fn batch_reg(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
            if ops.is_empty() {
                return Ok(());
            }
            if (self.info.flags & REGPROXY_FLAG_BATCH_IOCTL) == 0 {
                return execute_batch_fallback(self, ops);
            }

            let bar_index = self.info.bar_index as u32;
            let bar_length = self.info.bar_length;
            let mut cursor = 0usize;

            while cursor < ops.len() {
                // Build a sub-chunk respecting both REGPROXY_MAX_BATCH_OPS and total delay cap.
                let mut end = cursor;
                let mut delay_sum = 0u64;
                while end < ops.len() && (end - cursor) < REGPROXY_MAX_BATCH_OPS {
                    let op = ops[end];
                    if op.op == REGPROXY_BATCH_OP_DELAY_US {
                        let next_sum = delay_sum.saturating_add(op.value as u64);
                        if end > cursor && next_sum > REGPROXY_MAX_BATCH_TOTAL_DELAY_US as u64 {
                            break;
                        }
                        delay_sum = next_sum;
                    }
                    end += 1;
                }

                let chunk = &mut ops[cursor..end];
                validate_batch_ops(bar_index, bar_length, chunk)?;

                let byte_len = std::mem::size_of_val(chunk);
                let mut stack_buf = [RegProxyBatchOp::default(); 16];
                let mut heap_buf = Vec::new();
                let out_slice: &mut [RegProxyBatchOp] = if chunk.len() <= stack_buf.len() {
                    &mut stack_buf[..chunk.len()]
                } else {
                    heap_buf.resize(chunk.len(), RegProxyBatchOp::default());
                    &mut heap_buf
                };

                let _guard = self.lock_io()?;

                // SAFETY: `chunk` and `out_slice` are contiguous `#[repr(C)]` slices of 16B
                // `RegProxyBatchOp` structs matching `IOCTL_REGPROXY_BATCH_REG` (`0x8000E024`).
                let bytes_returned = unsafe {
                    self.ioctl_overlapped(
                        "IOCTL_REGPROXY_BATCH_REG",
                        IOCTL_REGPROXY_BATCH_REG,
                        Some(chunk.as_ptr().cast::<c_void>()),
                        byte_len as u32,
                        Some(out_slice.as_mut_ptr().cast::<c_void>()),
                        byte_len as u32,
                    )?
                };
                if (bytes_returned as usize) < byte_len {
                    return Err(PcieRadioError::Transport(format!(
                        "short IOCTL_REGPROXY_BATCH_REG response: {bytes_returned} < {byte_len}"
                    )));
                }
                chunk.copy_from_slice(out_slice);
                cursor = end;
            }
            Ok(())
        }

        fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
            if size == 0 || (size as usize) > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "invalid DMA allocation size {size} (must be 1..={REGPROXY_MAX_DMA_SIZE})"
                )));
            }
            if alignment != 0
                && (!alignment.is_power_of_two() || alignment > REGPROXY_MAX_DMA_ALIGNMENT)
            {
                return Err(PcieRadioError::Dma(format!(
                    "invalid DMA alignment {alignment} (must be 0 or power-of-two <= {REGPROXY_MAX_DMA_ALIGNMENT})"
                )));
            }

            if self.use_awe_dma() {
                let mut guard = self.lock_awe()?;
                if guard.is_none() {
                    let requires_32bit = self.info.vendor_id
                        == crate::device::REALTEK_PCI_VENDOR_ID
                        && self.info.device_id == crate::device::RTL8821AE_PCI_DEVICE_ID;
                    let backend = WinAweBackend::new(requires_32bit)?;
                    *guard = Some(if requires_32bit {
                        AweSlabPool::new_strict_32bit(backend)
                    } else {
                        AweSlabPool::new(backend)
                    });
                }
                return guard
                    .as_mut()
                    .expect("AWE slab initialized above")
                    .alloc_dma(size, alignment, flags);
            }

            let _guard = self.lock_io()?;

            let req = RegProxyDmaAllocReq {
                size,
                alignment,
                flags,
                reserved: 0,
            };
            let mut resp = RegProxyDmaAllocResp::default();

            // SAFETY: `req` and `resp` match the exact `regproxy_ioctl.h` ABI layout.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_ALLOC_DMA",
                    IOCTL_REGPROXY_ALLOC_DMA,
                    Some((&req as *const RegProxyDmaAllocReq).cast::<c_void>()),
                    size_of::<RegProxyDmaAllocReq>() as u32,
                    Some((&mut resp as *mut RegProxyDmaAllocResp).cast::<c_void>()),
                    size_of::<RegProxyDmaAllocResp>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyDmaAllocResp>() {
                return Err(PcieRadioError::Dma(format!(
                    "short IOCTL_REGPROXY_ALLOC_DMA response: {bytes_returned} bytes"
                )));
            }
            if resp.handle == 0 {
                return Err(PcieRadioError::Dma(
                    "IOCTL_REGPROXY_ALLOC_DMA returned null handle (0)".to_string(),
                ));
            }
            let requires_32bit = self.info.vendor_id == crate::device::REALTEK_PCI_VENDOR_ID
                && self.info.device_id == crate::device::RTL8821AE_PCI_DEVICE_ID;
            if requires_32bit
                && !resp
                    .device_addr
                    .checked_add(resp.size as u64)
                    .is_some_and(|end| end <= (1u64 << 32))
            {
                let _ = self.free_dma(resp.handle);
                return Err(PcieRadioError::Dma(format!(
                    "RTL8821AE requires <4 GiB DMA, but regproxy returned [{:#x}..+{})",
                    resp.device_addr, resp.size
                )));
            }

            Ok(DmaAllocation {
                handle: resp.handle,
                size: resp.size,
                device_addr: resp.device_addr,
                flags,
            })
        }

        fn free_dma(&self, handle: u32) -> Result<()> {
            if self.use_awe_dma() {
                let mut guard = self.lock_awe()?;
                let slab = guard.as_mut().ok_or_else(|| {
                    PcieRadioError::Dma(format!(
                        "cannot free AWE DMA handle {handle}: slab not initialized"
                    ))
                })?;
                return slab.free_dma(handle);
            }

            let _guard = self.lock_io()?;

            let req = RegProxyDmaFreeReq {
                handle,
                reserved: 0,
            };

            // SAFETY: `req` matches the exact `RegProxyDmaFreeReq` ABI layout.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_FREE_DMA",
                    IOCTL_REGPROXY_FREE_DMA,
                    Some((&req as *const RegProxyDmaFreeReq).cast::<c_void>()),
                    size_of::<RegProxyDmaFreeReq>() as u32,
                    None,
                    0,
                )?;
            }
            Ok(())
        }

        fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if buf.len() > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "DMA read length {} exceeds maximum {REGPROXY_MAX_DMA_SIZE}",
                    buf.len()
                )));
            }

            if self.use_awe_dma() {
                let guard = self.lock_awe()?;
                let slab = guard.as_ref().ok_or_else(|| {
                    PcieRadioError::Dma(format!(
                        "cannot read AWE DMA handle {handle}: slab not initialized"
                    ))
                })?;
                return slab.read_dma(handle, offset, buf);
            }

            let _guard = self.lock_io()?;

            let hdr = RegProxyDmaIoHeader {
                handle,
                offset,
                length: buf.len() as u32,
                reserved: 0,
            };

            // SAFETY: `hdr` is a valid input header and `buf` is an exclusively borrowed output slice.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_READ_DMA",
                    IOCTL_REGPROXY_READ_DMA,
                    Some((&hdr as *const RegProxyDmaIoHeader).cast::<c_void>()),
                    size_of::<RegProxyDmaIoHeader>() as u32,
                    Some(buf.as_mut_ptr().cast::<c_void>()),
                    buf.len() as u32,
                )?
            };
            Ok((bytes_returned as usize).min(buf.len()))
        }

        fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            if data.len() > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "DMA write length {} exceeds maximum {REGPROXY_MAX_DMA_SIZE}",
                    data.len()
                )));
            }

            if self.use_awe_dma() {
                let mut guard = self.lock_awe()?;
                let slab = guard.as_mut().ok_or_else(|| {
                    PcieRadioError::Dma(format!(
                        "cannot write AWE DMA handle {handle}: slab not initialized"
                    ))
                })?;
                return slab.write_dma(handle, offset, data);
            }

            let _guard = self.lock_io()?;

            let hdr = RegProxyDmaIoHeader {
                handle,
                offset,
                length: data.len() as u32,
                reserved: 0,
            };
            let mut packet = Vec::with_capacity(size_of::<RegProxyDmaIoHeader>() + data.len());
            packet.extend_from_slice(&hdr.to_le_bytes());
            packet.extend_from_slice(data);

            // SAFETY: `packet` holds the 16-byte `RegProxyDmaIoHeader` immediately followed by payload bytes.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_WRITE_DMA",
                    IOCTL_REGPROXY_WRITE_DMA,
                    Some(packet.as_ptr().cast::<c_void>()),
                    packet.len() as u32,
                    None,
                    0,
                )?;
            }
            Ok(data.len())
        }

        fn reset_dma(&self) -> Result<()> {
            let _guard = self.lock_io()?;
            // 1. ALWAYS halt hardware DMA first via `IOCTL_REGPROXY_RESET_DMA`.
            let reset_res = self.reset_dma_raw();
            // 2. Only AFTER `IOCTL_REGPROXY_RESET_DMA` finishes, volatile-zero and release AWE pages.
            if self.use_awe_dma()
                && let Ok(mut slab_guard) = self.awe_slab.lock()
                && let Some(slab) = slab_guard.as_mut()
            {
                slab.zero_and_release_all();
            }
            reset_res
        }

        fn wait_irq(&self, timeout_ms: u32, mask: u32) -> Result<IrqStatus> {
            // Issue #16: Intentionally do NOT hold `self.io_lock` across an overlapped `WAIT_IRQ`
            // and use an isolated local Event so concurrent register I/O & `Drop` never block!
            let irq_event = HandleGuard(
                unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                    .map_err(|e| map_win32_error("CreateEventW", e))?,
            );
            let req = RegProxyWaitIrqReq {
                timeout_ms: timeout_ms.min(REGPROXY_MAX_WAIT_IRQ_MS),
                mask,
            };
            let mut resp = RegProxyWaitIrqResp::default();

            // SAFETY: `req` and `resp` match the exact `regproxy_ioctl.h` ABI layout.
            let bytes_returned = unsafe {
                self.ioctl_with_event(
                    irq_event.0,
                    "IOCTL_REGPROXY_WAIT_IRQ",
                    IOCTL_REGPROXY_WAIT_IRQ,
                    Some((&req as *const RegProxyWaitIrqReq).cast::<c_void>()),
                    size_of::<RegProxyWaitIrqReq>() as u32,
                    Some((&mut resp as *mut RegProxyWaitIrqResp).cast::<c_void>()),
                    size_of::<RegProxyWaitIrqResp>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyWaitIrqResp>() {
                return Err(PcieRadioError::Transport(format!(
                    "short IOCTL_REGPROXY_WAIT_IRQ response: {bytes_returned} bytes"
                )));
            }

            Ok(IrqStatus {
                status: resp.status,
                isr_value: resp.isr_value,
                timestamp_us: resp.timestamp_us,
            })
        }

        fn device_path(&self) -> &str {
            &self.device_path
        }
    }

    fn enumerate_regproxy_devices() -> Result<Vec<PcieDeviceInfo>> {
        // SAFETY: Querying present UMDF `regproxy` device interfaces by exact custom GUID.
        let dev_info_raw = unsafe {
            SetupDiGetClassDevsW(
                Some(&GUID_DEVINTERFACE_JUSTDROP_REGPROXY),
                PCWSTR::null(),
                None,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        }
        .map_err(|e| map_win32_error("SetupDiGetClassDevsW", e))?;
        let dev_info = DevInfoGuard(dev_info_raw);

        let mut devices = Vec::new();
        let mut index = 0u32;

        loop {
            let mut iface_data = SP_DEVICE_INTERFACE_DATA {
                cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };

            // SAFETY: `dev_info.0` is valid and `iface_data.cbSize` is initialized.
            let enum_res = unsafe {
                SetupDiEnumDeviceInterfaces(
                    dev_info.0,
                    None,
                    &GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
                    index,
                    &mut iface_data,
                )
            };
            if let Err(err) = enum_res {
                if is_win32_code(&err, ERROR_NO_MORE_ITEMS) {
                    break;
                }
                return Err(map_win32_error("SetupDiEnumDeviceInterfaces", err));
            }
            index = index.saturating_add(1);

            let mut required_size = 0u32;
            // First call queries the required byte length (expected ERROR_INSUFFICIENT_BUFFER).
            let size_res = unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    dev_info.0,
                    &iface_data,
                    None,
                    0,
                    Some(&mut required_size),
                    None,
                )
            };
            if let Err(err) = size_res
                && !is_win32_code(&err, ERROR_INSUFFICIENT_BUFFER)
            {
                continue;
            }

            let min_size = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath) as u32 + 2;
            if required_size < min_size || required_size > MAX_INTERFACE_DETAIL_BYTES {
                continue;
            }

            // Allocate an 8-byte aligned buffer (`Vec<u64>`) to satisfy strict alignment for
            // `SP_DEVICE_INTERFACE_DETAIL_DATA_W` on all Windows architectures.
            let alloc_bytes =
                (required_size as usize).max(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>());
            let word_count = alloc_bytes.div_ceil(size_of::<u64>());
            let mut aligned_buf = vec![0u64; word_count];
            let detail_ptr = aligned_buf
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            let mut returned_size = 0u32;

            // SAFETY: `aligned_buf` is 8-byte aligned and sized >= `required_size`.
            unsafe {
                (*detail_ptr).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                let detail_res = SetupDiGetDeviceInterfaceDetailW(
                    dev_info.0,
                    &iface_data,
                    Some(detail_ptr),
                    required_size,
                    Some(&mut returned_size),
                    None,
                );
                if detail_res.is_err() {
                    continue;
                }

                let path_offset = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
                let effective_len = if returned_size > 0 {
                    (returned_size as usize).min(required_size as usize)
                } else {
                    required_size as usize
                };
                if effective_len <= path_offset {
                    continue;
                }
                let byte_len = effective_len - path_offset;
                let u16_max_len = byte_len / size_of::<u16>();
                let path_ptr = (aligned_buf.as_ptr().cast::<u8>().add(path_offset)).cast::<u16>();
                let slice = std::slice::from_raw_parts(path_ptr, u16_max_len);
                let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let device_path = String::from_utf16_lossy(&slice[..nul_pos]);

                if let Some((vendor_id, device_id)) = parse_pci_ven_dev_from_path(&device_path)
                    && let Some(info) =
                        PcieDeviceInfo::from_pci_id(vendor_id, device_id, device_path)
                {
                    devices.push(info);
                }
            }
        }

        Ok(devices)
    }

    fn is_win32_code(err: &windows::core::Error, expected: WIN32_ERROR) -> bool {
        err.code() == expected.to_hresult()
    }

    fn map_win32_error(op: &str, err: windows::core::Error) -> PcieRadioError {
        if is_win32_code(&err, ERROR_DEVICE_NOT_CONNECTED)
            || is_win32_code(&err, ERROR_GEN_FAILURE)
            || is_win32_code(&err, ERROR_NO_SUCH_DEVICE)
            || is_win32_code(&err, ERROR_NOT_READY)
        {
            PcieRadioError::Disconnected(format!("{op}: {err}"))
        } else {
            PcieRadioError::Transport(format!("{op}: {err}"))
        }
    }
}

#[cfg(windows)]
pub use platform::{WinRegProxyEnumerator, WinRegProxyTransport};

#[cfg(not(windows))]
mod stub {
    use crate::device::PcieDeviceInfo;
    use crate::error::{PcieRadioError, Result};
    use crate::regproxy::{RegProxyEnumerator, RegProxyTransport};

    /// Non-Windows placeholder enumerator (`regproxy` UMDF 2 is Windows-only; use `--mock` on macOS/Linux).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinRegProxyEnumerator;

    impl WinRegProxyEnumerator {
        /// Creates a new [`WinRegProxyEnumerator`].
        pub const fn new() -> Self {
            Self
        }
    }

    impl RegProxyEnumerator for WinRegProxyEnumerator {
        fn enumerate(&self) -> Result<Vec<PcieDeviceInfo>> {
            Ok(Vec::new())
        }

        fn open_path(&self, device_path: &str) -> Result<Box<dyn RegProxyTransport>> {
            Err(PcieRadioError::Transport(format!(
                "UMDF regproxy is only available on Windows (cannot open '{device_path}')"
            )))
        }
    }
}

#[cfg(not(windows))]
pub use stub::WinRegProxyEnumerator;

#[cfg(test)]
mod tests {
    use super::awe_slab::{
        AWE_LARGE_BLOCK_BYTES, AWE_LIMIT_4GIB, AWE_PAGE_BYTES, AweBlockBackend, AweMappedBlock,
        AweSlabPool, choose_awe_pfns, select_contiguous_4k_runs,
    };
    use crate::error::{PcieRadioError, Result};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockAweState {
        available_pfns: Vec<usize>,
        released_events: Vec<(usize, bool)>, // (pfn, was_zeroed)
        owned_buffers: HashMap<usize, Vec<u8>>,
    }

    struct MockAweBackend {
        state: Arc<Mutex<MockAweState>>,
    }

    impl AweBlockBackend for MockAweBackend {
        fn allocate_blocks(
            &mut self,
            needed: usize,
            _min_block_bytes: usize,
        ) -> Result<Vec<AweMappedBlock>> {
            let mut st = self.state.lock().unwrap();
            let (kept, excess) = choose_awe_pfns(&st.available_pfns, needed);
            st.available_pfns = excess;
            if kept.is_empty() {
                return Err(PcieRadioError::Dma("no mock AWE blocks left".to_string()));
            }
            let mut blocks = Vec::with_capacity(kept.len());
            for pfn in kept {
                let mut backing = vec![0xAAu8; AWE_LARGE_BLOCK_BYTES];
                let ptr = backing.as_mut_ptr();
                st.owned_buffers.insert(pfn, backing);
                blocks.push(AweMappedBlock {
                    pfn,
                    pfns: vec![pfn],
                    phys_base: (pfn as u64) * (AWE_PAGE_BYTES as u64),
                    va_ptr: ptr,
                    len: AWE_LARGE_BLOCK_BYTES,
                    mapped_entries: 1,
                    next_offset: 0,
                    live_allocs: 0,
                });
            }
            Ok(blocks)
        }

        fn release_block(&mut self, block: AweMappedBlock) {
            let mut st = self.state.lock().unwrap();
            let was_zeroed = st
                .owned_buffers
                .remove(&block.pfn)
                .is_some_and(|buf| buf.iter().all(|&b| b == 0));
            st.released_events.push((block.pfn, was_zeroed));
        }
    }

    #[test]
    fn awe_pfn_selection_prefers_below_4gib_then_below_64gib_and_rejects_above_1tib() {
        let pfn_18gib = (18usize << 30) / AWE_PAGE_BYTES;
        let pfn_2gib = (2usize << 30) / AWE_PAGE_BYTES;
        let pfn_1gib = (1usize << 30) / AWE_PAGE_BYTES;
        let pfn_500gib = (500usize << 30) / AWE_PAGE_BYTES;
        let pfn_2tib = (2usize << 40) / AWE_PAGE_BYTES;

        let (kept, excess) =
            choose_awe_pfns(&[pfn_18gib, pfn_2tib, pfn_2gib, pfn_500gib, pfn_1gib], 3);
        assert_eq!(kept, vec![pfn_1gib, pfn_2gib, pfn_18gib]);
        assert!(excess.contains(&pfn_500gib));
        assert!(excess.contains(&pfn_2tib));
        assert_eq!(excess.len(), 2);
    }

    #[test]
    fn awe_slab_prefers_low_4gib_for_tx_rings_never_straddles_and_zeroes_on_release() {
        let pfn_high = (20usize << 30) / AWE_PAGE_BYTES; // 20 GiB (< 64 GiB)
        let pfn_low = (1usize << 30) / AWE_PAGE_BYTES; // 1 GiB (< 4 GiB)
        let pfn_extra = (24usize << 30) / AWE_PAGE_BYTES; // 24 GiB

        let state = Arc::new(Mutex::new(MockAweState {
            available_pfns: vec![pfn_high, pfn_low, pfn_extra],
            ..Default::default()
        }));
        let mut pool = AweSlabPool::new(MockAweBackend {
            state: Arc::clone(&state),
        });

        // Simulate RTL8852CE's 4 rings (ACH0, CH8, CH12, RXQ): 4 KiB desc + 512 KiB data each.
        let mut handles = Vec::new();
        for ring_idx in 0..4u32 {
            let desc = pool.alloc_dma(4096, 4096, 0).unwrap();
            let data = pool.alloc_dma(512 * 1024, 4096, 0).unwrap();
            assert_eq!(desc.device_addr % 4096, 0);
            assert_eq!(data.device_addr % 4096, 0);
            // Must never straddle a 2 MiB boundary.
            assert_eq!(
                desc.device_addr / (AWE_LARGE_BLOCK_BYTES as u64),
                (desc.device_addr + desc.size as u64 - 1) / (AWE_LARGE_BLOCK_BYTES as u64)
            );
            assert_eq!(
                data.device_addr / (AWE_LARGE_BLOCK_BYTES as u64),
                (data.device_addr + data.size as u64 - 1) / (AWE_LARGE_BLOCK_BYTES as u64)
            );
            // ACH0, CH8, CH12 (first 3 rings = 1548 KiB) must all sit strictly < 4 GiB.
            if ring_idx < 3 {
                assert!(
                    data.device_addr + data.size as u64 <= AWE_LIMIT_4GIB,
                    "TX/H2C ring {ring_idx} payload should sit < 4 GiB, got {:#x}",
                    data.device_addr
                );
            }
            // Verify write_dma / read_dma roundtrip and bounds check.
            let payload = [0x5Au8, ring_idx as u8, 0xC8, 0x52];
            assert_eq!(pool.write_dma(data.handle, 128, &payload).unwrap(), 4);
            let mut readback = [0u8; 4];
            assert_eq!(pool.read_dma(data.handle, 128, &mut readback).unwrap(), 4);
            assert_eq!(readback, payload);
            assert!(
                pool.read_dma(data.handle, data.size - 2, &mut readback)
                    .is_err()
            );
            handles.push(desc.handle);
            handles.push(data.handle);
        }

        assert_eq!(pool.block_count(), 2);
        assert_eq!(pool.active_alloc_count(), 8);

        // Freeing one handle works and rejects double-free.
        pool.free_dma(handles[0]).unwrap();
        assert!(pool.free_dma(handles[0]).is_err());

        // `zero_and_release_all` zeroes every byte via `write_volatile` before releasing blocks.
        pool.zero_and_release_all();
        assert_eq!(pool.block_count(), 0);
        assert_eq!(pool.active_alloc_count(), 0);

        let st = state.lock().unwrap();
        assert_eq!(st.released_events.len(), 2);
        assert!(
            st.released_events.iter().all(|&(_, zeroed)| zeroed),
            "every released AWE 2 MiB block must be volatile-zeroed before OS release"
        );
    }

    #[test]
    fn awe_slab_strict_32bit_rejects_above_4gib_and_accepts_below_4gib() {
        let pfn_high1 = (16usize << 30) / AWE_PAGE_BYTES;
        let pfn_high2 = (20usize << 30) / AWE_PAGE_BYTES;

        // 1. When only >= 4 GiB blocks exist, strict 32-bit pool fails closed and releases them.
        let high_only_state = Arc::new(Mutex::new(MockAweState {
            available_pfns: vec![pfn_high1, pfn_high2],
            ..Default::default()
        }));
        let mut high_pool = AweSlabPool::new_strict_32bit(MockAweBackend {
            state: Arc::clone(&high_only_state),
        });
        assert!(high_pool.alloc_dma(4096, 4096, 0).is_err());
        assert_eq!(high_pool.block_count(), 0);
        assert_eq!(high_only_state.lock().unwrap().released_events.len(), 2);

        // 2. When one < 4 GiB block and one >= 4 GiB block exist, only the < 4 GiB block is kept.
        let pfn_low = (2usize << 30) / AWE_PAGE_BYTES;
        let mixed_state = Arc::new(Mutex::new(MockAweState {
            available_pfns: vec![pfn_high1, pfn_low],
            ..Default::default()
        }));
        let mut mixed_pool = AweSlabPool::new_strict_32bit(MockAweBackend {
            state: Arc::clone(&mixed_state),
        });
        let alloc = mixed_pool.alloc_dma(4096, 4096, 0).unwrap();
        assert!(alloc.device_addr + alloc.size as u64 <= AWE_LIMIT_4GIB);
        assert_eq!(mixed_pool.block_count(), 1);
        mixed_pool.zero_and_release_all();
    }

    #[test]
    fn select_contiguous_4k_runs_prefers_below_4gib_splits_and_leaks_zero_pfns() {
        let pfn_high = (8usize << 30) / AWE_PAGE_BYTES;
        let candidates = vec![
            pfn_high,
            pfn_high + 1,
            pfn_high + 2,
            0x0200,
            0x0201,
            0x0202,
            0x0203, // 4-page run < 4 GiB
            0x0100,
            0x0101, // 2-page run < 4 GiB
            0x0300, // 1-page run < 4 GiB
        ];

        // Strict < 4 GiB, min 2 pages, max 3 pages per run:
        // [0x200..0x203] splits into [0x200, 0x201, 0x202] + [0x203] (dropped < 2),
        // [0x100, 0x101] kept, [0x300] dropped, high PFNs rejected.
        let (kept, excess) = select_contiguous_4k_runs(&candidates, 8, 2, 3, 16, true);
        assert_eq!(
            kept,
            vec![vec![0x0200, 0x0201, 0x0202], vec![0x0100, 0x0101]]
        );
        let kept_count: usize = kept.iter().map(Vec::len).sum();
        assert_eq!(kept_count + excess.len(), candidates.len());
        assert!(excess.contains(&pfn_high));
        assert!(excess.contains(&0x0203));
        assert!(excess.contains(&0x0300));
    }

    struct MockWin10FourKBackend {
        runs: Vec<Vec<usize>>,
        owned: HashMap<usize, Vec<u8>>,
        released: usize,
    }

    impl AweBlockBackend for MockWin10FourKBackend {
        fn allocate_blocks(
            &mut self,
            needed: usize,
            min_block_bytes: usize,
        ) -> Result<Vec<AweMappedBlock>> {
            let min_pages = min_block_bytes.div_ceil(AWE_PAGE_BYTES).max(1);
            let mut out = Vec::new();
            let mut remaining = Vec::new();
            for run in std::mem::take(&mut self.runs) {
                if out.len() < needed.max(4) && run.len() >= min_pages {
                    let len = run.len() * AWE_PAGE_BYTES;
                    let mut buf = vec![0xCCu8; len];
                    let ptr = buf.as_mut_ptr();
                    let base = run[0];
                    self.owned.insert(base, buf);
                    out.push(AweMappedBlock {
                        pfn: base,
                        pfns: run.clone(),
                        phys_base: (base as u64) * (AWE_PAGE_BYTES as u64),
                        va_ptr: ptr,
                        len,
                        mapped_entries: run.len(),
                        next_offset: 0,
                        live_allocs: 0,
                    });
                } else {
                    remaining.push(run);
                }
            }
            self.runs = remaining;
            if out.is_empty() {
                return Err(PcieRadioError::Dma("no 4 KiB runs available".to_string()));
            }
            Ok(out)
        }

        fn release_block(&mut self, block: AweMappedBlock) {
            if let Some(buf) = self.owned.remove(&block.pfn) {
                assert!(buf.iter().all(|&b| b == 0));
            }
            self.released += 1;
        }
    }

    #[test]
    fn awe_slab_strict_32bit_handles_win10_single_page_4k_blocks() {
        // Simulate fragmented Windows 10 RAM yielding 40 disjoint 4 KiB pages < 4 GiB.
        let runs: Vec<Vec<usize>> = (0..40usize).map(|i| vec![0x1000 + i * 7]).collect();
        let mut pool = AweSlabPool::new_strict_32bit(MockWin10FourKBackend {
            runs,
            owned: HashMap::new(),
            released: 0,
        });

        let mut handles = Vec::new();
        for _ in 0..32 {
            let alloc = pool.alloc_dma(4096, 4096, 0).unwrap();
            assert_eq!(alloc.device_addr % 4096, 0);
            assert!(alloc.device_addr + alloc.size as u64 <= AWE_LIMIT_4GIB);
            handles.push(alloc.handle);
        }
        assert_eq!(pool.active_alloc_count(), 32);
        // Compact 2 KiB descriptor rings also pack cleanly.
        let ring = pool.alloc_dma(2048, 256, 0).unwrap();
        assert!(ring.device_addr + ring.size as u64 <= AWE_LIMIT_4GIB);
        pool.zero_and_release_all();
        assert_eq!(pool.block_count(), 0);
    }
}
