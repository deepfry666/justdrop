//! Lock-free Single-Producer Single-Consumer (SPSC) ring buffer over portable shared memory.
//!
//! Designed for JustDrop's **4 MiB TX + 4 MiB RX** (`DEFAULT_RING_CAPACITY = 4 MiB`) cross-process
//! data plane between `justdrop-service` and isolated radio backend processes (`justdrop-radio-usb`,
//! future PCIe plugins), while running identically on heap memory on macOS/Linux for hardware-free CI.

use crate::control::shm_event_name_for;
use crate::error::{RadioError, Result};
use crate::frame::{FrameMeta, RadioFrame, FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD_LEN};
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Default per-direction SPSC ring capacity: **4 MiB** (4 MiB TX + 4 MiB RX = 8 MiB total).
pub const DEFAULT_RING_CAPACITY: usize = 4 * 1024 * 1024;

/// Minimum allowed ring buffer data capacity (must be a power of two).
pub const MIN_RING_CAPACITY: usize = 1024;

/// Maximum allowed ring buffer data capacity (64 MiB safety ceiling against corrupt SHM headers).
pub const MAX_RING_CAPACITY: usize = 64 * 1024 * 1024;

/// Magic signature in the shared-memory ring control block (`"JDRB"` in ASCII).
pub const RING_SHM_MAGIC: u32 = 0x4A44_5242;

/// Layout version of the shared-memory ring header.
pub const RING_SHM_VERSION: u32 = 1;

/// Fixed size of the cache-line-padded SPSC header preceding the circular byte buffer (256 bytes).
pub const RING_HEADER_SIZE: usize = 256;

/// Bit flag in `SignalLine::flags` indicating the consumer's downstream data TX queue is
/// currently backpressured (`RadioError::RingFull`).
const RING_FLAG_BACKPRESSURE: u32 = 1 << 0;

const RECORD_ALIGN: usize = 8;

#[inline]
const fn align_up_8(len: usize) -> usize {
    (len + (RECORD_ALIGN - 1)) & !(RECORD_ALIGN - 1)
}

/// Computes the exact 8-byte-aligned ring record size (32-byte header + payload + padding)
/// occupied in the SPSC shared-memory buffer by a frame with `payload_len` bytes.
#[inline]
pub const fn encoded_record_len(payload_len: usize) -> usize {
    align_up_8(FRAME_HEADER_SIZE + payload_len)
}

#[repr(C, align(64))]
struct HeaderMetaLine {
    magic: u32,
    version: u32,
    capacity: u64,
    mask: u64,
    _pad: [u8; 40],
}

#[repr(C, align(64))]
struct ProducerLine {
    write_pos: AtomicU64,
    pushed_frames: AtomicU64,
    pushed_bytes: AtomicU64,
    drop_count: AtomicU64,
    overrun_count: AtomicU64,
    _pad: [u8; 24],
}

#[repr(C, align(64))]
struct ConsumerLine {
    read_pos: AtomicU64,
    popped_frames: AtomicU64,
    popped_bytes: AtomicU64,
    corrupt_count: AtomicU64,
    _pad: [u8; 32],
}

#[repr(C, align(64))]
struct SignalLine {
    producer_waiting: AtomicU32,
    consumer_waiting: AtomicU32,
    flags: AtomicU32,
    _pad: [u8; 52],
}

#[repr(C, align(64))]
struct RingHeader {
    meta: HeaderMetaLine,
    producer: ProducerLine,
    consumer: ConsumerLine,
    signal: SignalLine,
}

const _: () = {
    assert!(std::mem::size_of::<HeaderMetaLine>() == 64);
    assert!(std::mem::size_of::<ProducerLine>() == 64);
    assert!(std::mem::size_of::<ConsumerLine>() == 64);
    assert!(std::mem::size_of::<SignalLine>() == 64);
    assert!(std::mem::size_of::<RingHeader>() == RING_HEADER_SIZE);
    assert!(std::mem::align_of::<RingHeader>() == 64);
};

/// Snapshot of atomic counters and utilization for an SPSC ring buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RingStats {
    /// Total frames successfully enqueued by the producer.
    pub pushed_frames: u64,
    /// Total payload bytes enqueued by the producer.
    pub pushed_bytes: u64,
    /// Total frames successfully dequeued by the consumer.
    pub popped_frames: u64,
    /// Total payload bytes dequeued by the consumer.
    pub popped_bytes: u64,
    /// Total frames rejected due to ring-full backpressure.
    pub drop_count: u64,
    /// Total overrun events observed.
    pub overrun_count: u64,
    /// Total corrupt records skipped on the consumer side.
    pub corrupt_count: u64,
    /// Current unread bytes residing in the ring.
    pub used_bytes: usize,
    /// Current free bytes available for new records.
    pub free_bytes: usize,
    /// Configured ring data capacity in bytes.
    pub capacity: usize,
}

// ---------------------------------------------------------------------------
// Portable signaling primitive (Windows Event on Windows, Condvar elsewhere)
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
mod signal {
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    pub struct RingSignal {
        signaled: Mutex<bool>,
        cv: Condvar,
    }

    impl RingSignal {
        pub fn new() -> Self {
            Self {
                signaled: Mutex::new(false),
                cv: Condvar::new(),
            }
        }

        pub fn notify(&self) {
            if let Ok(mut guard) = self.signaled.lock() {
                *guard = true;
                self.cv.notify_one();
            }
        }

        pub fn wait_timeout(&self, timeout: Duration) -> bool {
            let Ok(mut guard) = self.signaled.lock() else {
                return false;
            };
            if *guard {
                *guard = false;
                return true;
            }
            let Ok((mut guard, _)) = self.cv.wait_timeout(guard, timeout) else {
                return false;
            };
            if *guard {
                *guard = false;
                true
            } else {
                false
            }
        }
    }
}

#[cfg(windows)]
mod signal {
    use crate::error::{RadioError, Result};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    };

    /// Standard Win32 `SYNCHRONIZE` access right (`0x0010_0000`).
    const SYNCHRONIZE_RIGHT: u32 = 0x0010_0000;

    pub struct RingSignal {
        handle: HANDLE,
    }

    // SAFETY: Win32 Event handles are kernel objects safe to signal/wait across threads.
    unsafe impl Send for RingSignal {}
    unsafe impl Sync for RingSignal {}

    impl RingSignal {
        pub fn new_anonymous() -> Result<Self> {
            // SAFETY: Creating an unnamed auto-reset event with default security attributes.
            let handle = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
            if handle.is_null() {
                return Err(RadioError::Io(std::io::Error::last_os_error()));
            }
            Ok(Self { handle })
        }

        pub fn create_named(name: &str) -> Result<Self> {
            let wide: Vec<u16> = OsStr::new(name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: Creating a named auto-reset event with a NUL-terminated UTF-16 name.
            let handle = unsafe { CreateEventW(ptr::null(), 0, 0, wide.as_ptr()) };
            if handle.is_null() {
                return Err(RadioError::Io(std::io::Error::last_os_error()));
            }
            Ok(Self { handle })
        }

        pub fn open_named(name: &str) -> Result<Self> {
            let wide: Vec<u16> = OsStr::new(name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: Opening an existing named event with wait + set permissions.
            let handle =
                unsafe { OpenEventW(SYNCHRONIZE_RIGHT | EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
            if handle.is_null() {
                return Err(RadioError::Io(std::io::Error::last_os_error()));
            }
            Ok(Self { handle })
        }

        pub fn notify(&self) {
            // SAFETY: `self.handle` is a valid Win32 Event handle owned by this struct.
            unsafe {
                let _ = SetEvent(self.handle);
            }
        }

        pub fn wait_timeout(&self, timeout: Duration) -> bool {
            let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            // SAFETY: `self.handle` is a valid Win32 Event handle.
            let rc = unsafe { WaitForSingleObject(self.handle, ms) };
            rc == WAIT_OBJECT_0
        }
    }

    impl Drop for RingSignal {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: Closing our owned Win32 Event handle once on drop.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Portable Shared Memory Backing
// ---------------------------------------------------------------------------

enum ShmBacking {
    Heap {
        ptr: NonNull<u8>,
        layout: Layout,
    },
    #[cfg(windows)]
    WindowsFileMapping {
        mapping: windows_sys::Win32::Foundation::HANDLE,
        view: windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS,
        ptr: NonNull<u8>,
    },
}

// SAFETY: The raw pointer targets a fixed heap or OS-mapped shared region whose lifetime
// spans the `Arc<ShmInner>`. Concurrent access is synchronized exclusively through atomic
// Acquire/Release indices in `RingHeader`.
unsafe impl Send for ShmBacking {}
unsafe impl Sync for ShmBacking {}

impl ShmBacking {
    fn as_ptr(&self) -> *mut u8 {
        match self {
            Self::Heap { ptr, .. } => ptr.as_ptr(),
            #[cfg(windows)]
            Self::WindowsFileMapping { ptr, .. } => ptr.as_ptr(),
        }
    }
}

impl Drop for ShmBacking {
    fn drop(&mut self) {
        match self {
            Self::Heap { ptr, layout } => {
                // SAFETY: `ptr` was allocated with `alloc_zeroed(*layout)` in `ShmRegion::create_in_memory`.
                unsafe {
                    dealloc(ptr.as_ptr(), *layout);
                }
            }
            #[cfg(windows)]
            Self::WindowsFileMapping { mapping, view, .. } => {
                use windows_sys::Win32::Foundation::CloseHandle;
                use windows_sys::Win32::System::Memory::UnmapViewOfFile;
                // SAFETY: Unmapping the view and closing the FileMapping handle created/opened by us.
                unsafe {
                    if !view.Value.is_null() {
                        let _ = UnmapViewOfFile(*view);
                    }
                    if !mapping.is_null() {
                        let _ = CloseHandle(*mapping);
                    }
                }
            }
        }
    }
}

struct ShmInner {
    backing: ShmBacking,
    capacity: usize,
    mask: u64,
    signal: signal::RingSignal,
    #[cfg(not(windows))]
    registered_name: Option<String>,
}

#[cfg(not(windows))]
impl Drop for ShmInner {
    fn drop(&mut self) {
        if let Some(ref name) = self.registered_name {
            if let Ok(mut reg) = named_shm_registry().lock() {
                // Remove only if the registry entry has no remaining strong references.
                if let Some(weak) = reg.get(name) {
                    if weak.strong_count() == 0 {
                        reg.remove(name);
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn named_shm_registry(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, std::sync::Weak<ShmInner>>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock, Weak};
    static REGISTRY: OnceLock<Mutex<HashMap<String, Weak<ShmInner>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

impl ShmInner {
    #[inline]
    fn header(&self) -> &RingHeader {
        // SAFETY: `backing` is at least 64-byte aligned, has length `RING_HEADER_SIZE + capacity`,
        // and was initialized as a valid `RingHeader` before sharing.
        unsafe { &*(self.backing.as_ptr() as *const RingHeader) }
    }

    #[inline]
    fn data_ptr(&self) -> *mut u8 {
        // SAFETY: `RING_HEADER_SIZE` is strictly within the mapped/allocated region.
        unsafe { self.backing.as_ptr().add(RING_HEADER_SIZE) }
    }

    fn stats(&self) -> RingStats {
        let h = self.header();
        let write_pos = h.producer.write_pos.load(Ordering::Acquire);
        let read_pos = h.consumer.read_pos.load(Ordering::Acquire);
        let used_clamped = write_pos.wrapping_sub(read_pos).min(self.capacity as u64) as usize;
        RingStats {
            pushed_frames: h.producer.pushed_frames.load(Ordering::Relaxed),
            pushed_bytes: h.producer.pushed_bytes.load(Ordering::Relaxed),
            popped_frames: h.consumer.popped_frames.load(Ordering::Relaxed),
            popped_bytes: h.consumer.popped_bytes.load(Ordering::Relaxed),
            drop_count: h.producer.drop_count.load(Ordering::Relaxed),
            overrun_count: h.producer.overrun_count.load(Ordering::Relaxed),
            corrupt_count: h.consumer.corrupt_count.load(Ordering::Relaxed),
            used_bytes: used_clamped,
            free_bytes: self.capacity.saturating_sub(used_clamped),
            capacity: self.capacity,
        }
    }

    #[inline]
    fn available_read_bytes(&self) -> usize {
        let h = self.header();
        let write_pos = h.producer.write_pos.load(Ordering::Acquire);
        let read_pos = h.consumer.read_pos.load(Ordering::Acquire);
        write_pos.wrapping_sub(read_pos).min(self.capacity as u64) as usize
    }

    #[inline]
    fn pending_frames(&self) -> u64 {
        let h = self.header();
        let write_pos = h.producer.write_pos.load(Ordering::Acquire);
        let read_pos = h.consumer.read_pos.load(Ordering::Acquire);
        if write_pos == read_pos {
            return 0;
        }
        let pushed = h.producer.pushed_frames.load(Ordering::Relaxed);
        let popped = h.consumer.popped_frames.load(Ordering::Relaxed);
        let corrupt = h.consumer.corrupt_count.load(Ordering::Relaxed);
        pushed.saturating_sub(popped.saturating_add(corrupt))
    }

    #[inline]
    fn set_backpressure(&self, active: bool) {
        let flags = &self.header().signal.flags;
        if active {
            flags.fetch_or(RING_FLAG_BACKPRESSURE, Ordering::Release);
        } else {
            flags.fetch_and(!RING_FLAG_BACKPRESSURE, Ordering::Release);
        }
    }

    #[inline]
    fn is_backpressured(&self) -> bool {
        (self.header().signal.flags.load(Ordering::Acquire) & RING_FLAG_BACKPRESSURE) != 0
    }
}

fn validate_capacity(capacity: usize) -> Result<()> {
    if !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity) || !capacity.is_power_of_two() {
        return Err(RadioError::InvalidRingLayout(format!(
            "ring capacity must be a power of two in {MIN_RING_CAPACITY}..={MAX_RING_CAPACITY}, got {capacity}"
        )));
    }
    Ok(())
}

/// Initializes a freshly allocated zeroed region with a valid [`RingHeader`].
///
/// # Safety
/// `base` must point to a writable, 64-byte-aligned region of at least `RING_HEADER_SIZE + capacity` bytes.
unsafe fn init_ring_header(base: *mut u8, capacity: usize) {
    ptr::write_bytes(base, 0, RING_HEADER_SIZE);
    let hdr = &mut *(base as *mut RingHeader);
    hdr.meta.magic = RING_SHM_MAGIC;
    hdr.meta.version = RING_SHM_VERSION;
    hdr.meta.capacity = capacity as u64;
    hdr.meta.mask = (capacity - 1) as u64;
}

/// Validates an existing shared-memory [`RingHeader`] and returns its validated capacity.
///
/// # Safety
/// `base` must point to a readable, 64-byte-aligned region of at least `RING_HEADER_SIZE` bytes.
unsafe fn validate_existing_header(base: *const u8) -> Result<usize> {
    let hdr = &*(base as *const RingHeader);
    if hdr.meta.magic != RING_SHM_MAGIC {
        return Err(RadioError::InvalidMagic {
            expected: RING_SHM_MAGIC,
            actual: hdr.meta.magic,
        });
    }
    if hdr.meta.version != RING_SHM_VERSION {
        return Err(RadioError::InvalidRingLayout(format!(
            "unsupported ring layout version: expected {RING_SHM_VERSION}, got {}",
            hdr.meta.version
        )));
    }
    if hdr.meta.capacity < MIN_RING_CAPACITY as u64 || hdr.meta.capacity > MAX_RING_CAPACITY as u64
    {
        return Err(RadioError::InvalidRingLayout(format!(
            "ring capacity {} out of allowed bounds {MIN_RING_CAPACITY}..={MAX_RING_CAPACITY}",
            hdr.meta.capacity
        )));
    }
    let capacity = hdr.meta.capacity as usize;
    validate_capacity(capacity)?;
    if hdr.meta.mask != (capacity as u64 - 1) {
        return Err(RadioError::InvalidRingLayout(
            "corrupted ring capacity mask".to_string(),
        ));
    }
    Ok(capacity)
}

/// Portable shared-memory region hosting a single SPSC ring buffer.
///
/// - On Windows (`#[cfg(windows)]`), [`ShmRegion::create_named`] and [`ShmRegion::open_named`]
///   use native Win32 FileMapping + named Event objects for cross-process zero-copy IPC.
/// - On macOS/Linux (`#[cfg(not(windows))]`), [`ShmRegion`] uses 64-byte-aligned heap memory
///   and an in-process named registry + `Condvar` so the full data plane runs in CI everywhere.
pub struct ShmRegion {
    inner: Arc<ShmInner>,
}

impl ShmRegion {
    /// Creates an anonymous in-memory shared region with [`DEFAULT_RING_CAPACITY`] (4 MiB).
    pub fn create_default() -> Result<Self> {
        Self::create_in_memory(DEFAULT_RING_CAPACITY)
    }

    /// Creates an anonymous in-memory shared region with the specified power-of-two `capacity`.
    pub fn create_in_memory(capacity: usize) -> Result<Self> {
        validate_capacity(capacity)?;
        let total = RING_HEADER_SIZE
            .checked_add(capacity)
            .ok_or_else(|| RadioError::InvalidRingLayout("ring size overflow".to_string()))?;
        let layout = Layout::from_size_align(total, 64)
            .map_err(|e| RadioError::InvalidRingLayout(e.to_string()))?;

        // SAFETY: `layout` has non-zero size and 64-byte alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)
            .ok_or_else(|| RadioError::InvalidRingLayout("allocation failed".to_string()))?;

        // SAFETY: `ptr` owns `total` writable, 64-byte-aligned bytes.
        unsafe {
            init_ring_header(ptr.as_ptr(), capacity);
        }

        #[cfg(windows)]
        let sig = signal::RingSignal::new_anonymous()?;
        #[cfg(not(windows))]
        let sig = signal::RingSignal::new();

        Ok(Self {
            inner: Arc::new(ShmInner {
                backing: ShmBacking::Heap { ptr, layout },
                capacity,
                mask: (capacity - 1) as u64,
                signal: sig,
                #[cfg(not(windows))]
                registered_name: None,
            }),
        })
    }

    /// Creates a named shared-memory ring region using the default paired event name
    /// (`"<name>.Event"`, matching [`crate::control::shm_event_name_for`]).
    #[cfg(not(windows))]
    pub fn create_named(name: &str, capacity: usize) -> Result<Self> {
        Self::create_named_with_event(name, &shm_event_name_for(name), capacity)
    }

    /// Creates a named shared-memory ring region with an explicit event name.
    ///
    /// On non-Windows platforms, registers an aligned heap region in the in-process registry
    /// and rejects duplicate live registrations to prevent silently overwriting an active ring.
    #[cfg(not(windows))]
    pub fn create_named_with_event(name: &str, _event_name: &str, capacity: usize) -> Result<Self> {
        if name.is_empty() {
            return Err(RadioError::InvalidRadioId(
                "shared memory name cannot be empty".to_string(),
            ));
        }
        validate_capacity(capacity)?;
        let total = RING_HEADER_SIZE
            .checked_add(capacity)
            .ok_or_else(|| RadioError::InvalidRingLayout("ring size overflow".to_string()))?;

        let mut reg = named_shm_registry()
            .lock()
            .map_err(|_| RadioError::InvalidRingLayout("registry lock poisoned".to_string()))?;
        if let Some(existing) = reg.get(name) {
            if existing.strong_count() > 0 {
                return Err(RadioError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("SHM region '{name}' already exists"),
                )));
            }
        }

        let layout = Layout::from_size_align(total, 64)
            .map_err(|e| RadioError::InvalidRingLayout(e.to_string()))?;

        // SAFETY: `layout` is non-zero and 64-byte aligned.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)
            .ok_or_else(|| RadioError::InvalidRingLayout("allocation failed".to_string()))?;
        // SAFETY: `ptr` owns `total` writable bytes.
        unsafe {
            init_ring_header(ptr.as_ptr(), capacity);
        }

        let inner = Arc::new(ShmInner {
            backing: ShmBacking::Heap { ptr, layout },
            capacity,
            mask: (capacity - 1) as u64,
            signal: signal::RingSignal::new(),
            registered_name: Some(name.to_string()),
        });

        reg.insert(name.to_string(), Arc::downgrade(&inner));

        Ok(Self { inner })
    }

    /// Opens an existing named shared-memory ring region created by another endpoint.
    #[cfg(not(windows))]
    pub fn open_named(name: &str) -> Result<Self> {
        Self::open_named_with_event(name, &shm_event_name_for(name))
    }

    /// Opens an existing named shared-memory ring region with an explicit event name.
    #[cfg(not(windows))]
    pub fn open_named_with_event(name: &str, _event_name: &str) -> Result<Self> {
        let reg = named_shm_registry()
            .lock()
            .map_err(|_| RadioError::InvalidRingLayout("registry lock poisoned".to_string()))?;
        let weak = reg.get(name).ok_or_else(|| {
            RadioError::InvalidRingLayout(format!("SHM region '{name}' not found"))
        })?;
        let inner = weak
            .upgrade()
            .ok_or_else(|| RadioError::InvalidRingLayout(format!("SHM region '{name}' closed")))?;
        // SAFETY: `inner.backing` holds a valid initialized ring header.
        unsafe {
            let _ = validate_existing_header(inner.backing.as_ptr())?;
        }
        Ok(Self { inner })
    }

    /// Creates a named shared-memory ring region backed by Win32 FileMapping + Event,
    /// using the default paired event name (`"<name>.Event"`, matching [`crate::control::shm_event_name_for`]).
    #[cfg(windows)]
    pub fn create_named(name: &str, capacity: usize) -> Result<Self> {
        Self::create_named_with_event(name, &shm_event_name_for(name), capacity)
    }

    /// Creates a named shared-memory ring region backed by Win32 FileMapping + explicit named Event.
    ///
    /// Fails with `AlreadyExists` if a FileMapping with `name` already exists so an active ring
    /// header cannot be silently overwritten.
    #[cfg(windows)]
    pub fn create_named_with_event(name: &str, event_name: &str, capacity: usize) -> Result<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::System::Memory::{
            CreateFileMappingW, MapViewOfFile, FILE_MAP_ALL_ACCESS, PAGE_READWRITE,
        };

        if name.is_empty() || event_name.is_empty() {
            return Err(RadioError::InvalidRadioId(
                "shared memory and event names cannot be empty".to_string(),
            ));
        }
        validate_capacity(capacity)?;
        let total = RING_HEADER_SIZE
            .checked_add(capacity)
            .ok_or_else(|| RadioError::InvalidRingLayout("ring size overflow".to_string()))?;
        let size_high = ((total as u64) >> 32) as u32;
        let size_low = (total as u64 & 0xFFFF_FFFF) as u32;

        let wide: Vec<u16> = OsStr::new(name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: Creating a pagefile-backed named mapping with validated non-zero size.
        let mapping = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                ptr::null(),
                PAGE_READWRITE,
                size_high,
                size_low,
                wide.as_ptr(),
            )
        };
        if mapping.is_null() {
            return Err(RadioError::Io(std::io::Error::last_os_error()));
        }

        // Reject creating over an already-live mapping so an active ring header is never wiped.
        // SAFETY: Reading thread-local Win32 error immediately after CreateFileMappingW.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(mapping);
            }
            return Err(RadioError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("Win32 FileMapping '{name}' already exists"),
            )));
        }

        // SAFETY: Mapping the entire `total`-byte region for read/write access.
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, total) };
        let Some(ptr) = NonNull::new(view.Value as *mut u8) else {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(mapping);
            }
            return Err(RadioError::Io(err));
        };

        // SAFETY: Mapped view is page-aligned (>= 4096) and `total` writable bytes long.
        unsafe {
            init_ring_header(ptr.as_ptr(), capacity);
        }

        let backing = ShmBacking::WindowsFileMapping { mapping, view, ptr };
        let sig = signal::RingSignal::create_named(event_name)?;

        Ok(Self {
            inner: Arc::new(ShmInner {
                backing,
                capacity,
                mask: (capacity - 1) as u64,
                signal: sig,
            }),
        })
    }

    /// Opens an existing named Win32 FileMapping + default paired Event (`"<name>.Event"`).
    #[cfg(windows)]
    pub fn open_named(name: &str) -> Result<Self> {
        Self::open_named_with_event(name, &shm_event_name_for(name))
    }

    /// Opens an existing named Win32 FileMapping + explicit named Event created by the peer process.
    #[cfg(windows)]
    pub fn open_named_with_event(name: &str, event_name: &str) -> Result<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{
            MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        };

        if name.is_empty() || event_name.is_empty() {
            return Err(RadioError::InvalidRadioId(
                "shared memory and event names cannot be empty".to_string(),
            ));
        }
        let wide: Vec<u16> = OsStr::new(name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: Opening an existing named FileMapping for read/write.
        let mapping = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr()) };
        if mapping.is_null() {
            return Err(RadioError::Io(std::io::Error::last_os_error()));
        }

        // Map the header first to read and validate the configured capacity.
        // SAFETY: Mapping the initial 256-byte header.
        let hdr_view =
            unsafe { MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, RING_HEADER_SIZE) };
        if hdr_view.Value.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(mapping);
            }
            return Err(RadioError::Io(err));
        }

        let capacity_res = unsafe { validate_existing_header(hdr_view.Value as *const u8) };
        unsafe {
            let _ = UnmapViewOfFile(hdr_view);
        }
        let capacity = match capacity_res {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(mapping);
                }
                return Err(e);
            }
        };

        let total = match RING_HEADER_SIZE.checked_add(capacity) {
            Some(t) => t,
            None => {
                unsafe {
                    let _ = CloseHandle(mapping);
                }
                return Err(RadioError::InvalidRingLayout(
                    "ring size overflow".to_string(),
                ));
            }
        };
        // SAFETY: Mapping the full validated header + circular data region.
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, total) };
        let Some(ptr) = NonNull::new(view.Value as *mut u8) else {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(mapping);
            }
            return Err(RadioError::Io(err));
        };

        let backing = ShmBacking::WindowsFileMapping { mapping, view, ptr };
        let sig = signal::RingSignal::open_named(event_name)?;

        Ok(Self {
            inner: Arc::new(ShmInner {
                backing,
                capacity,
                mask: (capacity - 1) as u64,
                signal: sig,
            }),
        })
    }

    /// Returns the circular data region capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Returns a snapshot of ring statistics.
    pub fn stats(&self) -> RingStats {
        self.inner.stats()
    }

    /// Returns the number of unread encoded bytes currently queued in the ring.
    pub fn available_read_bytes(&self) -> usize {
        self.inner.available_read_bytes()
    }

    /// Returns the number of unread frames currently queued in the ring.
    pub fn pending_frames(&self) -> u64 {
        self.inner.pending_frames()
    }

    /// Splits this region into an exclusive `(RingProducer, RingConsumer)` SPSC pair.
    pub fn split(self) -> (RingProducer, RingConsumer) {
        let prod = RingProducer {
            inner: Arc::clone(&self.inner),
        };
        let cons = RingConsumer { inner: self.inner };
        (prod, cons)
    }

    /// Converts this handle into the sole producer endpoint (for cross-process IPC).
    pub fn into_producer(self) -> RingProducer {
        RingProducer { inner: self.inner }
    }

    /// Converts this handle into the sole consumer endpoint (for cross-process IPC).
    pub fn into_consumer(self) -> RingConsumer {
        RingConsumer { inner: self.inner }
    }
}

/// Exclusive single-producer write handle for an SPSC ring buffer.
pub struct RingProducer {
    inner: Arc<ShmInner>,
}

// Note: `RingProducer` is `Send` (can be moved to a TX thread) and intentionally `!Clone`.
// Calling push requires `&mut self`, enforcing single-producer discipline at compile time.

impl RingProducer {
    /// Returns the ring's data capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Returns a snapshot of current ring utilization and counters.
    pub fn stats(&self) -> RingStats {
        self.inner.stats()
    }

    /// Returns the number of unread encoded bytes currently sitting in the ring awaiting the consumer.
    pub fn available_read_bytes(&self) -> usize {
        self.inner.available_read_bytes()
    }

    /// Returns the number of unread frames currently queued in the ring awaiting the consumer.
    pub fn pending_frames(&self) -> u64 {
        self.inner.pending_frames()
    }

    /// Returns `true` if the peer consumer has signaled downstream data backpressure.
    pub fn is_backpressured(&self) -> bool {
        self.inner.is_backpressured()
    }

    /// Enqueues a single frame (`meta` + contiguous `payload`) into the ring buffer without blocking.
    ///
    /// Returns [`RadioError::RingFull`] on backpressure and increments the atomic `drop_count` /
    /// `overrun_count` counters.
    pub fn try_push(&mut self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        self.try_push_slices(meta, &[payload])
    }

    /// Enqueues a frame composed of scattered payload slices (e.g. 802.11 header + body) without
    /// intermediate allocation, computing CRC-32 across all slices and handling wrap-around cleanly.
    pub fn try_push_slices(&mut self, meta: &FrameMeta, payload_slices: &[&[u8]]) -> Result<()> {
        let (wire_header, payload_len, _crc) = meta.encode_wire_header_slices(payload_slices)?;
        let raw_len = FRAME_HEADER_SIZE + payload_len;
        let record_len = align_up_8(raw_len);
        let capacity = self.inner.capacity;

        if record_len > capacity {
            return Err(RadioError::FrameTooLarge {
                len: payload_len,
                max: capacity.saturating_sub(FRAME_HEADER_SIZE),
            });
        }

        let header = self.inner.header();
        let write_pos = header.producer.write_pos.load(Ordering::Relaxed);
        let read_pos = header.consumer.read_pos.load(Ordering::Acquire);
        let used_u64 = write_pos.wrapping_sub(read_pos);
        if used_u64 > capacity as u64 {
            return Err(RadioError::InvalidRingLayout(format!(
                "corrupted peer read_pos: used bytes ({used_u64}) exceeds capacity ({capacity})"
            )));
        }
        let used = used_u64 as usize;
        let free = capacity - used;

        if free < record_len {
            header.producer.drop_count.fetch_add(1, Ordering::Relaxed);
            header
                .producer
                .overrun_count
                .fetch_add(1, Ordering::Relaxed);
            return Err(RadioError::RingFull);
        }

        let mask = self.inner.mask;
        let data_base = self.inner.data_ptr();
        let mut cursor = write_pos;

        // SAFETY: `[write_pos .. write_pos + record_len)` is strictly disjoint from the consumer's
        // unread range `[read_pos .. write_pos)` because `record_len <= capacity - used`.
        unsafe {
            write_circular(data_base, capacity, mask, cursor, &wire_header);
            cursor = cursor.wrapping_add(FRAME_HEADER_SIZE as u64);

            for slice in payload_slices {
                if !slice.is_empty() {
                    write_circular(data_base, capacity, mask, cursor, slice);
                    cursor = cursor.wrapping_add(slice.len() as u64);
                }
            }

            let pad_len = record_len - raw_len;
            if pad_len > 0 {
                let zeros = [0u8; RECORD_ALIGN];
                write_circular(data_base, capacity, mask, cursor, &zeros[..pad_len]);
            }
        }

        let new_write_pos = write_pos.wrapping_add(record_len as u64);
        header
            .producer
            .pushed_frames
            .fetch_add(1, Ordering::Relaxed);
        header
            .producer
            .pushed_bytes
            .fetch_add(payload_len as u64, Ordering::Relaxed);

        // Publish the completed record to the consumer with Release ordering.
        header
            .producer
            .write_pos
            .store(new_write_pos, Ordering::Release);

        // Full barrier pairs with the consumer's SeqCst store to `consumer_waiting`
        // to prevent Dekker store-load reordering (lost wakeups).
        std::sync::atomic::fence(Ordering::SeqCst);
        if header.signal.consumer_waiting.load(Ordering::Relaxed) != 0 {
            self.inner.signal.notify();
        }

        Ok(())
    }

    /// Explicitly signals the peer consumer event (useful after pushing a batch).
    pub fn notify_consumer(&self) {
        self.inner.signal.notify();
    }
}

/// Exclusive single-consumer read handle for an SPSC ring buffer.
pub struct RingConsumer {
    inner: Arc<ShmInner>,
}

impl RingConsumer {
    /// Returns the ring's data capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Returns a snapshot of current ring utilization and counters.
    pub fn stats(&self) -> RingStats {
        self.inner.stats()
    }

    /// Returns the number of unread encoded bytes currently queued in the ring.
    pub fn available_read_bytes(&self) -> usize {
        self.inner.available_read_bytes()
    }

    /// Returns the number of unread frames currently queued in the ring.
    pub fn pending_frames(&self) -> u64 {
        self.inner.pending_frames()
    }

    /// Returns `true` if there are unread bytes currently queued in the ring.
    pub fn has_pending(&self) -> bool {
        let h = self.inner.header();
        let read_pos = h.consumer.read_pos.load(Ordering::Relaxed);
        let write_pos = h.producer.write_pos.load(Ordering::Acquire);
        write_pos != read_pos
    }

    /// Signals or clears consumer-side data backpressure in the shared ring header.
    pub fn set_backpressure(&self, active: bool) {
        self.inner.set_backpressure(active);
    }

    /// Returns `true` if consumer-side data backpressure is currently asserted.
    pub fn is_backpressured(&self) -> bool {
        self.inner.is_backpressured()
    }

    /// Peeks the [`FrameMeta`] of the next unread frame without advancing `read_pos`.
    ///
    /// Returns `Ok(None)` when the ring is empty or when the head record header is invalid
    /// (leaving corruption accounting to [`Self::consume_with`]).
    pub fn peek_meta(&self) -> Result<Option<FrameMeta>> {
        let header = self.inner.header();
        let capacity = self.inner.capacity;
        let read_pos = header.consumer.read_pos.load(Ordering::Relaxed);
        let write_pos = header.producer.write_pos.load(Ordering::Acquire);
        let available_u64 = write_pos.wrapping_sub(read_pos);

        if available_u64 == 0
            || available_u64 > capacity as u64
            || (available_u64 as usize) < FRAME_HEADER_SIZE
        {
            return Ok(None);
        }

        let mut raw_header = [0u8; FRAME_HEADER_SIZE];
        // SAFETY: `available_u64 >= FRAME_HEADER_SIZE` and `<= capacity`, published with Release
        // before `write_pos` and synchronized via our Acquire load above.
        unsafe {
            read_circular(
                self.inner.data_ptr(),
                capacity,
                self.inner.mask,
                read_pos,
                &mut raw_header,
            );
        }

        Ok(FrameMeta::decode_wire_header(&raw_header).ok())
    }

    /// Zero-copy consumer API: validates magic + CRC-32 and invokes `visitor(meta, part1, part2)`
    /// directly over the ring memory slices before advancing `read_pos`.
    ///
    /// When a frame does not wrap around the end of the ring buffer, `part2` is empty (`&[]`).
    /// When a frame wraps, `part1` holds the tail segment and `part2` holds the wrapped prefix.
    pub fn consume_with<R, F>(&mut self, visitor: F) -> Result<Option<R>>
    where
        F: FnOnce(FrameMeta, &[u8], &[u8]) -> R,
    {
        let header = self.inner.header();
        let capacity = self.inner.capacity;
        let read_pos = header.consumer.read_pos.load(Ordering::Relaxed);
        let write_pos = header.producer.write_pos.load(Ordering::Acquire);
        let available_u64 = write_pos.wrapping_sub(read_pos);

        if available_u64 == 0 {
            return Ok(None);
        }

        // Guard against a corrupted or malicious cross-process producer advancing `write_pos`
        // past `read_pos + capacity`, which would otherwise permit out-of-bounds slice reads.
        if available_u64 > capacity as u64 {
            header
                .consumer
                .corrupt_count
                .fetch_add(1, Ordering::Relaxed);
            header.consumer.read_pos.store(write_pos, Ordering::Release);
            return Err(RadioError::InvalidHeader(format!(
                "corrupted ring indices: available bytes ({available_u64}) exceeds capacity ({capacity})"
            )));
        }

        let available = available_u64 as usize;
        if available < FRAME_HEADER_SIZE {
            header
                .consumer
                .corrupt_count
                .fetch_add(1, Ordering::Relaxed);
            header.consumer.read_pos.store(write_pos, Ordering::Release);
            return Err(RadioError::InvalidHeader(format!(
                "truncated ring record: {available} bytes available"
            )));
        }

        let mask = self.inner.mask;
        let data_base = self.inner.data_ptr();

        let mut raw_header = [0u8; FRAME_HEADER_SIZE];
        // SAFETY: `available >= FRAME_HEADER_SIZE` and `available <= capacity`, published with
        // Release before `write_pos`, synchronized via our Acquire load above.
        unsafe {
            read_circular(data_base, capacity, mask, read_pos, &mut raw_header);
        }

        let meta = match FrameMeta::decode_wire_header(&raw_header) {
            Ok(m) => m,
            Err(e) => {
                header
                    .consumer
                    .corrupt_count
                    .fetch_add(1, Ordering::Relaxed);
                header.consumer.read_pos.store(write_pos, Ordering::Release);
                return Err(e);
            }
        };

        let payload_len = meta.payload_len as usize;
        let record_len = align_up_8(FRAME_HEADER_SIZE + payload_len);
        if record_len > available
            || record_len > capacity
            || payload_len > MAX_FRAME_PAYLOAD_LEN
            || payload_len > capacity.saturating_sub(FRAME_HEADER_SIZE)
        {
            header
                .consumer
                .corrupt_count
                .fetch_add(1, Ordering::Relaxed);
            header.consumer.read_pos.store(write_pos, Ordering::Release);
            return Err(RadioError::InvalidHeader(format!(
                "corrupted ring record length {record_len} (payload {payload_len}) exceeds available {available} / capacity {capacity}"
            )));
        }

        let payload_start = read_pos.wrapping_add(FRAME_HEADER_SIZE as u64);
        let payload_offset = (payload_start & mask) as usize;
        let first_len = payload_len.min(capacity - payload_offset);
        let second_len = payload_len - first_len;
        debug_assert!(second_len <= payload_offset && second_len <= capacity);

        // SAFETY: Both slices lie strictly within `[read_pos .. read_pos + record_len)`,
        // which the producer cannot overwrite until we publish the updated `read_pos` with Release.
        let (part1, part2): (&[u8], &[u8]) = unsafe {
            let p1 = if first_len > 0 {
                std::slice::from_raw_parts(data_base.add(payload_offset), first_len)
            } else {
                &[]
            };
            let p2 = if second_len > 0 {
                std::slice::from_raw_parts(data_base, second_len)
            } else {
                &[]
            };
            (p1, p2)
        };

        if let Err(err) = meta.verify_crc_slices(&raw_header, part1, part2) {
            header
                .consumer
                .corrupt_count
                .fetch_add(1, Ordering::Relaxed);
            let next_pos = read_pos.wrapping_add(record_len as u64);
            header.consumer.read_pos.store(next_pos, Ordering::Release);
            return Err(err);
        }

        let result = visitor(meta, part1, part2);

        let next_pos = read_pos.wrapping_add(record_len as u64);
        header
            .consumer
            .popped_frames
            .fetch_add(1, Ordering::Relaxed);
        header
            .consumer
            .popped_bytes
            .fetch_add(payload_len as u64, Ordering::Relaxed);

        // Release consumed space back to the producer.
        header.consumer.read_pos.store(next_pos, Ordering::Release);

        Ok(Some(result))
    }

    /// Single-copy consumer API: pops the next frame into a caller-owned reusable `Vec<u8>` buffer.
    pub fn try_pop_into(&mut self, dst: &mut Vec<u8>) -> Result<Option<FrameMeta>> {
        self.consume_with(|meta, part1, part2| {
            dst.clear();
            dst.reserve(part1.len() + part2.len());
            dst.extend_from_slice(part1);
            dst.extend_from_slice(part2);
            meta
        })
    }

    /// Pops the next frame as an owned [`RadioFrame`], returning `Ok(None)` if the ring is empty.
    pub fn try_pop(&mut self) -> Result<Option<RadioFrame>> {
        self.consume_with(|meta, part1, part2| {
            let mut payload = Vec::with_capacity(part1.len() + part2.len());
            payload.extend_from_slice(part1);
            payload.extend_from_slice(part2);
            RadioFrame { meta, payload }
        })
    }

    /// Waits up to `timeout` for a frame to become available and pops it.
    pub fn wait_pop(&mut self, timeout: Duration) -> Result<Option<RadioFrame>> {
        if let Some(frame) = self.try_pop()? {
            return Ok(Some(frame));
        }
        if timeout.is_zero() {
            return Ok(None);
        }

        let deadline = std::time::Instant::now() + timeout;
        loop {
            self.inner
                .header()
                .signal
                .consumer_waiting
                .store(1, Ordering::SeqCst);
            // Re-check after advertising waiting state (paired with producer's SeqCst fence).
            if let Some(frame) = self.try_pop()? {
                self.inner
                    .header()
                    .signal
                    .consumer_waiting
                    .store(0, Ordering::Relaxed);
                return Ok(Some(frame));
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                self.inner
                    .header()
                    .signal
                    .consumer_waiting
                    .store(0, Ordering::Relaxed);
                return self.try_pop();
            }
            let _ = self.inner.signal.wait_timeout(remaining);
            self.inner
                .header()
                .signal
                .consumer_waiting
                .store(0, Ordering::Relaxed);
            if let Some(frame) = self.try_pop()? {
                return Ok(Some(frame));
            }
        }
    }
}

/// Bidirectional data-plane endpoint holding one TX [`RingProducer`] and one RX [`RingConsumer`].
pub struct DuplexRingEndpoint {
    /// Outgoing ring producer.
    pub tx: RingProducer,
    /// Incoming ring consumer.
    pub rx: RingConsumer,
}

/// Creates a connected 4 MiB TX + 4 MiB RX in-memory SPSC data-plane pair
/// `(service_side, radio_side)`.
pub fn create_default_duplex_rings() -> Result<(DuplexRingEndpoint, DuplexRingEndpoint)> {
    create_duplex_rings(DEFAULT_RING_CAPACITY, DEFAULT_RING_CAPACITY)
}

/// Creates a connected in-memory SPSC data-plane pair with custom power-of-two capacities.
pub fn create_duplex_rings(
    tx_capacity: usize,
    rx_capacity: usize,
) -> Result<(DuplexRingEndpoint, DuplexRingEndpoint)> {
    let (svc_tx, radio_rx) = ShmRegion::create_in_memory(tx_capacity)?.split();
    let (radio_tx, svc_rx) = ShmRegion::create_in_memory(rx_capacity)?.split();

    let service_endpoint = DuplexRingEndpoint {
        tx: svc_tx,
        rx: svc_rx,
    };
    let radio_endpoint = DuplexRingEndpoint {
        tx: radio_tx,
        rx: radio_rx,
    };
    Ok((service_endpoint, radio_endpoint))
}

#[inline]
unsafe fn write_circular(base: *mut u8, capacity: usize, mask: u64, pos: u64, src: &[u8]) {
    let offset = (pos & mask) as usize;
    let first = src.len().min(capacity - offset);
    ptr::copy_nonoverlapping(src.as_ptr(), base.add(offset), first);
    let second = src.len() - first;
    if second > 0 {
        ptr::copy_nonoverlapping(src.as_ptr().add(first), base, second);
    }
}

#[inline]
unsafe fn read_circular(base: *const u8, capacity: usize, mask: u64, pos: u64, dst: &mut [u8]) {
    let offset = (pos & mask) as usize;
    let first = dst.len().min(capacity - offset);
    ptr::copy_nonoverlapping(base.add(offset), dst.as_mut_ptr(), first);
    let second = dst.len() - first;
    if second > 0 {
        ptr::copy_nonoverlapping(base, dst.as_mut_ptr().add(first), second);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::ChannelBandwidth;

    #[test]
    fn corrupted_write_pos_past_capacity_is_rejected_without_oob() {
        let (mut prod, mut cons) = ShmRegion::create_in_memory(1024).unwrap().split();

        // Simulate a buggy/malicious peer process advancing write_pos beyond read_pos + capacity.
        cons.inner
            .header()
            .producer
            .write_pos
            .store(1024 + 512, Ordering::Release);

        let err = cons.try_pop().unwrap_err();
        assert!(matches!(err, RadioError::InvalidHeader(_)));
        assert_eq!(cons.stats().corrupt_count, 1);
        assert_eq!(cons.stats().used_bytes, 0);

        // Ring recovers cleanly after resync and delivers subsequent valid frames.
        let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
        prod.try_push(&meta, b"recovered-after-bad-write-pos")
            .unwrap();
        let rx = cons.try_pop().unwrap().unwrap();
        assert_eq!(rx.payload, b"recovered-after-bad-write-pos");
    }

    #[test]
    fn forged_payload_len_exceeding_ring_capacity_cannot_trigger_oob_slice() {
        let (mut prod, mut cons) = ShmRegion::create_in_memory(1024).unwrap().split();

        // Forge a header inside the 1024-byte ring claiming payload_len = 4096 (<= MAX_FRAME_PAYLOAD_LEN,
        // but > ring capacity 1024!) and also advance write_pos by 512 bytes (or 8192 bytes).
        let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
        let prefix = meta.encode_prefix(4096);
        let mut forged_header = [0u8; FRAME_HEADER_SIZE];
        forged_header[0..28].copy_from_slice(&prefix);

        // Case 1: write_pos = 512 (within capacity), forged payload_len = 4096 (> available and > capacity).
        unsafe {
            write_circular(cons.inner.data_ptr(), 1024, 1023, 0, &forged_header);
        }
        cons.inner
            .header()
            .producer
            .write_pos
            .store(512, Ordering::Release);

        assert!(matches!(cons.try_pop(), Err(RadioError::InvalidHeader(_))));
        assert_eq!(cons.stats().corrupt_count, 1);

        // Case 2: Both write_pos AND forged payload_len exceed capacity (the exact OOB attack vector).
        let base_pos = cons
            .inner
            .header()
            .consumer
            .read_pos
            .load(Ordering::Acquire);
        unsafe {
            write_circular(cons.inner.data_ptr(), 1024, 1023, base_pos, &forged_header);
        }
        cons.inner
            .header()
            .producer
            .write_pos
            .store(base_pos + 4096 + 32, Ordering::Release);

        assert!(matches!(cons.try_pop(), Err(RadioError::InvalidHeader(_))));
        assert_eq!(cons.stats().corrupt_count, 2);

        // Still recovers cleanly for valid frames afterward.
        prod.try_push(&meta, b"post-forgery-ok").unwrap();
        let rx = cons.try_pop().unwrap().unwrap();
        assert_eq!(rx.payload, b"post-forgery-ok");
    }

    #[test]
    fn corrupted_crc_payload_is_rejected_and_next_frame_succeeds() {
        let (mut prod, mut cons) = ShmRegion::create_in_memory(1024).unwrap().split();
        let meta = FrameMeta::new(44, ChannelBandwidth::Mhz80);
        prod.try_push(&meta, b"first-frame-corrupted").unwrap();
        prod.try_push(&meta, b"second-frame-intact").unwrap();

        // Flip a byte inside the first frame's payload.
        unsafe {
            let byte_ptr = cons.inner.data_ptr().add(FRAME_HEADER_SIZE);
            *byte_ptr ^= 0xFF;
        }

        assert!(matches!(
            cons.try_pop(),
            Err(RadioError::CrcMismatch { .. })
        ));
        assert_eq!(cons.stats().corrupt_count, 1);

        let rx = cons.try_pop().unwrap().unwrap();
        assert_eq!(rx.payload, b"second-frame-intact");
    }

    #[test]
    fn rejects_corrupted_read_pos_in_producer_and_excessive_capacity() {
        assert!(matches!(
            ShmRegion::create_in_memory(MAX_RING_CAPACITY * 2),
            Err(RadioError::InvalidRingLayout(_))
        ));

        let (mut prod, cons) = ShmRegion::create_in_memory(1024).unwrap().split();
        // Simulate a corrupted peer setting read_pos behind write_pos by > capacity.
        cons.inner
            .header()
            .consumer
            .read_pos
            .store(u64::MAX - 2048, Ordering::Release);

        let meta = FrameMeta::new(6, ChannelBandwidth::Mhz20);
        assert!(matches!(
            prod.try_push(&meta, b"test"),
            Err(RadioError::InvalidRingLayout(_))
        ));
    }
}
