//! Native BLE AirDrop wake advertiser built on `owly-airdrop::proto::ble` and WinRT.
//!
//! Uses `owly_airdrop::proto::ble::{APPLE_COMPANY_ID, Advert}` directly with native
//! WinRT `BluetoothLEAdvertisementPublisher` (`windows-rs`) on Windows — **zero
//! PowerShell** — and provides [`MockBleAdvertiser`] for cross-platform CI testing.

#[cfg(windows)]
use crate::error::CoreError;
use crate::error::Result;
pub use owly_airdrop::proto::ble::{
    AIRDROP_TYPE, APPLE_COMPANY_ID, Advert, INTERVAL_MS, VERSION_1, VERSION_3,
};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
#[cfg(windows)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::{Arc, Condvar};
use std::time::Duration;

/// Default rotation interval for cycling through >4 contact short hashes and rolling the
/// 3-byte Apple Continuity BLE advert tag.
pub const DEFAULT_BLE_ROTATION_INTERVAL: Duration = Duration::from_secs(15);

/// Selects the 4-slot Apple Continuity BLE short-hash window at `window_index` across
/// `all_hashes`, rotating through all entries instead of permanently truncating at 4.
///
/// - Empty `all_hashes` -> all-zero anonymous slots (`[[0; 2]; 4]`).
/// - `1..=4` entries -> fills slots `0..len`, zero-padding remaining slots.
/// - `>4` entries -> cycles through `ceil(len / 4)` windows of 4 hashes (wrapping cleanly
///   at the end of the final partial window so all 4 slots stay active).
pub fn select_contact_hash_window(all_hashes: &[[u8; 2]], window_index: usize) -> [[u8; 2]; 4] {
    if all_hashes.is_empty() {
        return [[0u8; 2]; 4];
    }
    if all_hashes.len() <= 4 {
        let mut slots = [[0u8; 2]; 4];
        for (slot, hash) in slots.iter_mut().zip(all_hashes.iter().copied()) {
            *slot = hash;
        }
        return slots;
    }
    let num_windows = all_hashes.len().div_ceil(4);
    let start = (window_index % num_windows) * 4;
    let mut slots = [[0u8; 2]; 4];
    for (offset, slot) in slots.iter_mut().enumerate() {
        *slot = all_hashes[(start + offset) % all_hashes.len()];
    }
    slots
}

/// Computes a periodically rotating 3-byte Apple Continuity BLE tag for `(seed, epoch)` so
/// broadcasts rotate their 3-byte tag over time instead of reusing one static constant.
pub fn compute_rotating_ble_tag(seed: [u8; 3], epoch: u64) -> [u8; 3] {
    let mut hasher = Sha256::new();
    hasher.update(b"JustDrop.BleAdvertTag.v1");
    hasher.update(seed);
    hasher.update(epoch.to_be_bytes());
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2]]
}

/// Generates a fresh per-session random 3-byte BLE rotation seed.
pub fn generate_ble_tag_seed() -> [u8; 3] {
    let digest = crate::random_digest(b"JustDrop.BleSeed.v1");
    [digest[0], digest[1], digest[2]]
}

/// Rotating Apple Continuity BLE advertisement scheduler that cycles through arbitrarily many
/// 2-byte contact short hashes (4 slots per window) while rotating the 3-byte BLE tag every
/// rotation epoch.
#[derive(Debug, Clone)]
pub struct BleAdvertRotator {
    seed: [u8; 3],
    hashes: Vec<[u8; 2]>,
    interval: Duration,
    epoch: u64,
}

impl BleAdvertRotator {
    /// Creates a new rotator with an explicit 3-byte seed, contact short-hash list, and
    /// rotation interval.
    pub fn new(seed: [u8; 3], hashes: Vec<[u8; 2]>, interval: Duration) -> Self {
        Self {
            seed,
            hashes,
            interval: if interval.is_zero() {
                DEFAULT_BLE_ROTATION_INTERVAL
            } else {
                interval
            },
            epoch: 0,
        }
    }

    /// Creates a new rotator with a freshly generated random 3-byte seed.
    pub fn with_random_seed(hashes: Vec<[u8; 2]>, interval: Duration) -> Self {
        Self::new(generate_ble_tag_seed(), hashes, interval)
    }

    /// Replaces the active contact short-hash list (e.g. after adding/removing a contact).
    pub fn set_hashes(&mut self, hashes: Vec<[u8; 2]>) {
        self.hashes = hashes;
    }

    /// Returns the configured rotation interval.
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Returns the number of 4-slot windows required to cover all configured hashes.
    pub fn window_count(&self) -> usize {
        if self.hashes.is_empty() {
            1
        } else {
            self.hashes.len().div_ceil(4)
        }
    }

    /// Computes the [`Advert`] for a specific `epoch` (deterministic for tests/clock injection).
    pub fn advert_for_epoch(&self, epoch: u64) -> Advert {
        let tag = compute_rotating_ble_tag(self.seed, epoch);
        let window_idx = (epoch % (self.window_count() as u64)) as usize;
        let hashes = select_contact_hash_window(&self.hashes, window_idx);
        Advert { tag, hashes }
    }

    /// Advances to the next rotation epoch and returns the updated [`Advert`].
    pub fn next_advert(&mut self) -> Advert {
        let advert = self.advert_for_epoch(self.epoch);
        self.epoch = self.epoch.wrapping_add(1);
        advert
    }
}

/// Builds an anonymous AirDrop BLE wake [`Advert`] (all contact hashes zeroed, waking
/// Everyone-mode Apple receivers) with the supplied 3-byte rolling tag.
pub fn build_anonymous_advert(tag: [u8; 3]) -> Advert {
    Advert::anonymous(tag)
}

/// Builds an AirDrop BLE wake [`Advert`] populated with up to 4 Apple Continuity 2-byte
/// contact short hashes (zero-padded when fewer than 4 hashes are supplied).
///
/// When `short_hashes` is empty, this produces an anonymous advert identical to
/// [`build_anonymous_advert`].
pub fn build_contact_advert(tag: [u8; 3], short_hashes: &[[u8; 2]]) -> Advert {
    let mut hashes = [[0u8; 2]; 4];
    for (slot, hash) in hashes.iter_mut().zip(short_hashes.iter().copied()) {
        *slot = hash;
    }
    Advert { tag, hashes }
}

/// Encodes an AirDrop [`Advert`] into `(company_id, manufacturer_data_bytes)` ready
/// for WinRT `BluetoothLEManufacturerData::Create`.
pub fn encode_airdrop_manufacturer_data(advert: &Advert) -> (u16, Vec<u8>) {
    (APPLE_COMPANY_ID, advert.manufacturer_data())
}

/// Platform-abstracted BLE AirDrop wake advertiser.
pub trait BleAdvertiser: Send + Sync {
    /// Starts advertising the given AirDrop [`Advert`] payload.
    fn start(&self, advert: Advert) -> Result<()>;

    /// Updates the currently advertised payload (restarting the publisher if active).
    fn update(&self, advert: Advert) -> Result<()>;

    /// Stops BLE advertising cleanly.
    fn stop(&self) -> Result<()>;

    /// Returns `true` if BLE advertising is currently active.
    fn is_advertising(&self) -> bool;
}

/// Recorded operation observed by [`MockBleAdvertiser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleAction {
    /// Advertising started with `(company_id, manufacturer_data, advert)`.
    Start {
        /// Bluetooth SIG Company Identifier (`0x004C` for Apple).
        company_id: u16,
        /// Encoded Apple Continuity AirDrop TLV bytes.
        manufacturer_data: Vec<u8>,
        /// Structured [`Advert`].
        advert: Advert,
    },
    /// Advertising payload updated.
    Update {
        /// Bluetooth SIG Company Identifier (`0x004C` for Apple).
        company_id: u16,
        /// Encoded Apple Continuity AirDrop TLV bytes.
        manufacturer_data: Vec<u8>,
        /// Structured [`Advert`].
        advert: Advert,
    },
    /// Advertising stopped.
    Stop,
}

#[derive(Debug, Default)]
struct MockBleState {
    current: Option<Advert>,
    history: Vec<BleAction>,
}

/// Portable in-memory [`BleAdvertiser`] for hardware-free unit and integration tests.
#[derive(Debug, Default)]
pub struct MockBleAdvertiser {
    active: AtomicBool,
    state: Mutex<MockBleState>,
}

impl MockBleAdvertiser {
    /// Creates a new idle [`MockBleAdvertiser`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently configured [`Advert`], if any.
    pub fn current_advert(&self) -> Option<Advert> {
        self.state.lock().ok().and_then(|g| g.current)
    }

    /// Returns a snapshot of all recorded [`BleAction`]s.
    pub fn history(&self) -> Vec<BleAction> {
        self.state
            .lock()
            .map(|g| g.history.clone())
            .unwrap_or_default()
    }
}

impl BleAdvertiser for MockBleAdvertiser {
    fn start(&self, advert: Advert) -> Result<()> {
        let (company_id, manufacturer_data) = encode_airdrop_manufacturer_data(&advert);
        self.active.store(true, Ordering::Release);
        if let Ok(mut st) = self.state.lock() {
            st.current = Some(advert);
            st.history.push(BleAction::Start {
                company_id,
                manufacturer_data,
                advert,
            });
        }
        Ok(())
    }

    fn update(&self, advert: Advert) -> Result<()> {
        let (company_id, manufacturer_data) = encode_airdrop_manufacturer_data(&advert);
        if let Ok(mut st) = self.state.lock() {
            st.current = Some(advert);
            st.history.push(BleAction::Update {
                company_id,
                manufacturer_data,
                advert,
            });
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        self.active.store(false, Ordering::Release);
        if let Ok(mut st) = self.state.lock() {
            st.history.push(BleAction::Stop);
        }
        Ok(())
    }

    fn is_advertising(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

#[cfg(windows)]
struct ActiveWinRtPublisher {
    publisher: windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher,
    status_token: Option<i64>,
    advert: Advert,
}

#[cfg(windows)]
#[derive(Default)]
struct WinRtBleState {
    active_pub: Option<ActiveWinRtPublisher>,
    desired_advert: Option<Advert>,
}

/// Native Windows WinRT BLE advertiser using `BluetoothLEAdvertisementPublisher`
/// and `BluetoothLEManufacturerData` (`CoIncrementMTAUsage`, zero PowerShell).
///
/// Verifies `publisher.Status()` after `Start()` via an event-driven `StatusChanged`
/// condition variable (avoiding unconditional sleeps and no-op restarts when the payload
/// is unchanged) and tags callbacks with a monotonic generation counter so stale teardown
/// callbacks never corrupt a newly started publisher.
#[cfg(windows)]
pub struct WinRtBleAdvertiser {
    state: Mutex<WinRtBleState>,
    active: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    last_status_error: Arc<Mutex<Option<String>>>,
}

#[cfg(windows)]
impl WinRtBleAdvertiser {
    /// Creates a new WinRT BLE advertiser and ensures COM MTA is initialized.
    pub fn new() -> Result<Self> {
        ensure_com_mta()?;
        Ok(Self {
            state: Mutex::new(WinRtBleState::default()),
            active: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            last_status_error: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns the last status-change error observed from WinRT `StatusChanged`, if any.
    pub fn last_status_error(&self) -> Option<String> {
        self.last_status_error.lock().ok().and_then(|g| g.clone())
    }

    fn teardown_publisher(active_pub: ActiveWinRtPublisher) {
        if let Some(token) = active_pub.status_token {
            let _ = active_pub.publisher.RemoveStatusChanged(token);
        }
        let _ = active_pub.publisher.Stop();
    }

    fn is_publisher_live(
        pub_ref: &windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher,
    ) -> bool {
        use windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisherStatus;
        matches!(
            pub_ref.Status(),
            Ok(BluetoothLEAdvertisementPublisherStatus::Started
                | BluetoothLEAdvertisementPublisherStatus::Waiting)
        )
    }

    fn build_publisher(
        advert: &Advert,
    ) -> Result<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher> {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementPublisher, BluetoothLEManufacturerData,
        };
        use windows::Storage::Streams::DataWriter;

        let ble_err = |msg: &str| CoreError::BleError {
            reason: msg.to_string(),
        };
        let (company_id, payload) = encode_airdrop_manufacturer_data(advert);
        let writer = DataWriter::new()
            .map_err(|_| ble_err("failed to create WinRT DataWriter for BLE payload"))?;
        writer
            .WriteBytes(&payload)
            .map_err(|_| ble_err("failed to write AirDrop BLE manufacturer payload"))?;
        let buffer = writer
            .DetachBuffer()
            .map_err(|_| ble_err("failed to detach WinRT buffer for BLE payload"))?;
        let mfg_data = BluetoothLEManufacturerData::Create(company_id, &buffer)
            .map_err(|_| ble_err("failed to create WinRT BluetoothLEManufacturerData"))?;
        let publisher = BluetoothLEAdvertisementPublisher::new()
            .map_err(|_| ble_err("failed to initialize WinRT BluetoothLEAdvertisementPublisher"))?;
        let mfg_list = publisher
            .Advertisement()
            .and_then(|a| a.ManufacturerData())
            .map_err(|_| ble_err("failed to access BLE ManufacturerData collection"))?;
        mfg_list
            .Clear()
            .and_then(|()| mfg_list.Append(&mfg_data))
            .map_err(|_| ble_err("failed to set Apple AirDrop BLE manufacturer data"))?;
        Ok(publisher)
    }

    fn start_locked(&self, guard: &mut WinRtBleState, advert: Advert) -> Result<()> {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        };
        use windows::Foundation::TypedEventHandler;

        // Fast path: already actively advertising the exact same payload -> no-op.
        if self.active.load(Ordering::Acquire)
            && let Some(cur) = guard.active_pub.as_ref()
            && cur.advert == advert
            && Self::is_publisher_live(&cur.publisher)
        {
            guard.desired_advert = Some(advert);
            return Ok(());
        }

        let my_gen = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if let Some(prev) = guard.active_pub.take() {
            Self::teardown_publisher(prev);
        }
        self.active.store(false, Ordering::Release);
        if let Ok(mut err_guard) = self.last_status_error.lock() {
            *err_guard = None;
        }

        let publisher = Self::build_publisher(&advert)?;
        let start_signal = Arc::new((
            Mutex::new(None::<BluetoothLEAdvertisementPublisherStatus>),
            Condvar::new(),
        ));

        let active_flag = Arc::clone(&self.active);
        let gen_ref = Arc::clone(&self.generation);
        let status_err = Arc::clone(&self.last_status_error);
        let signal_cb = Arc::clone(&start_signal);
        let handler = TypedEventHandler::<
            BluetoothLEAdvertisementPublisher,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        >::new(move |_sender, args| {
            if gen_ref.load(Ordering::Acquire) != my_gen {
                return Ok(());
            }
            if let Some(args) = args.as_ref()
                && let Ok(status) = args.Status()
            {
                let bt_err = args.Error().ok();
                match status {
                    BluetoothLEAdvertisementPublisherStatus::Started
                    | BluetoothLEAdvertisementPublisherStatus::Waiting => {
                        active_flag.store(true, Ordering::Release);
                    }
                    other => {
                        active_flag.store(false, Ordering::Release);
                        let msg = format!(
                            "WinRT BLE publisher transitioned to {other:?} (BluetoothError: {bt_err:?})"
                        );
                        tracing::warn!("{msg}");
                        if let Ok(mut g) = status_err.lock() {
                            *g = Some(msg);
                        }
                    }
                }
                let (lock, cvar) = &*signal_cb;
                if let Ok(mut observed) = lock.lock() {
                    *observed = Some(status);
                    cvar.notify_all();
                }
            }
            Ok(())
        });

        let status_token = match publisher.StatusChanged(&handler) {
            Ok(token) => Some(token),
            Err(err) => {
                tracing::warn!(
                    "failed to register WinRT BLE StatusChanged handler (continuing with status polling): {err}"
                );
                None
            }
        };

        if let Err(err) = publisher.Start() {
            Self::teardown_publisher(ActiveWinRtPublisher {
                publisher,
                status_token,
                advert,
            });
            return Err(CoreError::BleError {
                reason: format!(
                    "failed to start WinRT BLE advertisement publisher (check Bluetooth peripheral support): {err}"
                ),
            });
        }

        // Wait up to 50ms on StatusChanged signal (typically wakes in ~1–3ms on Started/Aborted)
        // instead of unconditionally sleeping 50ms on every start/rotation.
        if status_token.is_some() {
            let (lock, cvar) = &*start_signal;
            if let Ok(observed) = lock.lock()
                && observed.is_none()
            {
                let _ = cvar.wait_timeout(observed, Duration::from_millis(50));
            }
        } else {
            std::thread::sleep(Duration::from_millis(20));
        }

        match publisher.Status() {
            Ok(
                status @ (BluetoothLEAdvertisementPublisherStatus::Started
                | BluetoothLEAdvertisementPublisherStatus::Waiting),
            ) => {
                tracing::info!(ble_status = ?status, "WinRT BLE advertisement publisher active");
                guard.active_pub = Some(ActiveWinRtPublisher {
                    publisher,
                    status_token,
                    advert,
                });
                guard.desired_advert = Some(advert);
                self.active.store(true, Ordering::Release);
                Ok(())
            }
            other => {
                Self::teardown_publisher(ActiveWinRtPublisher {
                    publisher,
                    status_token,
                    advert,
                });
                self.active.store(false, Ordering::Release);
                let reason = match other {
                    Ok(status) => {
                        let extra = self
                            .last_status_error()
                            .map(|e| format!(" ({e})"))
                            .unwrap_or_default();
                        format!(
                            "WinRT BLE advertisement publisher failed to start (status: {status:?}){extra}; verify Bluetooth radio is enabled and peripheral role is supported"
                        )
                    }
                    Err(err) => {
                        format!("failed to verify WinRT BLE publisher status after Start(): {err}")
                    }
                };
                Err(CoreError::BleError { reason })
            }
        }
    }
}

#[cfg(windows)]
fn ensure_com_mta() -> Result<()> {
    use windows::Win32::System::Com::CoIncrementMTAUsage;

    static MTA_INITIALIZED: AtomicBool = AtomicBool::new(false);
    if MTA_INITIALIZED.load(Ordering::Acquire) {
        return Ok(());
    }
    // SAFETY: `CoIncrementMTAUsage` initializes/increments process-wide COM MTA usage and
    // returns an opaque cookie kept alive for the process lifetime.
    unsafe { CoIncrementMTAUsage() }.map_err(|_| CoreError::BleError {
        reason: "failed to initialize Windows COM multi-threaded apartment for WinRT BLE"
            .to_string(),
    })?;
    MTA_INITIALIZED.store(true, Ordering::Release);
    Ok(())
}

#[cfg(windows)]
impl BleAdvertiser for WinRtBleAdvertiser {
    fn start(&self, advert: Advert) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        self.start_locked(&mut guard, advert)
    }

    fn update(&self, advert: Advert) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        let live = self.active.load(Ordering::Acquire)
            && guard
                .active_pub
                .as_ref()
                .is_some_and(|p| Self::is_publisher_live(&p.publisher));
        if live {
            self.start_locked(&mut guard, advert)
        } else {
            self.active.store(false, Ordering::Release);
            guard.desired_advert = Some(advert);
            Ok(())
        }
    }

    fn stop(&self) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(active_pub) = guard.active_pub.take() {
            Self::teardown_publisher(active_pub);
        }
        self.active.store(false, Ordering::Release);
        Ok(())
    }

    fn is_advertising(&self) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        if let Ok(guard) = self.state.lock()
            && let Some(active_pub) = guard.active_pub.as_ref()
        {
            if Self::is_publisher_live(&active_pub.publisher) {
                return true;
            }
            self.active.store(false, Ordering::Release);
            return false;
        }
        self.active.load(Ordering::Acquire)
    }
}

#[cfg(windows)]
impl Drop for WinRtBleAdvertiser {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
