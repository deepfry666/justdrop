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
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
#[cfg(windows)]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default rotation interval for cycling through >4 contact short hashes and rolling the
/// 3-byte Apple Continuity BLE advert tag.
pub const DEFAULT_BLE_ROTATION_INTERVAL: Duration = Duration::from_secs(15);

static BLE_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    let mut hasher = Sha256::new();
    let s1 = RandomState::new().build_hasher().finish();
    let s2 = RandomState::new().build_hasher().finish();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = BLE_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
    hasher.update(s1.to_le_bytes());
    hasher.update(s2.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    let digest = hasher.finalize();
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
        let hashes = select_contact_hash_window(&self.hashes, epoch as usize);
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

/// Portable in-memory [`BleAdvertiser`] for hardware-free unit and integration tests.
#[derive(Debug, Default)]
pub struct MockBleAdvertiser {
    active: AtomicBool,
    current: Mutex<Option<Advert>>,
    history: Mutex<Vec<BleAction>>,
}

impl MockBleAdvertiser {
    /// Creates a new idle [`MockBleAdvertiser`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently configured [`Advert`], if any.
    pub fn current_advert(&self) -> Option<Advert> {
        self.current.lock().ok().and_then(|g| *g)
    }

    /// Returns a snapshot of all recorded [`BleAction`]s.
    pub fn history(&self) -> Vec<BleAction> {
        self.history.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl BleAdvertiser for MockBleAdvertiser {
    fn start(&self, advert: Advert) -> Result<()> {
        let (company_id, manufacturer_data) = encode_airdrop_manufacturer_data(&advert);
        if let Ok(mut cur) = self.current.lock() {
            *cur = Some(advert);
        }
        self.active.store(true, Ordering::Release);
        if let Ok(mut hist) = self.history.lock() {
            hist.push(BleAction::Start {
                company_id,
                manufacturer_data,
                advert,
            });
        }
        Ok(())
    }

    fn update(&self, advert: Advert) -> Result<()> {
        let (company_id, manufacturer_data) = encode_airdrop_manufacturer_data(&advert);
        if let Ok(mut cur) = self.current.lock() {
            *cur = Some(advert);
        }
        if let Ok(mut hist) = self.history.lock() {
            hist.push(BleAction::Update {
                company_id,
                manufacturer_data,
                advert,
            });
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        self.active.store(false, Ordering::Release);
        if let Ok(mut hist) = self.history.lock() {
            hist.push(BleAction::Stop);
        }
        Ok(())
    }

    fn is_advertising(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

/// Native Windows WinRT BLE advertiser using `BluetoothLEAdvertisementPublisher`
/// and `BluetoothLEManufacturerData` (`CoIncrementMTAUsage`, zero PowerShell).
///
/// Verifies `publisher.Status()` after `Start()` (returning an explicit error on `Aborted` /
/// `Stopped` instead of silently reporting success) and subscribes to `StatusChanged` events so
/// unexpected radio drops (Bluetooth disabled, sleep/wake, Session 0 denial) are tracked
/// accurately by [`BleAdvertiser::is_advertising`].
#[cfg(windows)]
struct ActiveWinRtPublisher {
    publisher: windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher,
    status_token: Option<i64>,
}

/// Native Windows WinRT BLE advertiser using `BluetoothLEAdvertisementPublisher`
/// and `BluetoothLEManufacturerData` (`CoIncrementMTAUsage`, zero PowerShell).
#[cfg(windows)]
pub struct WinRtBleAdvertiser {
    publisher: Mutex<Option<ActiveWinRtPublisher>>,
    active: Arc<AtomicBool>,
    last_status_error: Arc<Mutex<Option<String>>>,
}

#[cfg(windows)]
impl WinRtBleAdvertiser {
    /// Creates a new WinRT BLE advertiser and ensures COM MTA is initialized.
    pub fn new() -> Result<Self> {
        ensure_com_mta()?;
        Ok(Self {
            publisher: Mutex::new(None),
            active: Arc::new(AtomicBool::new(false)),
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

    fn build_publisher(
        advert: &Advert,
    ) -> Result<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher> {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementPublisher, BluetoothLEManufacturerData,
        };
        use windows::Storage::Streams::DataWriter;

        let (company_id, payload) = encode_airdrop_manufacturer_data(advert);

        let writer = DataWriter::new().map_err(|_| CoreError::BleError {
            reason: "failed to create WinRT DataWriter for BLE payload".to_string(),
        })?;
        writer
            .WriteBytes(&payload)
            .map_err(|_| CoreError::BleError {
                reason: "failed to write AirDrop BLE manufacturer payload".to_string(),
            })?;
        let buffer = writer.DetachBuffer().map_err(|_| CoreError::BleError {
            reason: "failed to detach WinRT buffer for BLE payload".to_string(),
        })?;

        let mfg_data = BluetoothLEManufacturerData::Create(company_id, &buffer).map_err(|_| {
            CoreError::BleError {
                reason: "failed to create WinRT BluetoothLEManufacturerData".to_string(),
            }
        })?;

        let publisher =
            BluetoothLEAdvertisementPublisher::new().map_err(|_| CoreError::BleError {
                reason: "failed to initialize WinRT BluetoothLEAdvertisementPublisher".to_string(),
            })?;

        let advertisement = publisher.Advertisement().map_err(|_| CoreError::BleError {
            reason: "failed to access WinRT BLE advertisement object".to_string(),
        })?;
        let mfg_list = advertisement
            .ManufacturerData()
            .map_err(|_| CoreError::BleError {
                reason: "failed to access BLE ManufacturerData collection".to_string(),
            })?;
        mfg_list.Clear().map_err(|_| CoreError::BleError {
            reason: "failed to clear BLE ManufacturerData collection".to_string(),
        })?;
        mfg_list
            .Append(&mfg_data)
            .map_err(|_| CoreError::BleError {
                reason: "failed to append Apple AirDrop BLE manufacturer data".to_string(),
            })?;

        Ok(publisher)
    }
}

#[cfg(windows)]
fn ensure_com_mta() -> Result<()> {
    use std::sync::OnceLock;
    use windows::Win32::System::Com::CoIncrementMTAUsage;

    static MTA_INIT: OnceLock<std::result::Result<(), ()>> = OnceLock::new();
    let res = MTA_INIT.get_or_init(|| {
        // SAFETY: `CoIncrementMTAUsage` initializes/increments process-wide COM MTA
        // usage and returns an opaque cookie kept alive for the process lifetime.
        unsafe { CoIncrementMTAUsage() }.map(|_| ()).map_err(|_| ())
    });
    res.map_err(|()| CoreError::BleError {
        reason: "failed to initialize Windows COM multi-threaded apartment for WinRT BLE"
            .to_string(),
    })
}

#[cfg(windows)]
impl BleAdvertiser for WinRtBleAdvertiser {
    fn start(&self, advert: Advert) -> Result<()> {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        };
        use windows::Foundation::TypedEventHandler;

        let mut guard = self.publisher.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        if let Some(prev) = guard.take() {
            Self::teardown_publisher(prev);
        }
        self.active.store(false, Ordering::Release);
        if let Ok(mut err_guard) = self.last_status_error.lock() {
            *err_guard = None;
        }

        let publisher = Self::build_publisher(&advert)?;

        // Register `StatusChanged` BEFORE `Start()` so immediate aborts and later radio drops
        // (Bluetooth toggled off, sleep/wake, peripheral role loss) update `active` immediately.
        let active_flag = Arc::clone(&self.active);
        let status_err = Arc::clone(&self.last_status_error);
        let handler = TypedEventHandler::<
            BluetoothLEAdvertisementPublisher,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args.as_ref() {
                let status = args.Status().ok();
                let bt_err = args.Error().ok();
                match status {
                    Some(
                        BluetoothLEAdvertisementPublisherStatus::Started
                        | BluetoothLEAdvertisementPublisherStatus::Waiting,
                    ) => {
                        active_flag.store(true, Ordering::Release);
                    }
                    Some(other) => {
                        active_flag.store(false, Ordering::Release);
                        let msg = format!(
                            "WinRT BLE publisher transitioned to {other:?} (BluetoothError: {bt_err:?})"
                        );
                        tracing::warn!("{msg}");
                        if let Ok(mut g) = status_err.lock() {
                            *g = Some(msg);
                        }
                    }
                    None => {}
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
            });
            return Err(CoreError::BleError {
                reason: format!(
                    "failed to start WinRT BLE advertisement publisher (check Bluetooth peripheral support): {err}"
                ),
            });
        }

        // Wait briefly so Windows Bluetooth reports synchronous/immediate rejection (`Aborted`
        // or `Stopped`, e.g., Session 0 service, Bluetooth radio off, unsupported peripheral role).
        std::thread::sleep(std::time::Duration::from_millis(50));

        match publisher.Status() {
            Ok(
                status @ (BluetoothLEAdvertisementPublisherStatus::Started
                | BluetoothLEAdvertisementPublisherStatus::Waiting),
            ) => {
                tracing::info!(
                    ble_status = ?status,
                    "WinRT BLE advertisement publisher active"
                );
                *guard = Some(ActiveWinRtPublisher {
                    publisher,
                    status_token,
                });
                self.active.store(true, Ordering::Release);
                Ok(())
            }
            Ok(status) => {
                Self::teardown_publisher(ActiveWinRtPublisher {
                    publisher,
                    status_token,
                });
                self.active.store(false, Ordering::Release);
                let extra = self
                    .last_status_error()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default();
                Err(CoreError::BleError {
                    reason: format!(
                        "WinRT BLE advertisement publisher failed to start (status: {status:?}){extra}; verify Bluetooth radio is enabled and peripheral role is supported"
                    ),
                })
            }
            Err(err) => {
                Self::teardown_publisher(ActiveWinRtPublisher {
                    publisher,
                    status_token,
                });
                self.active.store(false, Ordering::Release);
                Err(CoreError::BleError {
                    reason: format!(
                        "failed to verify WinRT BLE publisher status after Start(): {err}"
                    ),
                })
            }
        }
    }

    fn update(&self, advert: Advert) -> Result<()> {
        if self.is_advertising() {
            self.start(advert)
        } else {
            let mut guard = self.publisher.lock().map_err(|_| CoreError::BleError {
                reason: "BLE advertiser lock poisoned".to_string(),
            })?;
            if let Some(prev) = guard.take() {
                Self::teardown_publisher(prev);
            }
            *guard = Some(ActiveWinRtPublisher {
                publisher: Self::build_publisher(&advert)?,
                status_token: None,
            });
            Ok(())
        }
    }

    fn stop(&self) -> Result<()> {
        let mut guard = self.publisher.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        if let Some(active_pub) = guard.take() {
            Self::teardown_publisher(active_pub);
        }
        self.active.store(false, Ordering::Release);
        Ok(())
    }

    fn is_advertising(&self) -> bool {
        use windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisherStatus;

        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        if let Ok(guard) = self.publisher.lock()
            && let Some(active_pub) = guard.as_ref()
        {
            match active_pub.publisher.Status() {
                Ok(
                    BluetoothLEAdvertisementPublisherStatus::Started
                    | BluetoothLEAdvertisementPublisherStatus::Waiting,
                ) => return true,
                Ok(_) | Err(_) => {
                    self.active.store(false, Ordering::Release);
                    return false;
                }
            }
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
