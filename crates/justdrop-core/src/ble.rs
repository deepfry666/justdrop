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
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
#[cfg(windows)]
pub struct WinRtBleAdvertiser {
    publisher: Mutex<
        Option<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher>,
    >,
    active: AtomicBool,
}

#[cfg(windows)]
impl WinRtBleAdvertiser {
    /// Creates a new WinRT BLE advertiser and ensures COM MTA is initialized.
    pub fn new() -> Result<Self> {
        ensure_com_mta()?;
        Ok(Self {
            publisher: Mutex::new(None),
            active: AtomicBool::new(false),
        })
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
        let mut guard = self.publisher.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        if let Some(prev) = guard.take() {
            let _ = prev.Stop();
        }
        let publisher = Self::build_publisher(&advert)?;
        publisher.Start().map_err(|err| CoreError::BleError {
            reason: format!(
                "failed to start WinRT BLE advertisement publisher (check Bluetooth peripheral support): {err}"
            ),
        })?;
        // Brief check so logs immediately reveal whether Windows Bluetooth accepted the
        // advertisement (`Started` / `Waiting`) or rejected it (`Aborted`, e.g. Session 0 / radio off).
        std::thread::sleep(std::time::Duration::from_millis(50));
        match publisher.Status() {
            Ok(status) => {
                tracing::info!(
                    ble_status = ?status,
                    "WinRT BLE advertisement publisher status after Start()"
                );
            }
            Err(err) => {
                tracing::warn!("failed to query WinRT BLE publisher status: {err}");
            }
        }
        *guard = Some(publisher);
        self.active.store(true, Ordering::Release);
        Ok(())
    }

    fn update(&self, advert: Advert) -> Result<()> {
        if self.is_advertising() {
            self.start(advert)
        } else {
            let mut guard = self.publisher.lock().map_err(|_| CoreError::BleError {
                reason: "BLE advertiser lock poisoned".to_string(),
            })?;
            *guard = Some(Self::build_publisher(&advert)?);
            Ok(())
        }
    }

    fn stop(&self) -> Result<()> {
        let mut guard = self.publisher.lock().map_err(|_| CoreError::BleError {
            reason: "BLE advertiser lock poisoned".to_string(),
        })?;
        if let Some(publisher) = guard.take() {
            let _ = publisher.Stop();
        }
        self.active.store(false, Ordering::Release);
        Ok(())
    }

    fn is_advertising(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

#[cfg(windows)]
impl Drop for WinRtBleAdvertiser {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
