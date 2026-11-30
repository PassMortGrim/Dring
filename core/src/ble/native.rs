//! Adaptateur natif Bluetooth LE (btleplug : BlueZ, CoreBluetooth, WinRT).
//!
//! Service GATT Dring : une caractéristique d'écriture (client -> appareil,
//! write-without-response) et une caractéristique de notification (appareil
//! -> client). Les trames transportées sont des enveloppes E2EE opaques,
//! découpées par le MTU (cf. super) — aucune clé ne transite.
//!
//! Découverte : recherche des périphériques dont le nom annonce "Dring".
//! MTU négocié à la connexion : lecture du MTU ATT préféré publié par
//! l'appareil (caractéristique DRING_MTU), repli conservateur sans elle.
//! À tester sur matériel réel : la CI ne valide que la compilation.

use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use btleplug::api::{Central, Characteristic, Manager as _, Peripheral as _, ScanFilter, ValueNotification, WriteType};
use btleplug::platform::Peripheral;
use futures::Stream;
use uuid::Uuid;

use super::{BleError, BleLink};

/// Service GATT Dring.
pub const DRING_SERVICE: Uuid = Uuid::from_u128(0x8e6b_0001_2a3d_4c5e_8f60_1a2b_3c4d_5e6f);
/// Caractéristique d'écriture (hôte -> appareil).
pub const DRING_WRITE: Uuid = Uuid::from_u128(0x8e6b_0002_2a3d_4c5e_8f60_1a2b_3c4d_5e6f);
/// Caractéristique de notification (appareil -> hôte).
pub const DRING_NOTIFY: Uuid = Uuid::from_u128(0x8e6b_0003_2a3d_4c5e_8f60_1a2b_3c4d_5e6f);
/// Caractéristique de négociation MTU (appareil -> hôte, u16 little-endian).
pub const DRING_MTU: Uuid = Uuid::from_u128(0x8e6b_0004_2a3d_4c5e_8f60_1a2b_3c4d_5e6f);

/// Préfixe de nom annoncé par les appareils Dring.
pub const DRING_NAME_PREFIX: &str = "Dring";

/// Repli conservateur quand l'appareil ne publie pas son MTU
/// (cf. super::BLE_MTU_CONSERVATIVE).
pub const CONSERVATIVE_MTU: usize = super::BLE_MTU_CONSERVATIVE;

/// Lien BLE natif, adapté au trait protocolaire [BleLink].
pub struct BleCentralLink {
    runtime: tokio::runtime::Runtime,
    peripheral: Peripheral,
    write_char: Characteristic,
    notify_char: Characteristic,
    negotiated: usize,
    notifications: Pin<Box<dyn Stream<Item = ValueNotification> + Send>>,
}

impl BleCentralLink {
    /// Scanne et se connecte à un appareil Dring visible (bloquant :
    /// posséder son runtime interne, ne pas appeler depuis un contexte async).
    pub fn connect(timeout: Duration) -> Result<Self, BleError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| BleError::Adapter(e.to_string()))?;
        let (peripheral, write_char, notify_char, advertised_mtu, notifications) =
            runtime.block_on(Self::discover(timeout))?;
        let negotiated = super::negotiated_mtu(advertised_mtu, CONSERVATIVE_MTU);
        Ok(Self { runtime, peripheral, write_char, notify_char, negotiated, notifications })
    }

    async fn discover(
        timeout: Duration,
    ) -> Result<
        (
            Peripheral,
            Characteristic,
            Characteristic,
            Option<usize>,
            Pin<Box<dyn Stream<Item = ValueNotification> + Send>>,
        ),
        BleError,
    > {
        let manager = btleplug::platform::Manager::new()
            .await
            .map_err(|e| BleError::Adapter(e.to_string()))?;
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            let adapters = manager
                .adapters()
                .await
                .map_err(|e| BleError::Adapter(e.to_string()))?;
            for adapter in adapters {
                adapter
                    .start_scan(ScanFilter::default())
                    .await
                    .map_err(|e| BleError::Adapter(e.to_string()))?;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let peripherals = adapter
                    .peripherals()
                    .await
                    .map_err(|e| BleError::Adapter(e.to_string()))?;
                for peripheral in peripherals {
                    let name = peripheral
                        .properties()
                        .await
                        .ok()
                        .flatten()
                        .and_then(|p| p.local_name)
                        .unwrap_or_default();
                    if !name.starts_with(DRING_NAME_PREFIX) {
                        continue;
                    }
                    if peripheral.connect().await.is_err() {
                        continue;
                    }
                    let characteristics = peripheral.characteristics();
                    let write_char = characteristics.iter().find(|c| c.uuid == DRING_WRITE).cloned();
                    let notify_char = characteristics.iter().find(|c| c.uuid == DRING_NOTIFY).cloned();
                    if let (Some(write_char), Some(notify_char)) = (write_char, notify_char) {
                        // MTU ATT préféré publié par l'appareil (optionnel) :
                        // erreur de lecture -> repli conservateur.
                        let mtu_char = characteristics.iter().find(|c| c.uuid == DRING_MTU);
                        let advertised_mtu = match mtu_char {
                            Some(c) => match peripheral.read(c).await {
                                Ok(data) if data.len() >= 2 => {
                                    Some(u16::from_le_bytes([data[0], data[1]]) as usize)
                                }
                                _ => None,
                            },
                            None => None,
                        };
                        peripheral
                            .subscribe(&notify_char)
                            .await
                            .map_err(|e| BleError::Adapter(e.to_string()))?;
                        let notifications = peripheral
                            .notifications()
                            .await
                            .map_err(|e| BleError::Adapter(e.to_string()))?;
                        return Ok((peripheral, write_char, notify_char, advertised_mtu, notifications));
                    }
                    let _ = peripheral.disconnect().await;
                }
            }
        }
        Err(BleError::NotFound)
    }

    /// Peripheral brut (état de connexion, RSSI, tests).
    pub fn peripheral(&self) -> &Peripheral {
        &self.peripheral
    }
}

impl BleLink for BleCentralLink {
    fn mtu(&self) -> usize {
        self.negotiated
    }

    fn send(&mut self, chunk: &[u8]) -> Result<(), BleError> {
        let peripheral = &self.peripheral;
        let write_char = &self.write_char;
        self.runtime
            .block_on(async { peripheral.write(write_char, chunk, WriteType::WithoutResponse).await })
            .map_err(|e| BleError::Adapter(e.to_string()))?;
        Ok(())
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        // Consultation non bloquante du flux (poll sans waker) : les
        // notifications déjà reçues restent mémorisées par btleplug.
        let mut cx = Context::from_waker(Waker::noop());
        match self.notifications.as_mut().poll_next(&mut cx) {
            Poll::Ready(Some(vn)) => Some(vn.value),
            _ => None,
        }
    }
}
