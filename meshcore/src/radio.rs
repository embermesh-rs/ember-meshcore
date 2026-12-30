//! Core ↔ radio port. Called only from the mesh task; never blocks.

use crate::consts::MAX_TRANS_UNIT;

/// Metadata for one received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RxMeta {
    /// Frame length in bytes.
    pub len: u8,
    /// SNR in quarter-dB units.
    pub snr_q4: i8,
    /// RSSI in dBm.
    pub rssi_dbm: i16,
}

/// Result of a transmission started with [`Radio::start_send_raw`] or
/// [`Radio::start_send_raw_no_lbt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxOutcome {
    /// Frame went out; `airtime_ms` is the measured time on air.
    Sent {
        /// Time on air in milliseconds.
        airtime_ms: u32,
    },
    /// The channel check found the channel busy, or the check or the start failed; nothing was
    /// sent.
    LbtRefused,
    /// Refused before the channel check: a frame was arriving, or the radio was not configured.
    /// Nothing was sent. Unlike [`LbtRefused`](Self::LbtRefused) it says nothing about how
    /// sensitive the channel check is.
    Gated,
    /// The transmission failed.
    Failed,
}

/// Why [`Radio::start_send_raw`] did not start a transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStartError {
    /// A transmission is already in progress.
    Busy,
    /// The radio is not initialised or is recovering.
    NotReady,
    /// The frame exceeds [`MAX_TRANS_UNIT`] or the radio's limit.
    TooLong,
    /// The platform's transmit guard is closed (no radio preset configured, or a change is
    /// waiting for a reboot). Not transient: the frame is dropped, never queued for later.
    Blocked,
}

/// Radio packet counters (upstream `getPacketsRecv`, `getPacketsSent`, `getPacketsRecvErrors`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RadioStats {
    /// Frames received.
    pub recv: u32,
    /// Frames sent.
    pub sent: u32,
    /// Receive errors (CRC, header).
    pub recv_errors: u32,
}

/// The radio as the mesh core sees it.
pub trait Radio {
    /// Drains one received frame into `buf`; `None` if nothing is waiting.
    fn recv_raw(&mut self, buf: &mut [u8; MAX_TRANS_UNIT]) -> Option<RxMeta>;
    /// Estimated time on air for a frame of `len` bytes (`getEstAirtimeFor`).
    fn est_airtime_ms(&self, len: usize) -> u32;
    /// Link quality score in 0..=1 for a frame (`packetScore`).
    fn packet_score(&self, snr: f32, len: usize) -> f32;
    /// Starts transmitting `frame` (`startSendRaw`); completion arrives via
    /// [`take_send_outcome`](Self::take_send_outcome).
    fn start_send_raw(&mut self, frame: &[u8]) -> Result<(), TxStartError>;
    /// One-shot: the outcome of the last send once finished, consuming it
    /// (ZephCore `isSendComplete`).
    fn take_send_outcome(&mut self) -> Option<TxOutcome>;
    /// True while a transmission is in progress.
    fn is_tx_active(&self) -> bool;
    /// Called after the outcome was taken (`onSendFinished`).
    fn on_send_finished(&mut self);
    /// True when the radio is in receive mode (`isInRecvMode`).
    fn is_in_recv_mode(&self) -> bool;
    /// RX-busy latch: a frame is being received (`isReceiving`, ADR 0006).
    fn is_receiving(&mut self) -> bool;
    /// False while the radio is initialising or recovering.
    fn is_radio_ready(&self) -> bool {
        true
    }
    /// Re-enters receive mode after a fault.
    fn recover_rx_state(&mut self) {}
    /// Noise floor in dBm.
    fn noise_floor(&self) -> i16 {
        0
    }
    /// Starts a noise-floor calibration with the given threshold.
    fn trigger_noise_floor_calibrate(&mut self, _threshold: i16) {}
    /// RSSI of the last frame in dBm.
    fn last_rssi(&self) -> f32 {
        0.0
    }
    /// SNR of the last frame in dB.
    fn last_snr(&self) -> f32 {
        0.0
    }
    /// Milliseconds until the radio wants [`maintenance`](Self::maintenance); `None` for never.
    fn ms_until_maintenance(&self, _now: u32) -> Option<u32> {
        None
    }
    /// Periodic radio upkeep.
    fn maintenance(&mut self, _now: u32) {}
    /// Packet counters.
    fn stats(&self) -> RadioStats {
        RadioStats::default()
    }
    /// Width of one listen-before-talk slot in ms: one CAD plus the RX-to-TX turnaround, so two
    /// nodes whose CADs start closer than this both read the channel as clear (ZephCore
    /// `getLbtSlotMs`). 0 means unknown; the caller then uses a fallback width.
    fn lbt_slot_ms(&self) -> u32 {
        0
    }
    /// Count of receptions that have ended, a packet or a CRC/header error, wrapping (ZephCore
    /// `getRxEndSeq`). A deferred transmit waits for it to move. A radio that cannot tell keeps
    /// it constant, and the dispatcher then retries on its timer only.
    fn rx_end_seq(&self) -> u32 {
        0
    }
    /// When the last reception ended, on the same time base as the mesh's
    /// [`MillisClock`](crate::time::MillisClock); 0 means unknown (ZephCore
    /// `getLastRxEndMillis`). The retry after a reception counts from here.
    fn last_rx_end_ms(&self) -> u32 {
        0
    }
    /// When the last decoded reception began, on the same time base as
    /// [`last_rx_end_ms`](Self::last_rx_end_ms): its end less the frame's airtime (ZephCore
    /// `getLastRxStartMillis`). 0 means unknown: nothing received yet, or the last reception ended
    /// in a CRC or header error, so its length is not known. A start that falls on 0 is reported
    /// as 1.
    ///
    /// It must describe the reception [`last_rx_end_ms`](Self::last_rx_end_ms) and
    /// [`rx_end_seq`](Self::rx_end_seq) describe. The dispatcher uses it to resume a backoff that
    /// a busy channel stopped; a radio that keeps the default 0 gets a fresh draw each time.
    fn last_rx_start_ms(&self) -> u32 {
        0
    }
    /// Starts transmitting `frame` without the listen-before-talk channel check (ZephCore
    /// `startSendRawNoLbt`). The dispatcher uses it once a packet has been refused for longer
    /// than [`DispatchHandler::lbt_ceiling_ms`](crate::dispatcher::DispatchHandler::lbt_ceiling_ms).
    /// A reception in progress may still refuse it. The default runs the normal start.
    fn start_send_raw_no_lbt(&mut self, frame: &[u8]) -> Result<(), TxStartError> {
        self.start_send_raw(frame)
    }
}
