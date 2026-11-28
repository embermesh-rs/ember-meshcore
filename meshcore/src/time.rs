//! Clock traits (DESIGN §3.3, `MeshCore.h:98-126`).

/// Monotonic millisecond counter; wraps at `u32::MAX`. Compare with `wrapping_sub`.
pub trait MillisClock {
    /// Milliseconds since an arbitrary start.
    fn millis(&self) -> u32;
}

/// Where a wall-clock value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSource {
    /// Hardware RTC.
    Rtc,
    /// GPS fix; may step backwards.
    Gps,
    /// Set by the user.
    Manual,
    /// Agreed with neighbours.
    MeshConsensus,
    /// Restored after reboot; may step backwards.
    ClockReboot,
}

/// Why [`RtcClock::set`] refused a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    /// The value is earlier than the current time and the source may not step back.
    BackwardStep,
    /// The clock cannot be set.
    Unsupported,
}

impl core::fmt::Display for ClockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BackwardStep => "backward clock step refused",
            Self::Unsupported => "clock cannot be set",
        })
    }
}

/// Wall clock in UNIX seconds (`RTCClock`, `MeshCore.h:98`).
pub trait RtcClock {
    /// Current UNIX time in seconds (`getCurrentTime`).
    fn now(&self) -> u32;
    /// Sets the time (`setCurrentTime`); implementations decide which steps to accept.
    fn set(&mut self, t: u32, src: TimeSource) -> Result<(), ClockError>;
}

/// Strictly increasing timestamps on top of an [`RtcClock`] (`getCurrentTimeUnique`,
/// `MeshCore.h:119-125`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UniqueTime {
    last: u32,
}

impl UniqueTime {
    /// A generator that has issued nothing yet.
    pub const fn new() -> Self {
        Self { last: 0 }
    }

    /// The RTC time, or one more than the last value issued if the RTC has not moved past it.
    pub fn next(&mut self, rtc: &dyn RtcClock) -> u32 {
        let t = rtc.now();
        if t <= self.last {
            self.last = self.last.wrapping_add(1);
        } else {
            self.last = t;
        }
        self.last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rtc(u32);
    impl RtcClock for Rtc {
        fn now(&self) -> u32 {
            self.0
        }
        fn set(&mut self, t: u32, _src: TimeSource) -> Result<(), ClockError> {
            self.0 = t;
            Ok(())
        }
    }

    /// UNIT-RTC-001.
    #[test]
    fn unique_survives_repeat_and_backward() {
        let mut rtc = Rtc(100);
        let mut u = UniqueTime::new();
        assert_eq!(u.next(&rtc), 100);
        assert_eq!(u.next(&rtc), 101);
        rtc.0 = 50;
        assert_eq!(u.next(&rtc), 102);
        rtc.set(200, TimeSource::Manual).unwrap();
        assert_eq!(u.next(&rtc), 200);
    }

    #[test]
    fn unique_at_zero_and_wrap() {
        let rtc = Rtc(0);
        let mut u = UniqueTime::new();
        assert_eq!(u.next(&rtc), 1);
        let rtc = Rtc(u32::MAX);
        assert_eq!(u.next(&rtc), u32::MAX);
        assert_eq!(u.next(&rtc), 0);
    }
}
