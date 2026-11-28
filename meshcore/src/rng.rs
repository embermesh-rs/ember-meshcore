//! Random number source (DESIGN §3.3).

/// Random byte source. MUST be a CSPRNG on hardware: identity seeds come from it.
pub trait Rng {
    /// Fills `dest` with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]);

    /// Returns a value in `min..max` (`Utils.cpp:18-22`, plus ZephCore's `max <= min` guard).
    /// Modulo-biased, as upstream; fine for jitter, not for keys.
    fn next_int(&mut self, min: u32, max: u32) -> u32 {
        if max <= min {
            return min;
        }
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b) % (max - min) + min
    }
}

/// Marker for a [`Rng`] fit for key generation.
///
/// Implementing it is a promise that the source is a CSPRNG seeded from hardware entropy that has
/// been confirmed available (e.g. the RF-on condition on ESP32-S3, DESIGN §4 RNG row). Jitter-only
/// sources must implement [`Rng`] alone so they cannot reach [`LocalIdentity::generate`].
///
/// [`LocalIdentity::generate`]: crate::identity::LocalIdentity::generate
pub trait CryptoRng: Rng {}
