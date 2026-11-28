//! Region map: named flood scopes with transport-code matching (`helpers/RegionMap`, W4a).
//!
//! The `regions2` file format is provided as byte-slice (de)serialisers; storage I/O lives
//! elsewhere. All integers are little-endian:
//!
//! ```text
//! header (10 bytes): reserved[3]  default_id u16  home_id u16  wildcard_flags u8  next_id u16
//! record (164 bytes): id u16  parent u16  name[31] (NUL padded)  flags u8  reserved[128]
//! ```
//!
//! Records follow until the end of the data. A trailing partial record is an error; extra
//! records beyond the map's capacity are ignored, as upstream.

use core::fmt;

use heapless::Vec;

use crate::packet::Packet;
use crate::transport_key::{TransportKey, TransportKeyStore};
use crate::txt::c_str;

/// Default capacity of a [`RegionMap`] (`MAX_REGION_ENTRIES`).
pub const MAX_REGION_ENTRIES: usize = 32;

/// Flood packets are denied for this region.
pub const REGION_DENY_FLOOD: u8 = 0x01;
/// Direct packets are denied for this region (reserved for future use).
pub const REGION_DENY_DIRECT: u8 = 0x02;

/// Size of a region name field, including its NUL terminator.
pub const REGION_NAME_SIZE: usize = 31;
/// Size of the `regions2` header.
pub const REGIONS_HEADER_SIZE: usize = 10;
/// Size of one `regions2` record.
pub const REGION_RECORD_SIZE: usize = 2 + 2 + REGION_NAME_SIZE + 1 + 128;

/// Errors from region map (de)serialisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionError {
    /// The data ends inside the header or a record.
    Truncated,
    /// The output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for RegionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "regions data truncated",
            Self::BufferTooSmall => "output buffer too small",
        })
    }
}

impl core::error::Error for RegionError {}

/// One region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RegionEntry {
    /// Region id; 0 is the wildcard.
    pub id: u16,
    /// Parent region id; 0 is the root.
    pub parent: u16,
    /// `REGION_DENY_*` flags.
    pub flags: u8,
    /// Name, NUL-terminated or padded (a leading `#` marks a hashtag region, `$` a private one).
    pub name: [u8; REGION_NAME_SIZE],
}

impl RegionEntry {
    /// Whether this is the wildcard (root) region.
    pub const fn is_wildcard(&self) -> bool {
        self.id == 0
    }

    /// The name up to the first NUL.
    pub fn name_bytes(&self) -> &[u8] {
        c_str(&self.name)
    }

    /// The name without a leading `#`.
    pub fn display_name(&self) -> &[u8] {
        skip_hash(self.name_bytes())
    }

    /// The name as text, if it is valid UTF-8.
    pub fn name_str(&self) -> Option<&str> {
        core::str::from_utf8(self.name_bytes()).ok()
    }

    fn set_name(&mut self, name: &[u8]) {
        let name = c_str(name);
        let n = name.len().min(REGION_NAME_SIZE - 1);
        self.name = [0; REGION_NAME_SIZE];
        self.name[..n].copy_from_slice(&name[..n]);
    }
}

fn skip_hash(name: &[u8]) -> &[u8] {
    name.strip_prefix(b"#").unwrap_or(name)
}

/// Where a looked-up entry lives.
#[derive(Clone, Copy)]
enum Slot {
    Wildcard,
    At(usize),
}

/// The region hierarchy with up to `N` named regions plus the wildcard root.
#[derive(Clone, Debug)]
pub struct RegionMap<const N: usize = MAX_REGION_ENTRIES> {
    next_id: u16,
    home_id: u16,
    default_id: u16,
    regions: Vec<RegionEntry, N>,
    wildcard: RegionEntry,
}

impl<const N: usize> Default for RegionMap<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RegionMap<N> {
    /// An empty map holding only the wildcard `*`, which allows flood and direct.
    pub fn new() -> Self {
        let mut m = Self::blank();
        m.init();
        m
    }

    /// An all-zero map for a blank role in `.bss` (P4-DESIGN section 3): no regions and a
    /// nameless wildcard. [`init`](Self::init) turns it into [`new`](Self::new).
    pub const fn blank() -> Self {
        Self {
            next_id: 0,
            home_id: 0,
            default_id: 0,
            regions: Vec::new(),
            wildcard: RegionEntry {
                id: 0,
                parent: 0,
                flags: 0,
                name: [0; REGION_NAME_SIZE],
            },
        }
    }

    /// Resets to an empty map holding only the wildcard `*`, in place.
    pub fn init(&mut self) {
        self.next_id = 1;
        self.home_id = 0;
        self.default_id = 0;
        self.regions.clear();
        self.wildcard = RegionEntry::default();
        self.wildcard.set_name(b"*");
    }

    /// Whether `c` may appear in a region name: alphanumerics, accented/UTF-8 bytes, `-`, `$`
    /// and `#`.
    pub const fn is_name_char(c: u8) -> bool {
        c == b'-' || c == b'$' || c == b'#' || c.is_ascii_digit() || c >= b'A'
    }

    fn slot_entry(&self, slot: Slot) -> &RegionEntry {
        match slot {
            Slot::Wildcard => &self.wildcard,
            Slot::At(i) => &self.regions[i],
        }
    }

    fn slot_entry_mut(&mut self, slot: Slot) -> &mut RegionEntry {
        match slot {
            Slot::Wildcard => &mut self.wildcard,
            Slot::At(i) => &mut self.regions[i],
        }
    }

    // ---- file format ------------------------------------------------------------------

    /// Loads a `regions2` image, replacing the current contents.
    ///
    /// As upstream, the map is reset first and holds every complete record read before an error;
    /// `Err(Truncated)` means the header or a record was cut short. A zero `next_id` in the
    /// header (corrupt) is replaced by 1 so that new regions never get the wildcard's id.
    pub fn load(&mut self, data: &[u8]) -> Result<(), RegionError> {
        self.regions.clear();
        self.next_id = 1;
        self.default_id = 0;
        self.home_id = 0;
        let (header, mut rest) = data
            .split_at_checked(REGIONS_HEADER_SIZE)
            .ok_or(RegionError::Truncated)?;
        self.default_id = u16::from_le_bytes([header[3], header[4]]);
        self.home_id = u16::from_le_bytes([header[5], header[6]]);
        self.wildcard.flags = header[7];
        self.next_id = u16::from_le_bytes([header[8], header[9]]).max(1);
        while !self.regions.is_full() && !rest.is_empty() {
            let (rec, tail) = rest
                .split_at_checked(REGION_RECORD_SIZE)
                .ok_or(RegionError::Truncated)?;
            let mut e = RegionEntry {
                id: u16::from_le_bytes([rec[0], rec[1]]),
                parent: u16::from_le_bytes([rec[2], rec[3]]),
                flags: rec[4 + REGION_NAME_SIZE],
                name: [0; REGION_NAME_SIZE],
            };
            e.name.copy_from_slice(&rec[4..4 + REGION_NAME_SIZE]);
            if e.id >= self.next_id {
                self.next_id = e.id.wrapping_add(1).max(1);
            }
            // Cannot fail: checked `is_full` above.
            let _ = self.regions.push(e);
            rest = tail;
        }
        Ok(())
    }

    /// Size in bytes of the `regions2` image [`RegionMap::save`] writes.
    pub fn saved_len(&self) -> usize {
        REGIONS_HEADER_SIZE + self.regions.len() * REGION_RECORD_SIZE
    }

    /// Writes the `regions2` image into `out` and returns its length.
    pub fn save(&self, out: &mut [u8]) -> Result<usize, RegionError> {
        let total = self.saved_len();
        let out = out.get_mut(..total).ok_or(RegionError::BufferTooSmall)?;
        out.fill(0);
        let (header, mut rest) = out.split_at_mut(REGIONS_HEADER_SIZE);
        header[3..5].copy_from_slice(&self.default_id.to_le_bytes());
        header[5..7].copy_from_slice(&self.home_id.to_le_bytes());
        header[7] = self.wildcard.flags;
        header[8..10].copy_from_slice(&self.next_id.to_le_bytes());
        for r in &self.regions {
            let (rec, tail) = rest.split_at_mut(REGION_RECORD_SIZE);
            rec[0..2].copy_from_slice(&r.id.to_le_bytes());
            rec[2..4].copy_from_slice(&r.parent.to_le_bytes());
            rec[4..4 + REGION_NAME_SIZE].copy_from_slice(&r.name);
            rec[4 + REGION_NAME_SIZE] = r.flags;
            rest = tail;
        }
        Ok(total)
    }

    // ---- editing ----------------------------------------------------------------------

    /// Adds a region, or re-parents the existing one with this name.
    ///
    /// `id` 0 allocates the next free id. New regions deny flood by default. `None` if the name
    /// has an illegal character, an existing region would become its own parent, the map is full
    /// (upstream overruns its array when `id` is given), the explicit `id` is already taken, or
    /// ids ran out. Names are cut to 30 bytes.
    pub fn put_region(&mut self, name: &[u8], parent_id: u16, id: u16) -> Option<&mut RegionEntry> {
        let name = c_str(name);
        if !name.iter().all(|&c| Self::is_name_char(c)) {
            return None;
        }
        if let Some(Slot::At(i)) = self.slot_by_name(name) {
            let region = &mut self.regions[i];
            if region.id == parent_id {
                return None;
            }
            region.parent = parent_id;
            return Some(region);
        }
        if self.regions.is_full() {
            return None;
        }
        let new_id = if id == 0 { self.next_id } else { id };
        if new_id == 0 || self.regions.iter().any(|r| r.id == new_id) {
            return None;
        }
        let mut region = RegionEntry {
            id: new_id,
            parent: parent_id,
            flags: REGION_DENY_FLOOD,
            name: [0; REGION_NAME_SIZE],
        };
        region.set_name(name);
        self.regions.push(region).ok()?;
        if id == 0 {
            self.next_id = self.next_id.wrapping_add(1);
        }
        self.regions.last_mut()
    }

    /// Removes the region with this id. Fails for the wildcard, for an unknown id, and while the
    /// region still has children.
    pub fn remove_region(&mut self, id: u16) -> bool {
        if id == 0 || self.regions.iter().any(|r| r.parent == id) {
            return false;
        }
        match self.regions.iter().position(|r| r.id == id) {
            Some(i) => {
                self.regions.remove(i);
                true
            }
            None => false,
        }
    }

    /// Removes all regions (home, default and `next_id` are kept).
    pub fn clear(&mut self) {
        self.regions.clear();
    }

    /// Clears the regions and takes over `src`'s next id (`resetFrom`).
    pub fn reset_from<const M: usize>(&mut self, src: &RegionMap<M>) {
        self.regions.clear();
        self.next_id = src.next_id;
    }

    // ---- lookup -----------------------------------------------------------------------

    fn slot_by_name(&self, name: &[u8]) -> Option<Slot> {
        let name = c_str(name);
        if name == b"*" {
            return Some(Slot::Wildcard);
        }
        let name = skip_hash(name);
        self.regions
            .iter()
            .position(|r| r.display_name() == name)
            .map(Slot::At)
    }

    fn slot_by_prefix(&self, prefix: &[u8]) -> Option<Slot> {
        let prefix = c_str(prefix);
        if prefix == b"*" {
            return Some(Slot::Wildcard);
        }
        let prefix = skip_hash(prefix);
        let mut partial = None;
        for (i, r) in self.regions.iter().enumerate() {
            if r.display_name() == prefix {
                return Some(Slot::At(i)); // a complete match wins
            }
            if r.display_name().starts_with(prefix) {
                partial = Some(Slot::At(i));
            }
        }
        partial
    }

    fn slot_by_id(&self, id: u16) -> Option<Slot> {
        if id == 0 {
            return Some(Slot::Wildcard);
        }
        self.regions.iter().position(|r| r.id == id).map(Slot::At)
    }

    /// Finds a region by name; `*` is the wildcard and a leading `#` is ignored.
    pub fn find_by_name(&self, name: &[u8]) -> Option<&RegionEntry> {
        self.slot_by_name(name).map(|s| self.slot_entry(s))
    }

    /// Mutable [`RegionMap::find_by_name`].
    pub fn find_by_name_mut(&mut self, name: &[u8]) -> Option<&mut RegionEntry> {
        let slot = self.slot_by_name(name)?;
        Some(self.slot_entry_mut(slot))
    }

    /// Finds a region by name or name prefix: a complete match wins, else the last region whose
    /// name starts with `prefix`.
    pub fn find_by_name_prefix(&self, prefix: &[u8]) -> Option<&RegionEntry> {
        self.slot_by_prefix(prefix).map(|s| self.slot_entry(s))
    }

    /// Mutable [`RegionMap::find_by_name_prefix`].
    pub fn find_by_name_prefix_mut(&mut self, prefix: &[u8]) -> Option<&mut RegionEntry> {
        let slot = self.slot_by_prefix(prefix)?;
        Some(self.slot_entry_mut(slot))
    }

    /// Finds a region by id; 0 is the wildcard.
    pub fn find_by_id(&self, id: u16) -> Option<&RegionEntry> {
        self.slot_by_id(id).map(|s| self.slot_entry(s))
    }

    /// Mutable [`RegionMap::find_by_id`].
    pub fn find_by_id_mut(&mut self, id: u16) -> Option<&mut RegionEntry> {
        let slot = self.slot_by_id(id)?;
        Some(self.slot_entry_mut(slot))
    }

    /// The home region; with no home set (id 0) this is the wildcard, as upstream.
    pub fn home_region(&self) -> Option<&RegionEntry> {
        self.find_by_id(self.home_id)
    }

    /// Sets the home region by id (`None` clears it).
    pub fn set_home_region(&mut self, id: Option<u16>) {
        self.home_id = id.unwrap_or(0);
    }

    /// The default region, if one is set and still exists.
    pub fn default_region(&self) -> Option<&RegionEntry> {
        if self.default_id == 0 {
            None
        } else {
            self.find_by_id(self.default_id)
        }
    }

    /// Sets the default region by id (`None` clears it).
    pub fn set_default_region(&mut self, id: Option<u16>) {
        self.default_id = id.unwrap_or(0);
    }

    /// The home region id (0 if none).
    pub const fn home_id(&self) -> u16 {
        self.home_id
    }

    /// The default region id (0 if none).
    pub const fn default_id(&self) -> u16 {
        self.default_id
    }

    /// The id the next automatically numbered region gets.
    pub const fn next_id(&self) -> u16 {
        self.next_id
    }

    /// The wildcard region.
    pub const fn wildcard(&self) -> &RegionEntry {
        &self.wildcard
    }

    /// The wildcard region, mutable (its flags are persisted).
    pub fn wildcard_mut(&mut self) -> &mut RegionEntry {
        &mut self.wildcard
    }

    /// The root of the hierarchy (the wildcard).
    pub const fn root(&self) -> &RegionEntry {
        &self.wildcard
    }

    /// Number of named regions.
    pub fn count(&self) -> usize {
        self.regions.len()
    }

    /// The `i`th named region.
    pub fn get_by_idx(&self, i: usize) -> Option<&RegionEntry> {
        self.regions.get(i)
    }

    /// Iterates the named regions in storage order.
    pub fn iter(&self) -> core::slice::Iter<'_, RegionEntry> {
        self.regions.iter()
    }

    // ---- transport codes --------------------------------------------------------------

    /// Collects the transport keys for a region into `out`; returns how many.
    ///
    /// `$` regions come from the keystore, `#` regions and plain names use the hashtag key
    /// `SHA-256("#name")[..16]`. Only one key is produced for hashtag regions.
    pub fn transport_keys_for<const K: usize>(
        store: &mut TransportKeyStore<K>,
        src: &RegionEntry,
        out: &mut [TransportKey],
    ) -> usize {
        let name = src.name_bytes();
        match name.first() {
            Some(b'$') => store.load_keys_for(src.id, out),
            _ => {
                let Some(slot) = out.first_mut() else {
                    return 0;
                };
                let mut tmp = [0u8; REGION_NAME_SIZE + 1];
                let full = if name.first() == Some(&b'#') {
                    name
                } else {
                    tmp[0] = b'#';
                    tmp[1..=name.len()].copy_from_slice(name);
                    &tmp[..=name.len()]
                };
                *slot = store.get_auto_key_for(src.id, full);
                1
            }
        }
    }

    /// Finds the region whose key produced the packet's first transport code.
    ///
    /// Code 0 selects the wildcard if it allows `mask` (ZephCore: upstream returns it
    /// regardless of flags). Otherwise the first region not denying `mask` with a key whose
    /// code matches. `None` if nothing matches.
    pub fn find_match<const K: usize>(
        &self,
        store: &mut TransportKeyStore<K>,
        packet: &Packet,
        mask: u8,
    ) -> Option<&RegionEntry> {
        let code = packet.transport_codes[0];
        if code == 0 {
            return (self.wildcard.flags & mask == 0).then_some(&self.wildcard);
        }
        self.regions.iter().find(|region| {
            if region.flags & mask != 0 {
                return false;
            }
            let mut keys = [TransportKey::default(); 4];
            let n = Self::transport_keys_for(store, region, &mut keys);
            keys[..n].iter().any(|k| k.calc_packet_code(packet) == code)
        })
    }

    // ---- export -----------------------------------------------------------------------

    /// Writes the comma-separated names of regions whose flags do (`invert`) or do not allow
    /// `mask`, wildcard first, into `dest` as a NUL-terminated string; returns the length without
    /// the NUL. Names that do not fit are skipped.
    pub fn export_names_to(&self, dest: &mut [u8], mask: u8, invert: bool) -> usize {
        let max_len = dest.len();
        if max_len == 0 {
            return 0;
        }
        let matches = |flags: u8| {
            if invert {
                flags & mask != 0
            } else {
                flags & mask == 0
            }
        };
        let mut pos = 0usize;
        let mut push = |name: &[u8], pos: &mut usize| {
            if *pos + name.len() + 2 < max_len {
                dest[*pos..*pos + name.len()].copy_from_slice(name);
                dest[*pos + name.len()] = b',';
                *pos += name.len() + 1;
            }
        };
        if matches(self.wildcard.flags) {
            push(b"*", &mut pos);
        }
        for r in self.regions.iter().filter(|r| matches(r.flags)) {
            push(r.display_name(), &mut pos);
        }
        pos = pos.saturating_sub(1); // drop the trailing comma
        dest[pos] = 0;
        pos
    }

    /// Writes the hierarchy as an indented tree, one region per line (` F` after names that
    /// allow flood, `^` after the home region), into `dest` as a NUL-terminated string.
    /// Returns the length without the NUL.
    ///
    /// Only whole lines are written (ZephCore): a line that does not fit is skipped.
    pub fn export_to(&self, dest: &mut [u8]) -> usize {
        let Some(first) = dest.first_mut() else {
            return 0;
        };
        *first = 0;
        let mut pos = 0usize;
        let mut visits = 0usize;
        self.export_node(dest, &mut pos, &self.wildcard, 0, &mut visits);
        pos
    }

    fn export_node(
        &self,
        dest: &mut [u8],
        pos: &mut usize,
        node: &RegionEntry,
        indent: usize,
        visits: &mut usize,
    ) {
        // A valid tree has at most N + 1 nodes; the bound stops duplicate ids from a corrupt
        // file from looping.
        if *visits > N {
            return;
        }
        *visits += 1;
        let name = node.display_name();
        let home = node.id == self.home_id;
        let allows_flood = node.flags & REGION_DENY_FLOOD == 0;
        let line_len =
            indent + name.len() + usize::from(home) + if allows_flood { 2 } else { 0 } + 1;
        if *pos + line_len < dest.len() {
            let line = &mut dest[*pos..*pos + line_len];
            let (pad, tail) = line.split_at_mut(indent);
            pad.fill(b' ');
            let (nm, mut tail) = tail.split_at_mut(name.len());
            nm.copy_from_slice(name);
            if home {
                tail[0] = b'^';
                tail = &mut tail[1..];
            }
            if allows_flood {
                tail[..2].copy_from_slice(b" F");
                tail = &mut tail[2..];
            }
            tail[0] = b'\n';
            *pos += line_len;
            dest[*pos] = 0;
        }
        for child in self.regions.iter().filter(|r| r.parent == node.id) {
            self.export_node(dest, pos, child, indent + 1, visits);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::PAYLOAD_TYPE_GRP_TXT;

    type Map = RegionMap<4>;

    /// `blank` is the zero state and `init` makes it `new`.
    #[test]
    fn blank_then_init_matches_new() {
        let mut m = Map::blank();
        assert_eq!(m.count(), 0);
        m.init();
        assert_eq!(std::format!("{m:?}"), std::format!("{:?}", Map::new()));
    }

    fn text(buf: &[u8], n: usize) -> &str {
        assert_eq!(buf[n], 0);
        core::str::from_utf8(&buf[..n]).expect("utf8")
    }

    fn packet_for(name: &[u8], payload: &[u8]) -> Packet {
        let mut p = Packet {
            header: PAYLOAD_TYPE_GRP_TXT << 2,
            ..Packet::default()
        };
        p.payload[..payload.len()].copy_from_slice(payload);
        p.payload_len = payload.len() as u8;
        p.transport_codes[0] =
            TransportKey::from_name(name).calc_transport_code(PAYLOAD_TYPE_GRP_TXT, payload);
        p
    }

    #[test]
    fn name_chars() {
        for c in b"azAZ09-$#\xC3[]\\_{" {
            // upstream accepts every byte >= b'A'
            assert!(Map::is_name_char(*c), "{c}");
        }
        for c in b" ,:*?\0/.!@" {
            assert!(!Map::is_name_char(*c), "{c}");
        }
    }

    #[test]
    fn put_find_and_defaults() {
        let mut m = Map::new();
        let a = m.put_region(b"alpha", 0, 0).expect("put");
        assert_eq!((a.id, a.flags, a.parent), (1, REGION_DENY_FLOOD, 0));
        let b = m.put_region(b"#beta", 1, 0).expect("put");
        assert_eq!((b.id, b.parent), (2, 1));
        assert_eq!(m.find_by_name(b"beta").map(|r| r.id), Some(2));
        assert_eq!(m.find_by_name(b"#beta").map(|r| r.id), Some(2));
        assert_eq!(m.find_by_name(b"*").map(|r| r.id), Some(0));
        assert!(m.find_by_name(b"nope").is_none());
        assert_eq!(m.find_by_id(0).map(|r| r.is_wildcard()), Some(true));
        assert_eq!(m.find_by_id(2).and_then(|r| r.name_str()), Some("#beta"));
        assert!(m.find_by_id(9).is_none());
        // Re-put re-parents; self-parent is refused.
        assert_eq!(m.put_region(b"beta", 0, 0).map(|r| r.parent), Some(0));
        assert!(m.put_region(b"beta", 2, 0).is_none());
        assert_eq!(m.count(), 2);
        // Illegal characters and a duplicate explicit id.
        assert!(m.put_region(b"bad name", 0, 0).is_none());
        assert!(m.put_region(b"x,y", 0, 0).is_none());
        assert!(m.put_region(b"gamma", 0, 1).is_none());
        assert_eq!(m.put_region(b"gamma", 0, 7).map(|r| r.id), Some(7));
        assert_eq!(m.next_id(), 3);
    }

    #[test]
    fn capacity_and_long_names() {
        let mut m = Map::new();
        for n in [&b"a"[..], b"b", b"c", b"d"] {
            assert!(m.put_region(n, 0, 0).is_some());
        }
        assert!(m.put_region(b"e", 0, 0).is_none());
        assert!(m.put_region(b"e", 0, 99).is_none()); // explicit id when full: no overrun
        let mut m = Map::new();
        let long = [b'x'; 40];
        let r = m.put_region(&long, 0, 0).expect("put");
        assert_eq!(r.name_bytes().len(), 30);
    }

    #[test]
    fn id_exhaustion() {
        let mut m = Map::new();
        m.put_region(b"a", 0, 0xFFFF).expect("put");
        // Load a header whose next_id is 0xFFFF then wraps: ids never reach 0.
        let mut buf = [0u8; 10 + 164];
        let n = m.save(&mut buf).expect("save");
        assert_eq!(n, buf.len());
        let mut m2 = Map::new();
        m2.load(&buf).expect("load");
        assert_eq!(m2.next_id(), 1); // 0xFFFF + 1 wraps to 0, clamped to 1
        assert_eq!(m2.put_region(b"b", 0, 0).map(|r| r.id), Some(1));
    }

    #[test]
    fn prefix_search() {
        let mut m = Map::new();
        m.put_region(b"north", 0, 0);
        m.put_region(b"northeast", 0, 0);
        m.put_region(b"south", 0, 0);
        assert_eq!(m.find_by_name_prefix(b"north").map(|r| r.id), Some(1)); // exact wins
        assert_eq!(m.find_by_name_prefix(b"nort").map(|r| r.id), Some(2)); // last partial
        assert_eq!(m.find_by_name_prefix(b"#so").map(|r| r.id), Some(3));
        assert!(m.find_by_name_prefix(b"x").is_none());
        assert_eq!(m.find_by_name_prefix(b"*").map(|r| r.id), Some(0));
        assert!(m.find_by_name_prefix(b"northeastern").is_none());
    }

    #[test]
    fn remove_rules() {
        let mut m = Map::new();
        m.put_region(b"p", 0, 0);
        m.put_region(b"c", 1, 0);
        assert!(!m.remove_region(0));
        assert!(!m.remove_region(1)); // has a child
        assert!(!m.remove_region(9)); // unknown
        assert!(m.remove_region(2));
        assert!(m.remove_region(1));
        assert_eq!(m.count(), 0);
        m.put_region(b"a", 0, 0);
        m.put_region(b"b", 0, 0);
        m.put_region(b"c", 0, 0);
        assert!(m.remove_region(4));
        assert_eq!(m.get_by_idx(1).map(|r| r.id), Some(5)); // order preserved
    }

    #[test]
    fn home_and_default() {
        let mut m = Map::new();
        m.put_region(b"a", 0, 0);
        assert_eq!(m.home_region().map(|r| r.id), Some(0)); // upstream: wildcard
        assert!(m.default_region().is_none());
        m.set_home_region(Some(1));
        m.set_default_region(Some(1));
        assert_eq!((m.home_id(), m.default_id()), (1, 1));
        assert_eq!(m.default_region().map(|r| r.id), Some(1));
        m.set_default_region(Some(77));
        assert!(m.default_region().is_none()); // dangling id
        m.set_default_region(None);
        assert_eq!(m.default_id(), 0);
    }

    fn sample() -> Map {
        let mut m = Map::new();
        m.put_region(b"#uk", 0, 0).expect("put");
        m.put_region(b"london", 1, 0).expect("put");
        m.put_region(b"$secret", 0, 0).expect("put");
        m.find_by_name_mut(b"uk").expect("uk").flags = 0;
        m.set_home_region(Some(2));
        m.set_default_region(Some(1));
        m.wildcard_mut().flags = REGION_DENY_DIRECT;
        m
    }

    #[test]
    fn file_format_layout_and_round_trip() {
        let m = sample();
        let mut buf = [0xAAu8; 10 + 3 * 164 + 5];
        let n = m.save(&mut buf).expect("save");
        assert_eq!(n, 10 + 3 * 164);
        assert_eq!(&buf[..3], &[0, 0, 0]);
        assert_eq!(&buf[3..5], &1u16.to_le_bytes()); // default
        assert_eq!(&buf[5..7], &2u16.to_le_bytes()); // home
        assert_eq!(buf[7], REGION_DENY_DIRECT);
        assert_eq!(&buf[8..10], &4u16.to_le_bytes()); // next_id
        let rec = &buf[10..10 + 164];
        assert_eq!(&rec[0..4], &[1, 0, 0, 0]);
        assert_eq!(&rec[4..8], b"#uk\0");
        assert!(rec[8..35].iter().all(|&b| b == 0));
        assert_eq!(rec[35], 0); // flags
        assert!(rec[36..].iter().all(|&b| b == 0));
        let mut m2 = Map::new();
        m2.load(&buf[..n]).expect("load");
        let mut buf2 = [0u8; 10 + 3 * 164];
        assert_eq!(m2.save(&mut buf2), Ok(n));
        assert_eq!(&buf[..n], &buf2[..]);
        assert_eq!(m2.count(), 3);
        assert_eq!(m2.home_id(), 2);
    }

    #[test]
    fn load_malformed() {
        let mut m = Map::new();
        assert_eq!(m.load(&[]), Err(RegionError::Truncated));
        assert_eq!(m.load(&[0; 9]), Err(RegionError::Truncated));
        assert_eq!(m.load(&[0; 10]), Ok(())); // header only: empty map
        // One complete record then a partial one: the complete one is kept.
        let mut img = std::vec![0u8; 10 + 164 + 100];
        img[8] = 1;
        img[10] = 5;
        img[14] = b'a';
        assert_eq!(m.load(&img), Err(RegionError::Truncated));
        assert_eq!(m.count(), 1);
        assert_eq!(m.next_id(), 6);
        // Records past capacity are ignored.
        let mut img = std::vec![0u8; 10 + 164 * 6];
        for (i, rec) in img[10..].chunks_mut(164).enumerate() {
            rec[0] = i as u8 + 1;
            rec[4] = b'a' + i as u8;
        }
        assert_eq!(m.load(&img), Ok(()));
        assert_eq!(m.count(), 4);
        // Garbage names (no NUL) must not break lookups.
        let mut img = std::vec![0u8; 10 + 164];
        img[10] = 1;
        img[14..45].fill(b'z');
        m.load(&img).expect("load");
        assert_eq!(m.get_by_idx(0).map(|r| r.name_bytes().len()), Some(31));
        assert!(m.find_by_name(b"zzz").is_none());
    }

    #[test]
    fn save_buffer_too_small() {
        let m = sample();
        let mut small = [0u8; 10 + 2 * 164];
        assert_eq!(m.save(&mut small), Err(RegionError::BufferTooSmall));
        assert_eq!(
            Map::new().save(&mut [0; 9]),
            Err(RegionError::BufferTooSmall)
        );
        assert_eq!(Map::new().save(&mut [0; 10]), Ok(10));
    }

    #[test]
    fn transport_keys_by_name_kind() {
        let mut store = TransportKeyStore::<16>::new();
        let mut m = Map::new();
        m.put_region(b"#uk", 0, 0);
        m.put_region(b"fr", 0, 0);
        m.put_region(b"$priv", 0, 0);
        let mut out = [TransportKey::default(); 4];
        let uk = *m.find_by_id(1).expect("uk");
        let fr = *m.find_by_id(2).expect("fr");
        let pv = *m.find_by_id(3).expect("priv");
        assert_eq!(Map::transport_keys_for(&mut store, &uk, &mut out), 1);
        assert_eq!(out[0], TransportKey::from_name(b"#uk"));
        assert_eq!(Map::transport_keys_for(&mut store, &fr, &mut out), 1);
        assert_eq!(out[0], TransportKey::from_name(b"#fr")); // implicit hashtag
        assert_eq!(Map::transport_keys_for(&mut store, &pv, &mut out), 0); // keystore empty
        assert_eq!(Map::transport_keys_for(&mut store, &uk, &mut []), 0);
        // Full-length name: '#' + 30 bytes fits.
        let mut e = RegionEntry {
            id: 9,
            ..RegionEntry::default()
        };
        e.name[..30].fill(b'q');
        assert_eq!(Map::transport_keys_for(&mut store, &e, &mut out), 1);
        let mut want = [b'q'; 31];
        want[0] = b'#';
        assert_eq!(out[0], TransportKey::from_name(&want));
    }

    #[test]
    fn find_match_cases() {
        let mut store = TransportKeyStore::<16>::new();
        let mut m = Map::new();
        m.put_region(b"#uk", 0, 0);
        m.put_region(b"#fr", 0, 0);
        let p = packet_for(b"#fr", b"payload");
        // Both denied for flood by default: no match.
        assert!(m.find_match(&mut store, &p, REGION_DENY_FLOOD).is_none());
        m.find_by_name_mut(b"fr").expect("fr").flags = 0;
        assert_eq!(
            m.find_match(&mut store, &p, REGION_DENY_FLOOD)
                .map(|r| r.id),
            Some(2)
        );
        // Mask that the region does not deny.
        assert_eq!(
            m.find_match(&mut store, &p, REGION_DENY_DIRECT)
                .map(|r| r.id),
            Some(2)
        );
        // Wrong code.
        let q = packet_for(b"#de", b"payload");
        assert!(m.find_match(&mut store, &q, REGION_DENY_FLOOD).is_none());
        // Code 0: wildcard if it allows.
        let mut z = Packet::default();
        assert_eq!(
            m.find_match(&mut store, &z, REGION_DENY_FLOOD)
                .map(|r| r.id),
            Some(0)
        );
        m.wildcard_mut().flags = REGION_DENY_FLOOD;
        assert!(m.find_match(&mut store, &z, REGION_DENY_FLOOD).is_none());
        z.transport_codes[0] = 0xFFFF;
        assert!(m.find_match(&mut store, &z, REGION_DENY_FLOOD).is_none());
    }

    #[test]
    fn export_names() {
        let m = sample();
        let mut buf = [0xFFu8; 64];
        let n = m.export_names_to(&mut buf, REGION_DENY_FLOOD, false);
        assert_eq!(text(&buf, n), "*,uk");
        let n = m.export_names_to(&mut buf, REGION_DENY_FLOOD, true);
        assert_eq!(text(&buf, n), "london,$secret");
        let n = m.export_names_to(&mut buf, REGION_DENY_DIRECT, true);
        assert_eq!(text(&buf, n), "*");
        // Names that do not fit are skipped; never writes past dest.
        let mut tiny = [0xFFu8; 6];
        let n = m.export_names_to(&mut tiny, REGION_DENY_FLOOD, true);
        assert_eq!(text(&tiny, n), "");
        let mut tiny = [0xFFu8; 8];
        let n = m.export_names_to(&mut tiny, REGION_DENY_FLOOD, false);
        assert_eq!(text(&tiny, n), "*,uk");
        assert_eq!(m.export_names_to(&mut [], 1, false), 0);
        let mut one = [0xFFu8; 1];
        assert_eq!(m.export_names_to(&mut one, 1, false), 0);
        assert_eq!(one[0], 0);
    }

    #[test]
    fn export_tree() {
        let m = sample();
        let mut buf = [0u8; 128];
        let n = m.export_to(&mut buf);
        // Wildcard allows flood (flags has only DENY_DIRECT); home is id 2 (london).
        assert_eq!(text(&buf, n), "* F\n uk F\n  london^\n $secret\n");
        // Whole lines only: 12 bytes holds "* F\n uk F\n" (10) but not the next line.
        let mut small = [0xFFu8; 12];
        let n = m.export_to(&mut small);
        assert_eq!(text(&small, n), "* F\n uk F\n");
        let mut small = [0xFFu8; 4];
        let n = m.export_to(&mut small);
        assert_eq!(text(&small, n), "");
        assert_eq!(m.export_to(&mut []), 0);
    }

    #[test]
    fn export_survives_corrupt_cycles() {
        // Duplicate ids forming a loop: a(id1,parent2), b(id2,parent1), c(id1,parent0).
        let mut img = std::vec![0u8; 10 + 3 * 164];
        img[8] = 3;
        let recs = [(1u8, 2u8, b'a'), (2, 1, b'b'), (1, 0, b'c')];
        for (rec, (id, parent, name)) in img[10..].chunks_mut(164).zip(recs) {
            rec[0] = id;
            rec[2] = parent;
            rec[4] = name;
        }
        let mut m = Map::new();
        m.load(&img).expect("load");
        let mut buf = [0u8; 4096];
        let n = m.export_to(&mut buf);
        assert!(n < buf.len());
        assert!(text(&buf, n).lines().count() <= 5);
    }

    #[test]
    fn reset_from_and_clear() {
        let src = sample();
        let mut m = Map::new();
        m.put_region(b"x", 0, 0);
        m.reset_from(&src);
        assert_eq!((m.count(), m.next_id()), (0, 4));
        let mut s = sample();
        s.clear();
        assert_eq!(s.count(), 0);
        assert_eq!(s.home_id(), 2); // kept, as upstream
    }
}
