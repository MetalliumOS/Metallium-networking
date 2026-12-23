//! The two pages the Wi-Fi driver and Settings share, so that neither ever waits for the other (a busy driver, one still starting its radio, must not hang the app):
//!
//! * the **status page**, written by the driver and only read by Settings: the radio's state, why the last connection failed, the networks heard, and the one joined;
//! * the **command page**, written by Settings and read by the driver: one command at a time (scan, connect, disconnect), numbered. The driver looks at the number
//!   whenever it can; a new number is a new command. A connection's passphrase is on this page only until the driver has taken it: the driver wipes it, and says so
//!   on the status page (`done`, the number of the last command it took).
//!
//! Both are plain 4 KiB pages of little-endian fields. The status page is written under a sequence word (odd while it is being written, so a reader that sees an odd
//! number, or a number that changed while it copied, copies again); this module only encodes and decodes the bytes, the sides do the copying.
//!
//! Status page: `magic` u32, `seq` u32, `state` u8, `failure` u8, `count` u8, `joined` u8 (index into the networks, 0xFF none), `done` u32, the address `ipv4` u32 (0:
//! none yet), `mac` [6], 2 spare, then `count` networks of [`NET_LEN`] bytes from [`NETS_AT`]. Command page: `seq` u32, `op` u8, `ssid_len` u8, `pass_len` u8, 1 spare,
//! `bssid` [6] (all zero: any access point of that name), 6 spare, `ssid` [32] at 16, `passphrase` [64] at 48.

/// A page's size.
pub const PAGE: usize = 4096;
/// "WIFI", at the start of a status page the driver has written.
pub const MAGIC: u32 = 0x4946_4957;
/// Where the status page's sequence word is (the reader checks it before and after copying).
pub const SEQ_AT: usize = 4;
/// Where the networks start on the status page, and how long each entry is.
pub const NETS_AT: usize = 32;
pub const NET_LEN: usize = 48;
/// The most networks the page holds.
pub const MAX_NETS: usize = 64;
/// The longest passphrase (WPA2: 8 to 63 characters, or 64 hexadecimal digits for the key itself).
pub const MAX_PASS: usize = 64;

/// What the radio is doing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum State {
    /// No radio, or it was switched off.
    Off = 0,
    /// The radio is being brought up (its firmware, the chip's rings).
    Starting = 1,
    /// Up, not connected.
    Idle = 2,
    Scanning = 3,
    Connecting = 4,
    Connected = 5,
    /// The radio could not be brought up.
    Broken = 6,
}

impl State {
    pub fn from_u8(v: u8) -> State {
        match v {
            1 => State::Starting,
            2 => State::Idle,
            3 => State::Scanning,
            4 => State::Connecting,
            5 => State::Connected,
            6 => State::Broken,
            _ => State::Off,
        }
    }
}

/// Why the last connection did not come up (shown in Settings until the next try).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Failure {
    None = 0,
    /// The network was not heard.
    NotFound = 1,
    /// The access point refused the authentication or the association.
    Refused = 2,
    /// The 4-way handshake did not finish: almost always a wrong passphrase.
    Handshake = 3,
    /// No answer in time.
    Timeout = 4,
    /// The driver cannot do it yet.
    Unsupported = 5,
    /// The passphrase is not one WPA2 takes (8 to 63 characters, or 64 hexadecimal digits).
    BadPassphrase = 6,
    /// Something in the driver went wrong.
    Driver = 7,
}

impl Failure {
    pub fn from_u8(v: u8) -> Failure {
        match v {
            1 => Failure::NotFound,
            2 => Failure::Refused,
            3 => Failure::Handshake,
            4 => Failure::Timeout,
            5 => Failure::Unsupported,
            6 => Failure::BadPassphrase,
            7 => Failure::Driver,
            _ => Failure::None,
        }
    }
}

/// A network heard.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Net {
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub bssid: [u8; 6],
    pub channel: u8,
    /// The strongest signal heard from it, in dBm.
    pub signal: i8,
    /// WPA2 (or anything not open).
    pub protected: bool,
}

impl Net {
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..(self.ssid_len as usize).min(32)]
    }
}

/// The status page's contents.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    pub state: State,
    pub failure: Failure,
    pub count: u8,
    /// The network joined (or being joined): an index into `nets`.
    pub joined: Option<u8>,
    /// The number of the last command the driver took.
    pub done: u32,
    pub ipv4: [u8; 4],
    pub mac: [u8; 6],
    pub nets: [Net; MAX_NETS],
}

impl Default for Status {
    fn default() -> Status {
        Status { state: State::Off, failure: Failure::None, count: 0, joined: None, done: 0, ipv4: [0; 4], mac: [0; 6], nets: [Net::default(); MAX_NETS] }
    }
}

impl Status {
    pub fn nets(&self) -> &[Net] {
        &self.nets[..(self.count as usize).min(MAX_NETS)]
    }
}

/// Write `s` into `page` (all but the sequence word, which the writer handles).
pub fn encode_status(s: &Status, page: &mut [u8]) {
    if page.len() < PAGE {
        return;
    }
    page[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    page[8] = s.state as u8;
    page[9] = s.failure as u8;
    let count = (s.count as usize).min(MAX_NETS);
    page[10] = count as u8;
    page[11] = s.joined.unwrap_or(0xFF);
    page[12..16].copy_from_slice(&s.done.to_le_bytes());
    page[16..20].copy_from_slice(&s.ipv4);
    page[20..26].copy_from_slice(&s.mac);
    for (i, n) in s.nets[..count].iter().enumerate() {
        let e = &mut page[NETS_AT + i * NET_LEN..NETS_AT + (i + 1) * NET_LEN];
        e.fill(0);
        e[0] = n.ssid_len.min(32);
        e[1] = n.channel;
        e[2] = n.signal as u8;
        e[3] = n.protected as u8;
        e[4..10].copy_from_slice(&n.bssid);
        e[16..48].copy_from_slice(&n.ssid);
    }
}

/// Read a status page; `None` if no driver has written it.
pub fn decode_status(page: &[u8]) -> Option<Status> {
    if page.len() < PAGE || u32::from_le_bytes([page[0], page[1], page[2], page[3]]) != MAGIC {
        return None;
    }
    let mut s = Status { state: State::from_u8(page[8]), failure: Failure::from_u8(page[9]), ..Status::default() };
    let count = (page[10] as usize).min(MAX_NETS);
    s.count = count as u8;
    s.joined = ((page[11] as usize) < count).then_some(page[11]);
    s.done = u32::from_le_bytes([page[12], page[13], page[14], page[15]]);
    s.ipv4.copy_from_slice(&page[16..20]);
    s.mac.copy_from_slice(&page[20..26]);
    for i in 0..count {
        let e = &page[NETS_AT + i * NET_LEN..NETS_AT + (i + 1) * NET_LEN];
        let mut n = Net { ssid_len: e[0].min(32), channel: e[1], signal: e[2] as i8, protected: e[3] != 0, ..Net::default() };
        n.bssid.copy_from_slice(&e[4..10]);
        n.ssid.copy_from_slice(&e[16..48]);
        s.nets[i] = n;
    }
    Some(s)
}

/// What Settings asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Op {
    None = 0,
    Scan = 1,
    Connect = 2,
    Disconnect = 3,
    /// The Wi-Fi switch in Settings: turn the radio's use off (disconnect, no scans, state `Off`) and on again (`Idle`). The radio itself stays up.
    Off = 4,
    On = 5,
}

/// A command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Command {
    pub seq: u32,
    pub op: Op,
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    /// All zero: any access point of that name.
    pub bssid: [u8; 6],
    pub pass: [u8; MAX_PASS],
    pub pass_len: u8,
}

impl Command {
    pub fn new(seq: u32, op: Op) -> Command {
        Command { seq, op, ssid: [0; 32], ssid_len: 0, bssid: [0; 6], pass: [0; MAX_PASS], pass_len: 0 }
    }

    /// A connection to `ssid` (with `pass`, or none for an open network): `None` if either is too long.
    pub fn connect(seq: u32, ssid: &[u8], bssid: [u8; 6], pass: &[u8]) -> Option<Command> {
        if ssid.is_empty() || ssid.len() > 32 || pass.len() > MAX_PASS {
            return None;
        }
        let mut c = Command::new(seq, Op::Connect);
        c.ssid[..ssid.len()].copy_from_slice(ssid);
        c.ssid_len = ssid.len() as u8;
        c.bssid = bssid;
        c.pass[..pass.len()].copy_from_slice(pass);
        c.pass_len = pass.len() as u8;
        Some(c)
    }

    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..(self.ssid_len as usize).min(32)]
    }

    pub fn pass(&self) -> &[u8] {
        &self.pass[..(self.pass_len as usize).min(MAX_PASS)]
    }

    /// Forget the passphrase (the copy that was taken from the page).
    pub fn wipe(&mut self) {
        self.pass.fill(0);
        self.pass_len = 0;
    }
}

/// Write a command (its number last: the driver takes a command whose number is new).
pub fn encode_command(c: &Command, page: &mut [u8]) {
    if page.len() < PAGE {
        return;
    }
    page[4] = c.op as u8;
    page[5] = c.ssid_len.min(32);
    page[6] = c.pass_len.min(MAX_PASS as u8);
    page[8..14].copy_from_slice(&c.bssid);
    page[16..48].copy_from_slice(&c.ssid);
    page[48..48 + MAX_PASS].copy_from_slice(&c.pass);
    page[0..4].copy_from_slice(&c.seq.to_le_bytes());
}

pub fn decode_command(page: &[u8]) -> Option<Command> {
    if page.len() < PAGE {
        return None;
    }
    let op = match page[4] {
        1 => Op::Scan,
        2 => Op::Connect,
        3 => Op::Disconnect,
        4 => Op::Off,
        5 => Op::On,
        _ => Op::None,
    };
    let mut c = Command::new(u32::from_le_bytes([page[0], page[1], page[2], page[3]]), op);
    c.ssid_len = page[5].min(32);
    c.pass_len = page[6].min(MAX_PASS as u8);
    c.bssid.copy_from_slice(&page[8..14]);
    c.ssid.copy_from_slice(&page[16..48]);
    c.pass.copy_from_slice(&page[48..48 + MAX_PASS]);
    Some(c)
}

/// Where a command's passphrase lies on the command page: the driver zeroes it once it has a copy.
pub const PASS_AT: core::ops::Range<usize> = 48..48 + MAX_PASS;

/// The frame exchange between the Wi-Fi driver and the network driver (`netd`'s role-18 driver on a machine whose Wi-Fi sits in another task): Ethernet frames
/// in two single-producer rings of [`frames::SLOTS`] slots, in [`frames::PAGES`] pages after the command page. Received frames go from the Wi-Fi driver to the
/// network driver, frames to send the other way; each side moves only its own index (`head` the producer's, `tail` the consumer's), after the slot is written
/// or read.
pub mod frames {
    /// Pages of the exchange: one of words, then the slots.
    pub const PAGES: usize = 9;
    pub const BYTES: usize = PAGES * super::PAGE;
    /// The words (u32, little-endian): the link (1 up: connected and keyed), the station's address (6 bytes at `MAC`), then the four indexes.
    pub const LINK: usize = 0;
    pub const MAC: usize = 4;
    /// Received frames: the Wi-Fi driver moves `RX_HEAD`, the network driver `RX_TAIL`.
    pub const RX_HEAD: usize = 16;
    pub const RX_TAIL: usize = 20;
    /// Frames to send: the network driver moves `TX_HEAD`, the Wi-Fi driver `TX_TAIL`.
    pub const TX_HEAD: usize = 24;
    pub const TX_TAIL: usize = 28;
    /// Slots in each ring, and their size: the frame's length (u32) then the frame from byte 4.
    pub const SLOTS: usize = 8;
    pub const SLOT: usize = 2048;
    /// The longest frame a slot holds.
    pub const MAX_FRAME: usize = SLOT - 4;
    /// Where receive slot `i` and transmit slot `i` start.
    pub const fn rx_slot(i: usize) -> usize {
        super::PAGE + (i % SLOTS) * SLOT
    }
    pub const fn tx_slot(i: usize) -> usize {
        super::PAGE + (SLOTS + i % SLOTS) * SLOT
    }
    /// Frames waiting in a ring whose indexes are `head` and `tail` (they run on and wrap; a ring is full at `SLOTS`).
    pub fn waiting(head: u32, tail: u32) -> usize {
        (head.wrapping_sub(tail) as usize).min(SLOTS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_page_reads_back_as_it_was_written() {
        let mut s = Status { state: State::Connected, failure: Failure::None, count: 2, joined: Some(1), done: 7, ipv4: [192, 168, 1, 20], mac: [2, 0x4D, 0x45, 1, 2, 3], ..Status::default() };
        s.nets[0] = Net { ssid_len: 4, channel: 6, signal: -48, protected: true, bssid: [1, 2, 3, 4, 5, 6], ..Net::default() };
        s.nets[0].ssid[..4].copy_from_slice(b"home");
        s.nets[1] = Net { ssid_len: 32, channel: 149, signal: -83, protected: false, ..Net::default() };
        s.nets[1].ssid = [b'x'; 32];
        let mut page = [0u8; PAGE];
        assert_eq!(decode_status(&page), None, "nobody wrote it");
        encode_status(&s, &mut page);
        assert_eq!(decode_status(&page), Some(s));
        assert_eq!(decode_status(&page).unwrap().nets()[0].ssid(), b"home");
    }

    #[test]
    fn the_exchange_slots_fit_its_pages_and_the_words_do_not_overlap_them() {
        assert_eq!(frames::rx_slot(0), PAGE);
        assert_eq!(frames::tx_slot(0), frames::rx_slot(frames::SLOTS - 1) + frames::SLOT);
        assert_eq!(frames::tx_slot(frames::SLOTS - 1) + frames::SLOT, frames::BYTES);
        assert!(frames::TX_TAIL + 4 <= PAGE && frames::MAC + 6 <= frames::RX_HEAD);
        assert_eq!(frames::rx_slot(frames::SLOTS + 3), frames::rx_slot(3), "indexes wrap");
        assert_eq!((frames::waiting(5, 3), frames::waiting(1, u32::MAX)), (2, 2));
        assert!(frames::MAX_FRAME >= 1514);
    }

    #[test]
    fn a_joined_index_past_the_networks_is_none() {
        let mut page = [0u8; PAGE];
        encode_status(&Status { count: 1, joined: Some(5), ..Status::default() }, &mut page);
        assert_eq!(decode_status(&page).unwrap().joined, None);
    }

    #[test]
    fn a_command_reads_back_and_its_passphrase_can_be_wiped() {
        let c = Command::connect(3, b"home", [0; 6], b"correct horse").unwrap();
        let mut page = [0u8; PAGE];
        encode_command(&c, &mut page);
        let mut got = decode_command(&page).unwrap();
        assert_eq!(got, c);
        assert_eq!((got.ssid(), got.pass()), (&b"home"[..], &b"correct horse"[..]));
        page[PASS_AT].fill(0);
        assert!(decode_command(&page).unwrap().pass().iter().all(|&b| b == 0), "the page's copy is gone");
        got.wipe();
        assert!(got.pass().is_empty());
        assert_eq!(Command::connect(1, &[b'a'; 33], [0; 6], b""), None, "an SSID is at most 32 bytes");
        assert_eq!(Command::connect(1, b"a", [0; 6], &[b'p'; 65]), None, "a passphrase at most 64");
    }
}
