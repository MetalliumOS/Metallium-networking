//! The station: the sequence that takes a radio from nothing to an association with a WPA2-Personal (or open) network and keeps track of it. It scans the channels for the SSID, picks
//! the strongest joinable access point, authenticates, associates and runs the 4-way handshake, retrying and timing out as the standard's management exchange needs. Like the rest of
//! the crate it owns no radio and no clock: the caller feeds in received frames (`rx`) and the time (`poll`), and acts on what comes back (`Output`: tune the radio, transmit a frame,
//! and the events that say the link is up, down or failed). `next_timer` says when `poll` is next due.
use crate::frame::{self, Bss, Header};
use crate::ie::{self, Rsn};
use crate::wpa::{self, Keys, Supplicant, MAX_RSN};

/// Time a radio stays on a channel waiting for beacons and probe responses, in milliseconds.
const DWELL_MS: u64 = 120;
/// The management exchanges: how long to wait for an answer, and how many times to ask.
const RETRY_MS: u64 = 300;
const TRIES: u8 = 4;
/// From the association's success to the handshake's first message and on to its completion.
const HANDSHAKE_MS: u64 = 5000;
/// Rounds of scanning without finding the network before giving up.
const SCAN_ROUNDS: u8 = 3;
/// A frame buffer for `Output::send` should be at least this long (the longest frame the station builds is an association request or the handshake's second message).
pub const OUT_MIN: usize = 512;
const EAPOL_ETHERTYPE: [u8; 2] = [0x88, 0x8E];

/// What to join.
#[derive(Clone, Copy)]
pub struct Config {
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    /// The pairwise master key (`wpa::pmk_from_passphrase`), or `None` for an open network.
    pub pmk: Option<[u8; wpa::PMK]>,
    pub mac: [u8; 6],
    /// The channels to scan, in order (the 2.4 GHz channels the regulatory domain allows).
    pub channels: [u8; 14],
    pub channel_count: usize,
}

impl Config {
    pub fn new(ssid: &[u8], passphrase: Option<&[u8]>, mac: [u8; 6]) -> Option<Config> {
        if ssid.len() > 32 {
            return None;
        }
        let mut c = Config { ssid: [0; 32], ssid_len: ssid.len(), pmk: passphrase.map(|p| wpa::pmk_from_passphrase(p, ssid)), mac, channels: [0; 14], channel_count: 11 };
        c.ssid[..ssid.len()].copy_from_slice(ssid);
        for (i, ch) in c.channels.iter_mut().enumerate().take(11) {
            *ch = i as u8 + 1;
        }
        Some(c)
    }

    fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// No access point with the SSID, joinable with this configuration, answered the scans.
    NoNetwork,
    AuthTimeout,
    AssocTimeout,
    HandshakeTimeout,
    /// The access point refused (the 802.11 status code).
    Rejected(u16),
    /// The access point deauthenticated or disassociated us while joining (reason code).
    Deauthenticated(u16),
    /// The handshake's third message failed its integrity check. (An access point that sees a bad second message just stays silent, so a wrong passphrase usually shows up as
    /// `HandshakeTimeout`; this is what a forged or corrupted third message looks like.)
    WrongPassphrase,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// The link is up. `keys` is `None` for an open network.
    Connected { bssid: [u8; 6], channel: u8, aid: u16, keys: Option<Keys> },
    /// The access point ended an established association (reason code).
    Disconnected(u16),
    Failed(Failure),
}

/// What the caller does next, in this order: tune the radio, transmit the frame (in the buffer passed in, this long), then note the event.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Output {
    pub tune: Option<u8>,
    pub send: Option<usize>,
    pub event: Option<Event>,
}

#[derive(Clone, Copy)]
struct Candidate {
    bssid: [u8; 6],
    channel: u8,
    rssi: i8,
    rsn: [u8; MAX_RSN],
    rsn_len: usize,
}

enum State {
    Idle,
    Scan { idx: usize, round: u8, until: u64, best: Option<Candidate> },
    Auth { ap: Candidate, tries: u8, deadline: u64 },
    Assoc { ap: Candidate, tries: u8, deadline: u64 },
    Handshake { ap: Candidate, aid: u16, sup: Supplicant, deadline: u64 },
    Connected { bssid: [u8; 6] },
}

pub struct Station {
    cfg: Config,
    state: State,
    seq: u16,
    snonce: [u8; 32],
}

impl Station {
    pub fn new(cfg: Config) -> Station {
        Station { cfg, state: State::Idle, seq: 0, snonce: [0; 32] }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.state, State::Connected { .. })
    }

    /// Begin joining. `snonce` is 32 random bytes (the handshake's station nonce); the stack has no entropy of its own.
    pub fn connect(&mut self, now: u64, snonce: [u8; 32], out: &mut [u8]) -> Output {
        self.snonce = snonce;
        self.scan_channel(now, 0, 0, out)
    }

    /// Join the access point of `beacon` (a beacon or probe response heard on `channel`, the radio already there) at once, without scanning: authentication first.
    /// `Err(NoNetwork)` if it is not the configured network or cannot be joined with this configuration (an open network with a passphrase, WPA2 without CCMP and PSK).
    pub fn join(&mut self, now: u64, beacon: &[u8], rssi: i8, channel: u8, snonce: [u8; 32], out: &mut [u8]) -> Result<Output, Failure> {
        let bss = Bss::parse(beacon).map_err(|_| Failure::NoNetwork)?;
        let ap = self.candidate(&bss, rssi, channel).ok_or(Failure::NoNetwork)?;
        self.snonce = snonce;
        Ok(self.start_auth(now, ap, 1, out))
    }

    /// The access point being joined or joined: (its address, its channel).
    pub fn ap(&self) -> Option<([u8; 6], u8)> {
        match &self.state {
            State::Auth { ap, .. } | State::Assoc { ap, .. } | State::Handshake { ap, .. } => Some((ap.bssid, ap.channel)),
            State::Connected { bssid } => Some((*bssid, 0)),
            _ => None,
        }
    }

    /// Leave: a deauthentication frame if associated, and back to idle.
    pub fn disconnect(&mut self, out: &mut [u8]) -> Output {
        let bssid = match self.state {
            State::Auth { ap, .. } | State::Assoc { ap, .. } | State::Handshake { ap, .. } => Some(ap.bssid),
            State::Connected { bssid } => Some(bssid),
            _ => None,
        };
        self.state = State::Idle;
        match bssid {
            Some(b) => Output { send: self.next(|s, q| frame::deauth(out, &s.cfg.mac, &b, 3, q)), ..Output::default() },
            None => Output::default(),
        }
    }

    /// The time `poll` is next due, if something is waiting.
    pub fn next_timer(&self) -> Option<u64> {
        match &self.state {
            State::Scan { until, .. } => Some(*until),
            State::Auth { deadline, .. } | State::Assoc { deadline, .. } | State::Handshake { deadline, .. } => Some(*deadline),
            _ => None,
        }
    }

    fn next(&mut self, f: impl FnOnce(&Self, u16) -> Result<usize, frame::Error>) -> Option<usize> {
        self.seq = (self.seq + 1) & 0xFFF;
        f(self, self.seq).ok()
    }

    fn scan_channel(&mut self, now: u64, idx: usize, round: u8, out: &mut [u8]) -> Output {
        let best = match core::mem::replace(&mut self.state, State::Idle) {
            State::Scan { best, .. } => best,
            _ => None,
        };
        self.state = State::Scan { idx, round, until: now + DWELL_MS, best };
        let ssid = self.cfg.ssid;
        let n = self.cfg.ssid_len;
        Output { tune: Some(self.cfg.channels[idx]), send: self.next(|s, q| frame::probe_request(out, &s.cfg.mac, &ssid[..n], q)), event: None }
    }

    fn start_auth(&mut self, now: u64, ap: Candidate, tries: u8, out: &mut [u8]) -> Output {
        self.state = State::Auth { ap, tries, deadline: now + RETRY_MS };
        Output { tune: (tries == 1).then_some(ap.channel), send: self.next(|s, q| frame::auth_request(out, &s.cfg.mac, &ap.bssid, q)), event: None }
    }

    fn start_assoc(&mut self, now: u64, ap: Candidate, tries: u8, out: &mut [u8]) -> Output {
        self.state = State::Assoc { ap, tries, deadline: now + RETRY_MS };
        let ssid = self.cfg.ssid;
        let n = self.cfg.ssid_len;
        let rsn = self.cfg.pmk.is_some().then_some(&ie::STA_RSN[..]);
        Output { tune: None, send: self.next(|s, q| frame::assoc_request(out, &s.cfg.mac, &ap.bssid, &ssid[..n], rsn, ap.channel, q)), event: None }
    }

    fn fail(&mut self, f: Failure) -> Output {
        self.state = State::Idle;
        Output { event: Some(Event::Failed(f)), ..Output::default() }
    }

    /// Time has passed: advance the scan, retry or time out whatever is waiting.
    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> Output {
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Scan { idx, round, until, best } if now >= until => {
                if idx + 1 < self.cfg.channel_count {
                    self.state = State::Scan { idx, round, until, best };
                    return self.scan_channel(now, idx + 1, round, out);
                }
                match best {
                    Some(ap) => self.start_auth(now, ap, 1, out),
                    None if round + 1 < SCAN_ROUNDS => {
                        self.state = State::Scan { idx, round, until, best: None };
                        self.scan_channel(now, 0, round + 1, out)
                    }
                    None => self.fail(Failure::NoNetwork),
                }
            }
            State::Auth { ap, tries, deadline } if now >= deadline => {
                if tries < TRIES {
                    self.start_auth(now, ap, tries + 1, out)
                } else {
                    self.fail(Failure::AuthTimeout)
                }
            }
            State::Assoc { ap, tries, deadline } if now >= deadline => {
                if tries < TRIES {
                    self.start_assoc(now, ap, tries + 1, out)
                } else {
                    self.fail(Failure::AssocTimeout)
                }
            }
            State::Handshake { deadline, .. } if now >= deadline => self.fail(Failure::HandshakeTimeout),
            other => {
                self.state = other;
                Output::default()
            }
        }
    }

    /// A frame arrived (without its checksum), `rssi` in dBm.
    pub fn rx(&mut self, now: u64, f: &[u8], rssi: i8, out: &mut [u8]) -> Output {
        let Ok(h) = Header::parse(f) else { return Output::default() };
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Scan { idx, round, until, mut best } => {
                if let Ok(bss) = Bss::parse(f) {
                    if let Some(c) = self.candidate(&bss, rssi, self.cfg.channels[idx]) {
                        if best.is_none_or(|b| c.rssi > b.rssi) {
                            best = Some(c);
                        }
                    }
                }
                self.state = State::Scan { idx, round, until, best };
                Output::default()
            }
            State::Auth { ap, tries, deadline } => {
                self.state = State::Auth { ap, tries, deadline };
                if let Some(o) = self.deauthenticated(f, &ap.bssid) {
                    return o;
                }
                match frame::auth_response(f, &ap.bssid) {
                    Ok(0) => self.start_assoc(now, ap, 1, out),
                    Ok(status) => self.fail(Failure::Rejected(status)),
                    Err(_) => Output::default(),
                }
            }
            State::Assoc { ap, tries, deadline } => {
                self.state = State::Assoc { ap, tries, deadline };
                if let Some(o) = self.deauthenticated(f, &ap.bssid) {
                    return o;
                }
                match frame::assoc_response(f, &ap.bssid) {
                    Ok((0, aid)) => match self.cfg.pmk {
                        None => {
                            self.state = State::Connected { bssid: ap.bssid };
                            Output { event: Some(Event::Connected { bssid: ap.bssid, channel: ap.channel, aid, keys: None }), ..Output::default() }
                        }
                        Some(pmk) => match Supplicant::new(pmk, ap.bssid, self.cfg.mac, self.snonce, &ie::STA_RSN, &ap.rsn[..ap.rsn_len]) {
                            Some(sup) => {
                                self.state = State::Handshake { ap, aid, sup, deadline: now + HANDSHAKE_MS };
                                Output::default()
                            }
                            None => self.fail(Failure::Rejected(0xFFFF)),
                        },
                    },
                    Ok((status, _)) => self.fail(Failure::Rejected(status)),
                    Err(_) => Output::default(),
                }
            }
            State::Handshake { ap, aid, mut sup, deadline } => {
                if let Some(o) = self.deauthenticated(f, &ap.bssid) {
                    return o;
                }
                let mut eth = [0u8; 400];
                let mut eapol = None;
                if h.addr2 == ap.bssid {
                    if let Ok(n) = frame::data_to_ethernet(f, &mut eth) {
                        if n >= 14 && eth[12..14] == EAPOL_ETHERTYPE {
                            eapol = Some(n);
                        }
                    }
                }
                let Some(n) = eapol else {
                    self.state = State::Handshake { ap, aid, sup, deadline };
                    return Output::default();
                };
                let mut reply = [0u8; 300];
                match sup.receive(&eth[14..n], &mut reply) {
                    Ok(o) => {
                        // the reply goes out as an unprotected data frame to the access point
                        let mut e = [0u8; 340];
                        e[0..6].copy_from_slice(&ap.bssid);
                        e[6..12].copy_from_slice(&self.cfg.mac);
                        e[12..14].copy_from_slice(&EAPOL_ETHERTYPE);
                        e[14..14 + o.reply].copy_from_slice(&reply[..o.reply]);
                        self.seq = (self.seq + 1) & 0xFFF;
                        let send = frame::ethernet_to_data(&e[..14 + o.reply], &ap.bssid, &self.cfg.mac, false, self.seq, out).ok().map(|(_, t)| t);
                        match o.keys {
                            Some(keys) => {
                                self.state = State::Connected { bssid: ap.bssid };
                                Output { tune: None, send, event: Some(Event::Connected { bssid: ap.bssid, channel: ap.channel, aid, keys: Some(keys) }) }
                            }
                            None => {
                                self.state = State::Handshake { ap, aid, sup, deadline };
                                Output { send, ..Output::default() }
                            }
                        }
                    }
                    Err(wpa::Error::BadMic) => self.fail(Failure::WrongPassphrase),
                    Err(_) => {
                        // a malformed, replayed or out-of-turn message is dropped: injected junk must not end the join
                        self.state = State::Handshake { ap, aid, sup, deadline };
                        Output::default()
                    }
                }
            }
            State::Connected { bssid } => {
                self.state = State::Connected { bssid };
                match frame::disconnect_reason(f, &bssid) {
                    Ok(reason) => {
                        self.state = State::Idle;
                        Output { event: Some(Event::Disconnected(reason)), ..Output::default() }
                    }
                    Err(_) => Output::default(),
                }
            }
            State::Idle => Output::default(),
        }
    }

    fn deauthenticated(&mut self, f: &[u8], bssid: &[u8; 6]) -> Option<Output> {
        frame::disconnect_reason(f, bssid).ok().map(|r| self.fail(Failure::Deauthenticated(r)))
    }

    /// A scan result worth joining: the right SSID, and a security setup this configuration can use (a passphrase for a WPA2-Personal CCMP network; no passphrase for an open one;
    /// never an open network when a passphrase was given, which would be a downgrade).
    fn candidate(&self, bss: &Bss, rssi: i8, channel: u8) -> Option<Candidate> {
        if bss.ssid != self.cfg.ssid() {
            return None;
        }
        let mut c = Candidate { bssid: bss.bssid, channel: bss.channel.unwrap_or(channel), rssi, rsn: [0; MAX_RSN], rsn_len: 0 };
        match (bss.rsn, self.cfg.pmk.is_some()) {
            (Some(r), true) => {
                if r.len() > MAX_RSN || !Rsn::parse(&r[2..]).is_some_and(|x| x.wpa2_psk_ccmp()) {
                    return None;
                }
                c.rsn[..r.len()].copy_from_slice(r);
                c.rsn_len = r.len();
            }
            (None, false) if !bss.protected() => {}
            _ => return None,
        }
        Some(c)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::frame::{BROADCAST, CAP_ESS, CAP_PRIVACY};
    use crate::wpa::tests::{Ap, RSN};
    use std::vec::Vec;

    pub(crate) const STA: [u8; 6] = [2, 0, 0, 0, 0, 1];

    /// A simulated access point on one channel.
    pub(crate) struct Sim {
        pub(crate) bssid: [u8; 6],
        pub(crate) ssid: &'static [u8],
        pub(crate) channel: u8,
        pub(crate) rssi: i8,
        pub(crate) pmk: Option<[u8; 32]>,
        pub(crate) assoc_status: u16,
        pub(crate) answer_auth: bool,
        pub(crate) ap: Ap,
        pub(crate) done: bool,
    }

    impl Sim {
        pub(crate) fn new(bssid: u8, ssid: &'static [u8], channel: u8, rssi: i8, passphrase: Option<&[u8]>) -> Sim {
            let pmk = passphrase.map(|p| wpa::pmk_from_passphrase(p, ssid));
            Sim { bssid: [0x10, 0, 0, 0, 0, bssid], ssid, channel, rssi, pmk, assoc_status: 0, answer_auth: true, ap: Ap { pmk: pmk.unwrap_or([0; 32]), anonce: [bssid; 32], ptk: None }, done: false }
        }

        pub(crate) fn mgmt(&self, subtype: u8, body: &[u8]) -> Vec<u8> {
            let mut f = std::vec![0u8; 24];
            f[0] = subtype << 4;
            f[4..10].copy_from_slice(&STA);
            f[10..16].copy_from_slice(&self.bssid);
            f[16..22].copy_from_slice(&self.bssid);
            f.extend_from_slice(body);
            f
        }

        fn beacon(&self, subtype: u8) -> Vec<u8> {
            let mut b = std::vec![0u8; 8];
            b.extend_from_slice(&100u16.to_le_bytes());
            b.extend_from_slice(&(CAP_ESS | if self.pmk.is_some() { CAP_PRIVACY } else { 0 }).to_le_bytes());
            b.extend_from_slice(&[0, self.ssid.len() as u8]);
            b.extend_from_slice(self.ssid);
            b.extend_from_slice(&[3, 1, self.channel]);
            if self.pmk.is_some() {
                b.extend_from_slice(&RSN);
            }
            self.mgmt(subtype, &b)
        }

        fn eapol_frame(&self, eapol: &[u8]) -> Vec<u8> {
            let mut f = std::vec![0u8; 24];
            f[0] = 2 << 2;
            f[1] = 2; // FromDS
            f[4..10].copy_from_slice(&STA);
            f[10..16].copy_from_slice(&self.bssid);
            f[16..22].copy_from_slice(&self.bssid);
            f.extend_from_slice(&[0xAA, 0xAA, 3, 0, 0, 0, 0x88, 0x8E]);
            f.extend_from_slice(eapol);
            f
        }

        /// What this access point sends back to a frame from the station (heard only if the station is on its channel).
        pub(crate) fn handle(&mut self, f: &[u8], on_channel: u8) -> Vec<Vec<u8>> {
            if on_channel != self.channel {
                return Vec::new();
            }
            let h = Header::parse(f).unwrap();
            match (h.ty, h.subtype) {
                (frame::TYPE_MGMT, frame::PROBE_REQ) => std::vec![self.beacon(frame::PROBE_RESP)],
                (frame::TYPE_MGMT, frame::AUTH) if h.addr1 == self.bssid && self.answer_auth => std::vec![self.mgmt(frame::AUTH, &[0, 0, 2, 0, 0, 0])],
                (frame::TYPE_MGMT, frame::ASSOC_REQ) if h.addr1 == self.bssid => {
                    let mut b = std::vec![0x11, 0x00];
                    b.extend_from_slice(&self.assoc_status.to_le_bytes());
                    b.extend_from_slice(&[1, 0xC0]);
                    let mut out = std::vec![self.mgmt(frame::ASSOC_RESP, &b)];
                    if self.assoc_status == 0 && self.pmk.is_some() {
                        let mut m1 = [0u8; 300];
                        let n = self.ap.msg1(&mut m1, 1);
                        out.push(self.eapol_frame(&m1[..n]));
                    }
                    out
                }
                (frame::TYPE_DATA, _) if h.to_ds => {
                    let mut eth = [0u8; 400];
                    let n = frame::data_to_ethernet_uplink(f, &mut eth).unwrap();
                    let eapol = &eth[14..n];
                    let info = u16::from_be_bytes([eapol[wpa::KEY_INFO], eapol[wpa::KEY_INFO + 1]]);
                    if info & (1 << 9) != 0 {
                        self.done = true; // message 4
                        return Vec::new();
                    }
                    // message 2: derive the key from the station's nonce, check its integrity code, send message 3
                    let mut sn = [0u8; 32];
                    sn.copy_from_slice(&eapol[wpa::NONCE..wpa::NONCE + 32]);
                    let ptk = wpa::derive_ptk(&self.ap.pmk, &self.bssid, &STA, &self.ap.anonce, &sn);
                    self.ap.ptk = Some(ptk);
                    if wpa::eapol_mic(&ptk.kck, eapol)[..] != eapol[wpa::MIC..wpa::MIC + 16] {
                        return Vec::new(); // a wrong passphrase: the access point ignores message 2 and the station times out
                    }
                    let mut m3 = [0u8; 300];
                    let n = self.ap.msg3(&mut m3, 2, &[0x5A; 16], &RSN);
                    std::vec![self.eapol_frame(&m3[..n])]
                }
                _ => Vec::new(),
            }
        }
    }

    /// The radio: runs the station against the simulated access points, advancing time in 10 ms steps, until an event or the limit.
    fn run(sta: &mut Station, aps: &mut [Sim], limit_ms: u64) -> (Option<Event>, u64, Vec<u8>) {
        run_with(sta, aps, limit_ms, 0, |sta, out| sta.connect(0, [0x22; 32], out))
    }

    /// `run`, started by `start` with the radio on `channel`.
    fn run_with(sta: &mut Station, aps: &mut [Sim], limit_ms: u64, channel: u8, start: impl FnOnce(&mut Station, &mut [u8]) -> Output) -> (Option<Event>, u64, Vec<u8>) {
        let mut now = 0u64;
        let mut channel = channel;
        let mut log = Vec::new();
        let mut out = [0u8; OUT_MIN];
        let mut pending: Vec<(Vec<u8>, i8)> = Vec::new();
        let mut o = start(sta, &mut out);
        loop {
            let mut ev = None;
            let mut cur = o;
            loop {
                if let Some(c) = cur.tune {
                    channel = c;
                    log.push(c);
                }
                if let Some(n) = cur.send {
                    for ap in aps.iter_mut() {
                        for r in ap.handle(&out[..n], channel) {
                            pending.push((r, ap.rssi));
                        }
                    }
                }
                ev = ev.or(cur.event);
                // (in the order the access point sent them)
                match (!pending.is_empty()).then(|| pending.remove(0)) {
                    Some((f, rssi)) => {
                        out = [0u8; OUT_MIN];
                        cur = sta.rx(now, &f, rssi, &mut out);
                    }
                    None => break,
                }
            }
            if ev.is_some() {
                return (ev, now, log);
            }
            now += 10;
            if now > limit_ms {
                return (None, now, log);
            }
            out = [0u8; OUT_MIN];
            o = sta.poll(now, &mut out);
        }
    }

    fn station(pass: Option<&[u8]>) -> Station {
        Station::new(Config::new(b"home", pass, STA).unwrap())
    }

    #[test]
    fn joins_a_wpa2_network_and_picks_the_strongest() {
        let mut aps = [Sim::new(1, b"home", 6, -70, Some(b"correct horse")), Sim::new(2, b"home", 11, -50, Some(b"correct horse")), Sim::new(3, b"other", 1, -30, Some(b"x"))];
        let mut sta = station(Some(b"correct horse"));
        let (ev, _, log) = run(&mut sta, &mut aps, 5000);
        let Some(Event::Connected { bssid, channel, aid, keys }) = ev else { panic!("{ev:?}") };
        assert_eq!((bssid[5], channel, aid), (2, 11, 1));
        let keys = keys.unwrap();
        assert_eq!(&keys.gtk[..keys.gtk_len], &[0x5A; 16]);
        assert!(sta.is_connected());
        assert!(aps[1].done && !aps[0].done);
        assert_eq!(&log[..11], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]); // every channel scanned, then the join tunes to 11
        assert_eq!(*log.last().unwrap(), 11);
    }

    #[test]
    fn joins_an_access_point_from_its_beacon_without_scanning() {
        let mut aps = [Sim::new(4, b"home", 36, -60, Some(b"correct horse"))];
        let beacon = aps[0].beacon(frame::BEACON);
        let mut sta = station(Some(b"correct horse"));
        let (ev, _, log) = run_with(&mut sta, &mut aps, 5000, 36, |sta, out| sta.join(0, &beacon, -60, 36, [0x22; 32], out).unwrap());
        let Some(Event::Connected { bssid, channel, keys, .. }) = ev else { panic!("{ev:?}") };
        assert_eq!((bssid[5], channel), (4, 36));
        assert!(keys.is_some() && aps[0].done);
        assert_eq!(log, std::vec![36], "no scan: straight to the access point's channel");
        let other = Sim::new(5, b"other", 36, -60, None).beacon(frame::BEACON);
        let mut out = [0u8; OUT_MIN];
        assert_eq!(station(Some(b"correct horse")).join(0, &other, -60, 36, [0; 32], &mut out).err(), Some(Failure::NoNetwork), "another network's beacon");
    }

    #[test]
    fn a_5_ghz_association_offers_only_ofdm_rates() {
        let mut b = [0u8; OUT_MIN];
        let n = frame::assoc_request(&mut b, &STA, &[1; 6], b"home", None, 36, 1).unwrap();
        assert!(b[..n].windows(10).any(|w| w == [1, 8, 0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C]));
        assert!(!b[..n].contains(&50), "no extended rates element on 5 GHz");
        let n = frame::assoc_request(&mut b, &STA, &[1; 6], b"home", None, 6, 1).unwrap();
        assert!(b[..n].windows(6).any(|w| w == [50, 4, 0x30, 0x48, 0x60, 0x6C]));
    }

    #[test]
    fn a_wrong_passphrase_ends_in_a_handshake_timeout() {
        // the access point ignores a message 2 whose integrity code is wrong, as real ones do
        let mut aps = [Sim::new(1, b"home", 6, -60, Some(b"correct horse"))];
        let mut sta = station(Some(b"battery staple"));
        let (ev, _, _) = run(&mut sta, &mut aps, 10_000);
        assert_eq!(ev, Some(Event::Failed(Failure::HandshakeTimeout)));
    }

    #[test]
    fn no_such_network() {
        let mut aps = [Sim::new(1, b"other", 6, -60, Some(b"x"))];
        let mut sta = station(Some(b"correct horse"));
        let (ev, t, _) = run(&mut sta, &mut aps, 20_000);
        assert_eq!(ev, Some(Event::Failed(Failure::NoNetwork)));
        assert!(t >= 3 * 11 * DWELL_MS - 100); // three full rounds
    }

    #[test]
    fn authentication_is_retried_and_then_times_out() {
        let mut aps = [Sim::new(1, b"home", 6, -60, None)];
        aps[0].answer_auth = false;
        let mut sta = station(None);
        let (ev, _, _) = run(&mut sta, &mut aps, 20_000);
        assert_eq!(ev, Some(Event::Failed(Failure::AuthTimeout)));
    }

    #[test]
    fn a_refused_association_is_reported_with_its_status() {
        let mut aps = [Sim::new(1, b"home", 6, -60, None)];
        aps[0].assoc_status = 17; // the access point is full
        let mut sta = station(None);
        let (ev, _, _) = run(&mut sta, &mut aps, 20_000);
        assert_eq!(ev, Some(Event::Failed(Failure::Rejected(17))));
    }

    #[test]
    fn joins_an_open_network_and_refuses_a_downgrade() {
        let mut aps = [Sim::new(1, b"home", 6, -60, None)];
        let mut sta = station(None);
        let (ev, _, _) = run(&mut sta, &mut aps, 5000);
        assert!(matches!(ev, Some(Event::Connected { keys: None, .. })));
        // a passphrase was configured: an open network of that name (an evil twin) is not joined
        let mut aps = [Sim::new(1, b"home", 6, -60, None)];
        let mut sta = station(Some(b"correct horse"));
        let (ev, _, _) = run(&mut sta, &mut aps, 20_000);
        assert_eq!(ev, Some(Event::Failed(Failure::NoNetwork)));
    }

    #[test]
    fn a_deauthentication_ends_the_link() {
        let mut aps = [Sim::new(1, b"home", 6, -60, None)];
        let mut sta = station(None);
        assert!(matches!(run(&mut sta, &mut aps, 5000).0, Some(Event::Connected { .. })));
        let d = aps[0].mgmt(frame::DEAUTH, &[7, 0]);
        let mut out = [0u8; OUT_MIN];
        let o = sta.rx(9999, &d, -60, &mut out);
        assert_eq!(o.event, Some(Event::Disconnected(7)));
        assert!(!sta.is_connected());
        // a deauthentication from another address is ignored
        let mut sta = station(None);
        let mut aps = [Sim::new(1, b"home", 6, -60, None)];
        run(&mut sta, &mut aps, 5000);
        let other = Sim::new(9, b"home", 6, -60, None).mgmt(frame::DEAUTH, &[7, 0]);
        assert_eq!(sta.rx(9999, &other, -60, &mut out).event, None);
        assert!(sta.is_connected());
        let _ = BROADCAST;
    }
}
