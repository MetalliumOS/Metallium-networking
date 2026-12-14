//! The link: a station plus the cipher of its association, behind one interface for the service that sits between a radio and the IP stack. Frames from the radio go in (`rx`); what comes
//! out is what to do with the radio (tune, transmit), events, and Ethernet frames for the IP stack. Ethernet frames from the IP stack go in (`tx`) and come out as 802.11 data frames,
//! encrypted once the handshake has finished. It does no I/O and owns no clock, like the rest of the crate.
use crate::ccmp::{self, Session};
use crate::frame;
use crate::sta::{Config, Event, Output, Station, OUT_MIN};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// No association yet (or it ended).
    NotConnected,
    /// The frame does not fit the buffer.
    NoRoom,
    Cipher(ccmp::Error),
}

/// What `rx` and `poll` hand back: the station's own output, and the Ethernet frame (length in the buffer given) a received data frame carried, if any.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LinkOutput {
    pub station: Output,
    pub eth: Option<usize>,
}

pub struct Link {
    sta: Station,
    mac: [u8; 6],
    session: Option<Session>,
    /// The access point of an open (unencrypted) association.
    open_bssid: Option<[u8; 6]>,
    seq: u16,
}

impl Link {
    pub fn new(cfg: Config) -> Link {
        Link { mac: cfg.mac, sta: Station::new(cfg), session: None, open_bssid: None, seq: 0 }
    }

    pub fn is_connected(&self) -> bool {
        self.sta.is_connected()
    }

    pub fn next_timer(&self) -> Option<u64> {
        self.sta.next_timer()
    }

    pub fn connect(&mut self, now: u64, snonce: [u8; 32], out: &mut [u8]) -> Output {
        self.session = None;
        self.open_bssid = None;
        self.sta.connect(now, snonce, out)
    }

    pub fn disconnect(&mut self, out: &mut [u8]) -> Output {
        self.session = None;
        self.open_bssid = None;
        self.sta.disconnect(out)
    }

    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> LinkOutput {
        let o = self.sta.poll(now, out);
        self.note(o);
        LinkOutput { station: o, eth: None }
    }

    fn note(&mut self, o: Output) {
        match o.event {
            Some(Event::Connected { bssid, keys: Some(k), .. }) => self.session = Some(Session::new(&k, bssid, self.mac)),
            Some(Event::Connected { bssid, keys: None, .. }) => self.open_bssid = Some(bssid),
            Some(Event::Disconnected(_) | Event::Failed(_)) => {
                self.session = None;
                self.open_bssid = None;
            }
            None => {}
        }
    }

    /// A frame from the radio (`f` is overwritten when it is decrypted). Management frames and handshake traffic go to the station (any reply in `out`); data frames of an established
    /// association are decrypted and written to `eth` as an Ethernet frame.
    pub fn rx(&mut self, now: u64, f: &mut [u8], rssi: i8, out: &mut [u8], eth: &mut [u8]) -> LinkOutput {
        if self.sta.is_connected() {
            let is_data = frame::Header::parse(f).is_ok_and(|h| h.ty == frame::TYPE_DATA);
            if is_data {
                let n = match (&mut self.session, self.open_bssid) {
                    (Some(s), _) => s.receive(f, eth).ok(),
                    (None, Some(b)) if frame::Header::parse(f).is_ok_and(|h| h.addr2 == b && !h.protected) => frame::data_to_ethernet(f, eth).ok(),
                    _ => None,
                };
                return LinkOutput { station: Output::default(), eth: n };
            }
        }
        let o = self.sta.rx(now, f, rssi, out);
        self.note(o);
        LinkOutput { station: o, eth: None }
    }

    /// An Ethernet frame from the IP stack as an 802.11 data frame for the radio. `out` must have `ccmp::OVERHEAD` spare bytes beyond the frame.
    pub fn tx(&mut self, eth: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.seq = (self.seq + 1) & 0xFFF;
        if let Some(s) = &mut self.session {
            return s.send(eth, self.seq, out).map_err(Error::Cipher);
        }
        match self.open_bssid {
            Some(b) if self.sta.is_connected() => frame::ethernet_to_data(eth, &b, &self.mac, false, self.seq, out).map(|(_, n)| n).map_err(|_| Error::NoRoom),
            _ => Err(Error::NotConnected),
        }
    }
}

/// The smallest buffer `rx` and `poll` need for the frames they build.
pub const OUT: usize = OUT_MIN;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sta::tests::{Sim, STA};
    use std::vec::Vec;

    /// Run the link against the simulated access points until an event (10 ms steps); returns the event.
    fn join(link: &mut Link, aps: &mut [Sim]) -> Option<Event> {
        let mut now = 0;
        let mut channel = 0;
        let mut out = [0u8; OUT];
        let mut eth = [0u8; 2000];
        let mut cur = link.connect(now, [0x42; 32], &mut out);
        let mut pending: Vec<Vec<u8>> = Vec::new();
        loop {
            let mut ev = None;
            loop {
                if let Some(c) = cur.tune {
                    channel = c;
                }
                if let Some(n) = cur.send {
                    for ap in aps.iter_mut() {
                        pending.extend(ap.handle(&out[..n], channel));
                    }
                }
                ev = ev.or(cur.event);
                if pending.is_empty() {
                    break;
                }
                let mut f = pending.remove(0);
                out = [0u8; OUT];
                cur = link.rx(now, &mut f, -50, &mut out, &mut eth).station;
            }
            if ev.is_some() || now > 8000 {
                return ev;
            }
            now += 10;
            out = [0u8; OUT];
            cur = link.poll(now, &mut out).station;
        }
    }

    fn link(pass: Option<&[u8]>) -> Link {
        Link::new(Config::new(b"home", pass, STA).unwrap())
    }

    #[test]
    fn data_flows_both_ways_over_a_wpa2_association() {
        let mut aps = [Sim::new(1, b"home", 6, -50, Some(b"correct horse"))];
        let mut l = link(Some(b"correct horse"));
        let Some(Event::Connected { keys: Some(keys), .. }) = join(&mut l, &mut aps) else { panic!("no connection") };
        let bssid = aps[0].bssid;
        // from the IP stack to the access point: encrypted
        let eth: Vec<u8> = [&bssid[..], &STA[..], &[0x08, 0x00], b"ping"].concat();
        let mut out = [0u8; 300];
        let n = l.tx(&eth, &mut out).unwrap();
        assert!(frame::Header::parse(&out[..n]).unwrap().protected);
        let o = ccmp::unprotect(&keys.ptk.tk, &mut out[..n]).unwrap();
        assert_eq!(&out[32..32 + 4], b"ping");
        assert_eq!(o.len, 24 + 8 + 4);
        // from the access point to the IP stack: the access point encrypts with the same key and the link hands up an Ethernet frame
        let down: Vec<u8> = [&STA[..], &[0x66; 6][..], &[0x08, 0x00], b"pong"].concat();
        let mut f = [0u8; 300];
        let (_, m) = frame::ethernet_to_data(&down, &bssid, &[0x66; 6], true, 1, &mut f).unwrap();
        f[1] = 2 | 0x40;
        f[4..10].copy_from_slice(&STA);
        f[10..16].copy_from_slice(&bssid);
        f[16..22].copy_from_slice(&[0x66; 6]);
        let m = ccmp::protect(&keys.ptk.tk, 1, 0, &mut f, m).unwrap();
        let mut eth_out = [0u8; 300];
        let mut scratch = [0u8; OUT];
        let r = l.rx(100, &mut f[..m], -50, &mut scratch, &mut eth_out);
        let n = r.eth.unwrap();
        assert_eq!(&eth_out[14..n], b"pong");
        assert_eq!(&eth_out[..6], &STA);
        // a replay is dropped
        let mut again = f;
        assert_eq!(l.rx(101, &mut again[..m], -50, &mut scratch, &mut eth_out).eth, None);
    }

    #[test]
    fn an_open_association_sends_plain_frames() {
        let mut aps = [Sim::new(1, b"home", 6, -50, None)];
        let mut l = link(None);
        assert!(matches!(join(&mut l, &mut aps), Some(Event::Connected { keys: None, .. })));
        let eth: Vec<u8> = [&aps[0].bssid[..], &STA[..], &[0x08, 0x00], b"hi"].concat();
        let mut out = [0u8; 300];
        let n = l.tx(&eth, &mut out).unwrap();
        assert!(!frame::Header::parse(&out[..n]).unwrap().protected);
    }

    #[test]
    fn nothing_is_sent_without_an_association_and_a_deauthentication_stops_it() {
        let mut l = link(None);
        let mut out = [0u8; 300];
        assert_eq!(l.tx(&[0u8; 20], &mut out), Err(Error::NotConnected));
        let mut aps = [Sim::new(1, b"home", 6, -50, None)];
        join(&mut l, &mut aps);
        let mut d = aps[0].mgmt(frame::DEAUTH, &[3, 0]);
        let mut o = [0u8; OUT];
        let mut e = [0u8; 100];
        assert_eq!(l.rx(1, &mut d, -50, &mut o, &mut e).station.event, Some(Event::Disconnected(3)));
        assert_eq!(l.tx(&[0u8; 20], &mut out), Err(Error::NotConnected));
    }
}
