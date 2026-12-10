//! What the network driver and `netd` share: one `dring` page (the same ring library the block driver uses, docs/DRIVER-PLAN.md stages 1 and 6) and
//! the packet buffers next to it. This crate holds only the numbers both sides must agree on; the rings themselves are `metallium_driver_rt::dring`.
//!
//! `netd` is the ring's client and the driver its server. Entries (`dring::Entry`):
//!
//! | direction | op | meaning |
//! |---|---|---|
//! | netd to driver (SQ) | `OP_TX` | `cookie` = transmit slot, `offset` = where the slot starts in the buffer area, `len` = the frame's length (the frame starts `HDR` bytes into the slot); answered by a completion with the same cookie |
//! | netd to driver (SQ) | `OP_RX_RELEASE` | `cookie` = receive slot, finished with: the driver gives it back to the device; no completion |
//! | driver to netd (CQ) | `OP_RX` | not an answer to a request: a frame arrived in receive slot `cookie`, `len` bytes (with the 12-byte virtio header) |
//!
//! The completion ring has 32 entries and is shared by transmit completions and received frames. The driver keeps room for every transmit still in
//! flight (it pushes a received frame only while the free space is more than the transmits outstanding), so a completion is never refused; a received
//! frame that finds no room is given straight back to the device, as a frame the stack was too slow for always was.
//!
//! Slots are 2 KiB pieces of the shared buffer area: 64 receive slots first, then 32 transmit slots. After the rings, from `INFO`: the device's MAC
//! address, a "driver is up" word, an epoch that changes whenever the rings are made afresh and the protocol version the driver speaks.
#![no_std]

pub const SLOT: usize = 2048;
pub const NRX: usize = 64;
pub const NTX: usize = 32;
pub const HDR: usize = 12;
/// Bytes of buffer area: every receive slot and then every transmit slot.
pub const BUF_BYTES: usize = (NRX + NTX) * SLOT;

/// The ring class a `dring` header carries for this protocol (the block driver's is `proto::blk::RING_CLASS`, 1).
pub const NET_CLASS: u16 = 2;
/// The version of this protocol: bumped when an op, a field's meaning or the layout below changes. `netd` refuses a driver that reports another
/// (the ring header has its own version, for the ring format).
pub const PROTO_VERSION: u32 = 1;

pub const OP_TX: u16 = 1;
pub const OP_RX_RELEASE: u16 = 2;
pub const OP_RX: u16 = 3;

/// Where the words after the rings start: the first byte of the ring page the rings do not use (`dring::USED`).
pub const INFO: usize = 0xA00;
/// MAC address (6 bytes), then `READY` (u32), `EPOCH` (u32).
pub const READY: usize = INFO + 8;
pub const EPOCH: usize = INFO + 12;
/// How many ticks the driver may sleep before it must wake `netd` again (written by `netd` from its next timer: an idle
/// network lets the whole machine sleep).
pub const POLL: usize = INFO + 16;
/// The protocol version the driver speaks (`PROTO_VERSION` of the driver's build), written before `READY`.
pub const PROTO: usize = INFO + 20;

/// The message word the network driver sends `netd` when there is news (the driver is role 18, `netd` role 19).
pub const NET_EVENT: u64 = 0x100;

/// The transmit slot a `OP_TX` offset names, if it is exactly the start of one.
pub fn tx_slot(offset: u32) -> Option<usize> {
    let o = offset as usize;
    (o % SLOT == 0 && o / SLOT >= NRX && o / SLOT < NRX + NTX).then(|| o / SLOT - NRX)
}

/// Does a driver's reported protocol version suit this build?
pub fn compatible(driver_version: u32) -> bool {
    driver_version == PROTO_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_after_the_rings_are_in_the_page_and_do_not_overlap() {
        assert!(INFO >= 0xA00, "dring uses the page up to 0xA00");
        assert!(PROTO + 4 <= 4096);
        assert!(INFO + 6 <= READY && READY + 4 <= EPOCH && EPOCH + 4 <= POLL && POLL + 4 <= PROTO);
    }

    #[test]
    fn only_the_start_of_a_transmit_slot_names_one() {
        assert_eq!(tx_slot((NRX * SLOT) as u32), Some(0));
        assert_eq!(tx_slot(((NRX + NTX - 1) * SLOT) as u32), Some(NTX - 1));
        assert_eq!(tx_slot(((NRX + NTX) * SLOT) as u32), None, "past the last");
        assert_eq!(tx_slot(0), None, "a receive slot");
        assert_eq!(tx_slot((NRX * SLOT + 1) as u32), None, "not at a slot's start");
        assert_eq!(tx_slot(u32::MAX), None);
    }

    #[test]
    fn a_driver_of_another_version_is_refused() {
        assert!(compatible(PROTO_VERSION));
        assert!(!compatible(PROTO_VERSION + 1) && !compatible(0));
    }
}
