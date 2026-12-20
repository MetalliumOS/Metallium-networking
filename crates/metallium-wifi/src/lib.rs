//! An 802.11 station and WPA2-Personal stack for Metallium-OS, written from IEEE 802.11 and the RFCs the crypto comes from (FIPS 180-4, FIPS 197, RFC 2104, RFC 2898, RFC 3394,
//! RFC 3610). It knows no radio: a driver hands it received frames and takes the frames to send, and the crypto is plain functions over byte slices, with no allocation and no
//! clock of its own.
#![forbid(unsafe_code)]
#![no_std]

pub mod aes;
pub mod ccm;
pub mod ccmp;
pub mod frame;
pub mod ie;
pub mod link;
pub mod page;
pub mod sha1;
pub mod sta;
pub mod wpa;

#[cfg(test)]
extern crate std;
