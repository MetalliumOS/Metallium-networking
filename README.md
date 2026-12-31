# Metallium-networking

[![CI](https://github.com/MetalliumOS/Metallium-networking/actions/workflows/ci.yml/badge.svg)](https://github.com/MetalliumOS/Metallium-networking/actions/workflows/ci.yml)

> Part of [MetalliumOS](https://github.com/MetalliumOS). To build the whole system from one clone: `git clone --recursive https://github.com/MetalliumOS/MetalliumOS`.

The networking of [MetalliumOS](https://github.com/MetalliumOS/Metallium-kernel), all of it user-space code: the IP stack, the
network service, the network driver, the client API and the tests. The kernel has only the generic mechanisms (the device's
MMIO and DMA objects, the per-program session pages, the `R_SPAWN_NET` right); nothing of the protocols is in it.
Licensed Apache-2.0 OR MIT.

## Layout
| path | what |
|---|---|
| `crates/metallium-net` | the stack, written from the RFCs: Ethernet, ARP, IPv4 with reassembly, ICMP echo, UDP, TCP (RFC 9293, NewReno, window scaling), a DHCP client and a DNS resolver. `no_std`, `#![forbid(unsafe_code)]`, owns no clock and no device: the caller passes the time, feeds frames in and takes frames out. Host-tested (`cargo test`) |
| `crates/metallium-wifi` | an 802.11 station and WPA2-Personal stack written from the standards: SHA-1/HMAC/PBKDF2, AES-128, CCM, the pairwise key derivation and the station's side of the 4-way handshake, 802.11 frames and information elements, the station (scan, authenticate, associate, handshake, with retries and timeouts), CCMP data frames with replay checks and the group key, the link that joins them, and the shared pages through which a driver talks to the Settings app and the network driver (`no_std`, `#![forbid(unsafe_code)]`, no allocation, knows no radio: a driver passes frames in and takes frames out). On the phone the board's driver runs it and hands the frames to `netd` |
| `crates/metallium-net-ring` | the ring page and packet buffers the driver and the service share (`netring`), and the message word between them. `no_std`, no dependencies |
| `services/` | crate `metallium-net-services`: `netd` (role 19, the stack behind an IPC endpoint, session protocol in the OS's `docs/ABI.md`), `netdrv` (role 18, the virtio-net driver over PCI; the only device-specific code) and `httpc` (the shell's plain HTTP client, no TLS). The OS's user image links the crate in and starts the two roles by number |
| `crates/metallium-http` | the pure part of the HTTP/1.0 client (`no_std`, no I/O): web addresses, redirects, the request text and the reply's header. The shell's client and the apps' client share it |
| `crates/metallium-tls` | a TLS 1.2/1.3 client without I/O of its own: rustls (`no_std`) with the pure-Rust RustCrypto provider and the Mozilla root store (`webpki-roots`). It checks the chain, the host name and the validity dates against a wall clock the caller supplies (no clock: every connection fails). `cargo test -p metallium-tls -- --ignored` runs it against real servers, good and bad certificates (`badssl.com`). **The cryptography provider is pre-release and has not been audited**: treat HTTPS here as protection against passive and casual active attackers, not as a hardened implementation, until it is replaced or reviewed |
| `crates/metallium-net-client` | no code: its build script says where `client/*.rs` is, so the kernel repository's program SDK can compile those modules from a checkout or a copy fetched from GitHub |
| `client/net.rs` | the client API programs use: UDP sockets, TCP streams and listeners, name lookup, ping |
| `client/tls.rs` | `TlsStream`: a TCP stream wrapped in the TLS client (`connect`, `connect_pinned` for a pinned authority); kernel random numbers (`GETRANDOM`) and the wall clock `netd` sets from network time |
| `client/http.rs` | a blocking HTTP/1.0 client for apps: `http://` and `https://`, redirects followed, the body read in pieces |
| `programs/` | `nettest` (the network tests, run against the host peer), `netcheck`, `fetch` (also `fetch https://host/path`) and `tlstest` (HTTPS against the peer's test servers: good certificate, wrong name, expired, unknown authority) |
| `tools/` | `netpeer.py`, the host side of the network tests (it makes a test authority and four HTTPS servers with `openssl` at start-up), and `with-peer.sh`, which runs a command (QEMU) with the peer alive |

## Building and testing
This repository and [Metallium-kernel](https://github.com/MetalliumOS/Metallium-kernel) must sit **side by side** (`~/Desktop/Metallium-kernel` and
`~/Desktop/Metallium-networking`, say): the manifests refer to each other by relative path
(`../Metallium-kernel` here, `../../Metallium-networking` there), so that each crate exists once in a build.

    cargo test --workspace      # here: the stack's host tests, the ring layout, and a check that the service crate compiles on the host
    make quick-net              # in Metallium-kernel: boots QEMU against tools/netpeer.py and runs just the network tests
    make test                   # in Metallium-kernel: everything, the network tests included

`services/` depends on `metallium-driver-rt` (system calls, `println!`, mappings, virtio) from Metallium-kernel.
`client/*.rs` and `programs/*.rs` are not crates of their own: the OS's `programs` crate includes the clients as its modules (`client/net.rs` as `net`)
and builds the three programs as `[[bin]]` entries (its `build.rs` and linker scripts make them position-independent images), because
they need that crate's `io`, `thread` and `program!` and cannot be a dependency of it.

## A different network device
Only `services/src/netdrv.rs` knows virtio. A driver for another NIC takes its place by keeping the ring contract of
`metallium-net-ring`: frames cross the rings with a 12-byte header in front (the virtio-net header; another driver leaves it zeroed).
On the phone, the board overlay's Wi-Fi network driver ([Metallium-fajita](https://github.com/MetalliumOS/Metallium-fajita)) replaces `netdrv` this way.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
