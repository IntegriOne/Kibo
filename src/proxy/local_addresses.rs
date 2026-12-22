//! Local network interface addresses a proxy listener can bind from proxy.LocalAddresses.
//!
//! Enumerates loopback and local interface candidates without unsafe OS FFI;
//! platform-specific interface enumeration can be plugged in via [`LocalAddressProbe`].

use std::net::{IpAddr, UdpSocket};

pub trait LocalAddressProbe: Send + Sync {
    fn probe_addresses(&self) -> Vec<String>;
}

pub fn all() -> Vec<String> {
    let mut out = Vec::new();
    // Discover primary outbound IPv4/IPv6 addresses without transmitting packets.
    for target in ["192.0.2.1:80", "[2001:db8::1]:80"] {
        if let Ok(sock) = UdpSocket::bind(if target.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        }) {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip: IpAddr = local.ip();
                    if !ip.is_unspecified() {
                        push_unique(&mut out, ip.to_string());
                    }
                }
            }
        }
    }
    push_unique(&mut out, "127.0.0.1".to_string());
    push_unique(&mut out, "::1".to_string());
    out.sort_by_key(|addr| rank(addr));
    out
}

pub fn all_with(probe: Option<&dyn LocalAddressProbe>) -> Vec<String> {
    let mut out = probe.map_or_else(Vec::new, LocalAddressProbe::probe_addresses);
    for fallback in all() {
        push_unique(&mut out, fallback);
    }
    out.sort_by_key(|addr| rank(addr));
    out
}

fn push_unique(list: &mut Vec<String>, addr: String) {
    if !list.contains(&addr) {
        list.push(addr);
    }
}

fn rank(addr: &str) -> u8 {
    if addr.starts_with("fe80:") {
        3
    } else if addr.contains(':') {
        2
    } else if addr.starts_with("127.") {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_offers_at_least_loopback_addresses() {
        let list = all();
        assert!(list.iter().any(|ip| ip == "127.0.0.1"));
        assert!(list.iter().any(|ip| ip == "::1"));
    }
}
