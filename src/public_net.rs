//! Shared conservative public address classification for device URL reads and
//! server CIMD metadata fetching. No DNS, networking, OAuth or persistence.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 31 && c == 196)
        || (a == 192 && b == 52 && c == 193)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 175 && c == 48)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}
fn private_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Conservative global unicast only; never mapped, link local, ULA,
    // transition prefixes, documentation or IETF special-use allocations.
    s[0] & 0xe000 != 0x2000
        || s[0] == 0x2002
        || (s[0] == 0x2001 && (s[1] <= 0x1ff || s[1] == 0x0db8))
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0)
        || (s[0] == 0x2620 && s[1] == 0x4f && s[2] == 0x8000)
}
/// Existing conservative classifier; does not resolve or connect to the address.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !private_v4(v),
        IpAddr::V6(v) => !private_v6(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_policy_rejects_special_use() {
        for x in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            assert!(!public(x.parse().unwrap()), "{x}");
        }
        assert!(public("8.8.8.8".parse().unwrap()));
        assert!(public("2606:4700:4700::1111".parse().unwrap()));
    }
}
