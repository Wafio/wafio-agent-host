mod constants;
mod layouts;

use std::{borrow::Cow, net::IpAddr};

use super::*;

/// A ring record: the kernel aligns records to 8 bytes.
#[repr(align(8))]
struct Record([u8; 1440]);

fn record() -> Record {
    let mut bytes = [0; 1440];
    bytes[16..20].copy_from_slice(&77u32.to_ne_bytes());
    bytes[96..100].copy_from_slice(b"/etc");
    bytes[1436..].copy_from_slice(&9u32.to_ne_bytes());
    Record(bytes)
}

#[test]
fn full_event_is_read_in_place() {
    let record = record();
    let event = WafioEvent::from_record(&record.0).unwrap();
    assert!(matches!(event, Cow::Borrowed(_)));
    assert_eq!((event.pid, event.aux), (77, 9));
    assert_eq!(&event.filename[..5], b"/etc\0");
}

#[test]
fn short_event_has_a_zero_tail() {
    let record = record();
    let event = WafioEvent::from_record(&record.0[..1432]).unwrap();
    assert_eq!((event.pid, event.aux), (77, 0));
    assert!(WafioEvent::from_record(&record.0[..1431]).is_none());
}

#[test]
fn addresses_survive_the_key() {
    for text in ["203.0.113.7", "2001:db8::7"] {
        let ip: IpAddr = text.parse().unwrap();
        assert_eq!(IpKey::from(ip).address(), Some(ip));
    }
    let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    assert_eq!(IpKey::from(mapped).family, FAMILY_IPV4);
    let IpAddr::V6(v6) = mapped else { panic!() };
    let key = IpKey {
        family: FAMILY_IPV6,
        addr: v6.octets(),
        ..IpKey::default()
    };
    assert_eq!(key.address(), "203.0.113.7".parse().ok());
    assert_eq!(IpKey::default().address(), None);
}
