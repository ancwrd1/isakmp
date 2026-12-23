//! EAP packets, and EAP-MSCHAPv2 in them.
#![no_main]

use isakmp::{fuzzing::parse_mschapv2, ikev2::eap::EapMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = EapMessage::parse(data) {
        assert_eq!(message.to_bytes().len(), message.len());
    }
    let _ = parse_mschapv2(data);
});
