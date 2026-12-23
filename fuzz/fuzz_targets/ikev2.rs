//! Whole messages, and the payloads that are encrypted in most of them.
#![no_main]

use isakmp::{
    ikev2::{codec::Ikev2Codec, payload::Payload},
    message::IsakmpMessageCodec,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Ikev2Codec::new().decode(data);

    if let Some((payload_type, mut body)) = data.split_first()
        && let Ok(payloads) = Payload::parse_all((*payload_type).into(), &mut body)
    {
        for payload in payloads {
            assert_eq!(payload.to_bytes().len(), payload.len());
        }
    }
});
