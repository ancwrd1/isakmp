//! Whole messages, and the payloads that are encrypted in most of them.
#![no_main]

use std::sync::LazyLock;

use isakmp::{
    ikev1::{codec::Ikev1Codec, payload::Payload, session::Ikev1Session},
    message::IsakmpMessageCodec,
    model::Identity,
    session::SessionType,
};
use libfuzzer_sys::fuzz_target;

static SESSION: LazyLock<Ikev1Session> =
    LazyLock::new(|| Ikev1Session::new(Identity::None, SessionType::Initiator).unwrap());

fuzz_target!(|data: &[u8]| {
    let _ = Ikev1Codec::new(SESSION.clone()).decode(data);

    if let Some((payload_type, mut body)) = data.split_first()
        && let Ok(payloads) = Payload::parse_all((*payload_type).into(), &mut body)
    {
        for payload in payloads {
            assert_eq!(payload.to_bytes().len(), payload.len());
        }
    }
});
