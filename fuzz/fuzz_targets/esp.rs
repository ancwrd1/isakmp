//! Received packets, the trailer behind their authentication, and what comes back of a packet of our own.
#![no_main]

use std::{
    net::Ipv4Addr,
    sync::{Arc, LazyLock},
};

use isakmp::{
    crypto::{CipherType, IcvLength},
    esp::{EspCodec, EspEncapType},
    fuzzing::strip_esp_trailer,
    model::EspCryptMaterial,
};
use libfuzzer_sys::fuzz_target;

fn codec(encap: EspEncapType) -> EspCodec {
    let mut codec = EspCodec::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, encap);
    codec.set_params(
        0x3030_3030,
        Arc::new(EspCryptMaterial {
            spi: 0x3030_3030,
            sk_e: vec![7; 36].into(),
            cipher: CipherType::Aes256Gcm(IcvLength::Sixteen),
            ..Default::default()
        }),
    );
    codec
}

static PLAIN: LazyLock<EspCodec> = LazyLock::new(|| codec(EspEncapType::None));
static UDP: LazyLock<EspCodec> = LazyLock::new(|| codec(EspEncapType::Udp));

fuzz_target!(|data: &[u8]| {
    let _ = PLAIN.decode(data);
    let _ = UDP.decode(data);
    let _ = strip_esp_trailer(data.to_vec());

    // the length field of an IPv4 packet is 16 bits
    if data.len() < 60_000 {
        for codec in [&PLAIN, &UDP] {
            assert_eq!(codec.decode(&codec.encode(data).unwrap()).unwrap(), data);
        }
    }
});
