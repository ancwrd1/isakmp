//! Signatures by keys on a PKCS#11 token, SoftHSM here. Run with `cargo test --test pkcs11 -- --ignored`, and with
//! `SOFTHSM2_MODULE` set to the path of `libsofthsm2.so` if it is not in the usual place.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::MechanismType,
    object::{Attribute, CertificateType, KeyType, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use isakmp::{
    certs::ClientCertificate,
    crypto::{DigestType, SignatureScheme},
    ikev2::session::Ikev2Session,
    model::Identity,
    session::{IsakmpSession, SessionType},
};
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private},
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Verifier},
    x509::{X509, X509NameBuilder},
};
use secrecy::SecretString;

const PIN: &str = "1234";

/// The certificate and key with the given ID on the token.
fn token_certificate(module: &Path, id: u8) -> Arc<dyn ClientCertificate + Send + Sync> {
    let identity = Identity::Pkcs11 {
        driver_path: module.to_owned(),
        pin: SecretString::from(PIN),
        key_id: Some(vec![id].into()),
        hybrid_auth: false,
    };
    let session = Ikev2Session::new(identity, SessionType::Initiator).unwrap();
    session.client_certificate().unwrap()
}

fn verifies(scheme: SignatureScheme, key: &PKey<Private>, data: &[u8], signature: &[u8]) -> bool {
    let digest = |digest| match digest {
        DigestType::Sha256 => MessageDigest::sha256(),
        DigestType::Sha384 => MessageDigest::sha384(),
        DigestType::Sha512 => MessageDigest::sha512(),
        other => panic!("{other:?} is not tested"),
    };
    let mut verifier = match scheme {
        SignatureScheme::RsaPkcs1(hash) | SignatureScheme::Ecdsa(hash) => Verifier::new(digest(hash), key).unwrap(),
        SignatureScheme::RsaPss(hash) => {
            let mut verifier = Verifier::new(digest(hash), key).unwrap();
            verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
            verifier.set_rsa_mgf1_md(digest(hash)).unwrap();
            verifier
        }
        SignatureScheme::Ed25519 => Verifier::new_without_digest(key).unwrap(),
        other => panic!("{other:?} is not tested"),
    };
    verifier.verify_oneshot(signature, data).unwrap()
}

fn certificate(cn: &str, key: &PKey<Private>) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    let digest = match key.id() {
        Id::ED25519 => MessageDigest::null(),
        _ => MessageDigest::sha256(),
    };
    builder.sign(key, digest).unwrap();
    builder.build()
}

fn private_key_template(key: &PKey<Private>) -> Vec<Attribute> {
    match key.id() {
        Id::RSA => {
            let rsa = key.rsa().unwrap();
            vec![
                Attribute::KeyType(KeyType::RSA),
                Attribute::Modulus(rsa.n().to_vec()),
                Attribute::PublicExponent(rsa.e().to_vec()),
                Attribute::PrivateExponent(rsa.d().to_vec()),
                Attribute::Prime1(rsa.p().unwrap().to_vec()),
                Attribute::Prime2(rsa.q().unwrap().to_vec()),
                Attribute::Exponent1(rsa.dmp1().unwrap().to_vec()),
                Attribute::Exponent2(rsa.dmq1().unwrap().to_vec()),
                Attribute::Coefficient(rsa.iqmp().unwrap().to_vec()),
            ]
        }
        Id::EC => vec![
            Attribute::KeyType(KeyType::EC),
            // the object identifier of secp384r1
            Attribute::EcParams(vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]),
            Attribute::Value(key.ec_key().unwrap().private_key().to_vec_padded(48).unwrap()),
        ],
        _ => vec![
            Attribute::KeyType(KeyType::EC_EDWARDS),
            // PrintableString "edwards25519"
            Attribute::EcParams([&[0x13, 12][..], b"edwards25519"].concat()),
            Attribute::Value(key.raw_private_key().unwrap()),
        ],
    }
}

#[test]
#[ignore = "needs SoftHSM"]
fn test_token_signatures() {
    let module = std::env::var_os("SOFTHSM2_MODULE")
        .map_or_else(|| PathBuf::from("/usr/lib/softhsm/libsofthsm2.so"), PathBuf::from);

    let directory = std::env::temp_dir().join(format!("isakmp-softhsm-{}", std::process::id()));
    std::fs::create_dir_all(directory.join("tokens")).unwrap();
    let config = directory.join("softhsm2.conf");
    std::fs::write(
        &config,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\n",
            directory.join("tokens").display()
        ),
    )
    .unwrap();
    // SAFETY: the only test of this binary, before it starts any thread
    unsafe { std::env::set_var("SOFTHSM2_CONF", &config) };

    let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let ec = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let ed25519 = PKey::generate_ed25519().unwrap();
    let keys = [(1u8, &rsa), (2, &ec), (3, &ed25519)];

    let mechanisms = {
        let pkcs11 = Pkcs11::new(&module).unwrap();
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        let slot = pkcs11.get_slots_with_token().unwrap()[0];
        let pin = AuthPin::new(PIN.into());
        pkcs11.init_token(slot, &pin, "isakmp").unwrap();
        let session = pkcs11.open_rw_session(slot).unwrap();
        session.login(UserType::So, Some(&pin)).unwrap();
        session.init_pin(&pin).unwrap();
        session.logout().unwrap();
        session.login(UserType::User, Some(&pin)).unwrap();

        for (id, key) in keys {
            let certificate = certificate(&format!("token {id}"), key);
            session
                .create_object(&[
                    Attribute::Class(ObjectClass::CERTIFICATE),
                    Attribute::CertificateType(CertificateType::X_509),
                    Attribute::Token(true),
                    Attribute::Id(vec![id]),
                    Attribute::Subject(certificate.subject_name().to_der().unwrap()),
                    Attribute::Value(certificate.to_der().unwrap()),
                ])
                .unwrap();

            let mut template = vec![
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Sign(true),
                Attribute::Id(vec![id]),
            ];
            template.extend(private_key_template(key));
            session.create_object(&template).unwrap();
        }

        pkcs11.get_mechanism_list(slot).unwrap()
    };

    for (id, key) in keys {
        let token = token_certificate(&module, id);
        assert_eq!(token.subject_name(), format!("commonName = \"token {id}\""));

        let digests = [DigestType::Sha256, DigestType::Sha384, DigestType::Sha512];
        let schemes = match key.id() {
            Id::RSA => digests
                .into_iter()
                .flat_map(|digest| [SignatureScheme::RsaPss(digest), SignatureScheme::RsaPkcs1(digest)])
                .collect(),
            Id::EC => digests.map(SignatureScheme::Ecdsa).to_vec(),
            _ => vec![SignatureScheme::Ed25519],
        };

        for scheme in schemes {
            assert!(token.supports(scheme), "{scheme:?} with {mechanisms:?}");
            let signature = token.sign(scheme, b"data").unwrap();
            assert!(verifies(scheme, key, b"data", &signature), "{scheme:?}");
        }

        // each has but its own kind of key
        assert_eq!(token.supports(SignatureScheme::Ed25519), key.id() == Id::ED25519);
    }

    // what IKEv1 does
    let token = token_certificate(&module, 1);
    let signature = token.sign(SignatureScheme::RsaPkcs1Raw, b"hash").unwrap();
    let mut signed = vec![0; rsa.size()];
    let len = rsa
        .rsa()
        .unwrap()
        .public_decrypt(&signature, &mut signed, Padding::PKCS1)
        .unwrap();
    assert_eq!(&signed[..len], b"hash");
    assert!(mechanisms.contains(&MechanismType::RSA_PKCS));

    std::fs::remove_dir_all(directory).unwrap();
}
