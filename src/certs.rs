use std::{
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as Pkcs11Error, RvError},
    mechanism::{
        Mechanism, MechanismType,
        eddsa::{EddsaParams, EddsaSignatureScheme},
        rsa::{PkcsMgfType, PkcsPssParams},
    },
    object::{Attribute, AttributeType, CertificateType, KeyType},
    session::{Session, UserType},
    slot::Slot,
    types::AuthPin,
};
use openssl::{
    hash::MessageDigest,
    pkcs12::Pkcs12,
    pkey::{Id, PKey, Private},
    sha::sha1,
    stack::Stack,
    x509::{X509, X509NameRef, X509StoreContext, store::X509StoreBuilder},
};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use rustls_platform_verifier::Verifier;
use secrecy::{ExposeSecret, SecretString};
use tracing::{debug, trace};

use crate::{
    crypto::{DigestType, SignatureScheme, ecdsa_to_der},
    model::{Identity, IkeCertificateValidation},
    rfc1751::key_to_english,
};

pub(crate) fn from_der_or_pem(data: &[u8]) -> anyhow::Result<X509> {
    Ok(X509::from_der(data).or_else(|_| X509::from_pem(data))?)
}

/// Loads the client certificate an [`Identity`] names, alongside whether it
/// asks for hybrid authentication. Shared by both IKE versions' sessions,
/// which differ in what they do with the certificate, not in how they load it.
pub fn load_identity(identity: Identity) -> anyhow::Result<(bool, Option<Arc<dyn ClientCertificate + Send + Sync>>)> {
    Ok(match identity {
        Identity::Pkcs12 {
            data,
            password,
            hybrid_auth,
        } => (
            hybrid_auth,
            Some(Arc::new(Pkcs8Certificate::from_pkcs12(
                &data,
                password.expose_secret(),
            )?)),
        ),
        Identity::Pkcs8 { data, hybrid_auth } => (hybrid_auth, Some(Arc::new(Pkcs8Certificate::from_pkcs8(&data)?))),
        Identity::Pkcs11 {
            driver_path,
            pin,
            key_id,
            hybrid_auth,
        } => (
            hybrid_auth,
            Some(Arc::new(Pkcs11Certificate::new(driver_path, pin, key_id)?)),
        ),
        #[cfg(windows)]
        Identity::System { common_name } => (true, Some(Arc::new(windows::SystemCertificate::new(&common_name)?))),
        #[cfg(target_os = "macos")]
        Identity::System { common_name } => (true, Some(Arc::new(macos::SystemCertificate::new(&common_name)?))),
        Identity::PreSharedKey { .. } => anyhow::bail!("Pre-shared keys are supported with IKEv2 only"),
        Identity::None => (false, None),
    })
}

/// Validates the certificates the gateway sent in its IKE AUTH exchange, the end-entity certificate
/// first, as RFC 7296 §3.6 requires of the certificate whose key signs AUTH.
///
/// For [`IkeCertificateValidation::TrustedIssuers`] the chain must lead to one of the given roots, or to
/// the system store when none are given, and the end-entity certificate must be valid for `server_name`
/// or `server_ip`, at least one of which must be given.
pub async fn validate_peer_certificates(
    certs: &[Bytes],
    validation: &IkeCertificateValidation,
    server_name: Option<&str>,
    server_ip: Option<Ipv4Addr>,
) -> anyhow::Result<()> {
    match validation {
        IkeCertificateValidation::None => {
            debug!("Gateway certificate validation is disabled");
            Ok(())
        }
        IkeCertificateValidation::Fingerprints(fingerprints) => validate_fingerprints(certs, fingerprints),
        IkeCertificateValidation::TrustedIssuers(roots) => {
            let names = server_names(server_name, server_ip)?;

            // the platform verifier may block on the OS store or on network revocation checks
            let certs = certs.to_vec();
            let roots = roots.clone();
            tokio::task::spawn_blocking(move || validate_trust_chain(&certs, &roots, &names)).await?
        }
    }
}

/// The names the gateway certificate may be valid for: the host name first, then the address.
fn server_names(server_name: Option<&str>, server_ip: Option<Ipv4Addr>) -> anyhow::Result<Vec<ServerName<'static>>> {
    let mut names = Vec::new();

    if let Some(server_name) = server_name {
        names.push(
            ServerName::try_from(server_name.to_owned())
                .with_context(|| format!("Invalid gateway server name: {server_name}"))?,
        );
    }

    if let Some(server_ip) = server_ip {
        names.push(ServerName::from(IpAddr::V4(server_ip)));
    }

    anyhow::ensure!(
        !names.is_empty(),
        "Gateway certificate validation needs the server name or IP address"
    );

    Ok(names)
}

/// Accepts the gateway certificate when it has one of the given RFC 1751-encoded fingerprints: the first
/// 16 bytes of its SHA-1 digest, as the Check Point client displays them. Check Point publishes them as
/// `internal_ca_fingerprint`, but a live gateway showed they are of its own certificate, not of the CA.
///
/// Only the first certificate is checked: it carries the key AUTH is verified with (RFC 7296 §3.6), so a
/// match further down would let a peer sign with its own key while presenting the real gateway's
/// certificate alongside.
fn validate_fingerprints(certs: &[Bytes], fingerprints: &[String]) -> anyhow::Result<()> {
    for fp in fingerprints {
        debug!("Trusted gateway fingerprint: {}", fp);
    }

    let cert = certs.first().context("No gateway certificate to validate")?;
    let cert_list = CertList::from_ipsec(&[cert])?;
    let fingerprint = key_to_english(cert_list.fingerprint()[0..16].try_into()?).join(" ");

    debug!("Fingerprint for: {}: {}", cert_list.subject_name(), fingerprint);

    if fingerprints.contains(&fingerprint) {
        debug!("Gateway certificate fingerprint validation succeeded");
        Ok(())
    } else {
        anyhow::bail!("Gateway certificate fingerprint validation failed!");
    }
}

/// Builds a chain from the end-entity certificate to one of `roots`, or to a root in the system store when
/// `roots` is empty, and checks that the end-entity certificate is valid for one of `names`.
///
/// Custom roots replace the system store rather than extend it. They pin the gateway to its internal CA,
/// typically because its certificate cannot be validated otherwise; with the public roots also trusted, an
/// on-path attacker holding a publicly issued certificate for an address it controls would pass the name
/// check whenever that address is among `names` (GHSA-9mp7-5rmj-g286).
fn validate_trust_chain(certs: &[Bytes], roots: &[Bytes], names: &[ServerName<'static>]) -> anyhow::Result<()> {
    // the gateway may send PEM as well as DER, which the verifier does not take
    let certs = CertList::from_ipsec(&certs.iter().collect::<Vec<_>>())?;

    debug!("Validating gateway certificate chain for: {}", certs.subject_name());

    let certs = certs.certs();
    let (end_entity, intermediates) = certs.split_first().context("No gateway certificate to validate")?;

    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls_openssl::default_provider()));

    let verifier: Arc<dyn ServerCertVerifier> = if roots.is_empty() {
        debug!("Validating against the system root certificates");
        Arc::new(Verifier::new(provider)?)
    } else {
        debug!("Validating against {} configured root certificate(s) only", roots.len());
        let mut store = RootCertStore::empty();
        for root in roots {
            store
                .add(CertificateDer::from(root.as_ref()))
                .context("Invalid trusted root certificate")?;
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider).build()?
    };

    let end_entity = CertificateDer::from(end_entity.as_ref());
    let intermediates = intermediates
        .iter()
        .map(|cert| CertificateDer::from(cert.as_ref()))
        .collect::<Vec<_>>();

    let mut errors = Vec::new();

    for name in names {
        match verifier.verify_server_cert(&end_entity, &intermediates, name, &[], UnixTime::now()) {
            Ok(_) => {
                debug!("Gateway certificate chain validation succeeded for {}", name.to_str());
                return Ok(());
            }
            Err(e) => {
                debug!("Gateway certificate is not valid for {}: {e}", name.to_str());
                errors.push(format!("{}: {e}", name.to_str()));
            }
        }
    }

    anyhow::bail!("Gateway certificate chain validation failed: {}", errors.join("; "));
}

pub trait ClientCertificate {
    fn issuer(&self) -> Bytes;

    fn issuer_name(&self) -> String;

    fn subject(&self) -> Bytes;

    fn subject_name(&self) -> String;

    fn fingerprint(&self) -> Bytes;

    fn certs(&self) -> Vec<Bytes>;

    /// Whether the key can sign with `scheme`. Unless overridden, that is whether the scheme fits the first
    /// certificate's key.
    fn supports(&self, scheme: SignatureScheme) -> bool {
        self.certs()
            .first()
            .and_then(|cert| from_der_or_pem(cert).ok()?.public_key().ok())
            .is_some_and(|key| scheme.fits(&key))
    }

    /// Signs `data`, hashing it first where the scheme does.
    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> anyhow::Result<Bytes>;
}

fn public_key_hash(cert: &X509) -> anyhow::Result<[u8; 20]> {
    Ok(sha1(&cert.public_key()?.public_key_to_der()?))
}

/// The Certification Authority field of a CERTREQ for certificates issued by `roots`: the SHA-1 hashes of
/// their public keys, concatenated (RFC 7296 §3.7).
pub(crate) fn certificate_authority_hashes(roots: &[Bytes]) -> anyhow::Result<Bytes> {
    let mut hashes = Vec::with_capacity(roots.len() * 20);
    for root in roots {
        let hash = from_der_or_pem(root)
            .and_then(|cert| public_key_hash(&cert))
            .context("Invalid trusted root certificate")?;
        hashes.extend(hash);
    }
    Ok(hashes.into())
}

/// The subject name of the certificate in `certs` whose key is the one a CERTREQ hash stands for: the SHA-1
/// of the whole DER SubjectPublicKeyInfo (RFC 7296 §3.7), not just of the key bits as a subject key
/// identifier usually is.
pub(crate) fn find_by_key_hash(certs: &[Bytes], hash: &[u8]) -> Option<String> {
    certs
        .iter()
        .filter_map(|cert| from_der_or_pem(cert).ok())
        .find(|cert| public_key_hash(cert).is_ok_and(|key_hash| key_hash == hash))
        .map(|cert| format_x509_name(cert.subject_name()))
}

fn format_x509_name(name: &X509NameRef) -> String {
    name.entries().map(|e| format!("{e:?}")).collect::<Vec<_>>().join(",")
}

pub struct CertList(Vec<X509>);

impl CertList {
    pub fn from_ipsec(certs: &[&Bytes]) -> anyhow::Result<Self> {
        let mut x509_list = Vec::new();
        for cert in certs {
            x509_list.push(from_der_or_pem(cert)?);
        }
        Ok(Self(x509_list))
    }

    pub fn verify(&self, ca_certs: &[Bytes]) -> anyhow::Result<()> {
        debug!("Validating IPSec certificate: {}", self.subject_name());

        trace!("Entity certificate: {:#?}", &self.0[0]);

        debug!("Certificate issuer: {}", self.issuer_name());

        let mut chain = Stack::new()?;

        for cert in &self.0[1..] {
            trace!("Chain certificate: {:#?}", cert);
            chain.push(cert.clone())?;
        }

        let mut store_bldr = X509StoreBuilder::new()?;

        for ca in ca_certs {
            store_bldr.add_cert(from_der_or_pem(ca)?)?;
        }

        let store = store_bldr.build();

        let mut context = X509StoreContext::new()?;
        if context.init(&store, &self.0[0], &chain, |c| c.verify_cert())? {
            debug!("IPSec certificate validation succeeded!");
            Ok(())
        } else {
            Err(anyhow!("IPSec certificate validation failed!"))
        }
    }

    pub fn issuer(&self) -> Bytes {
        self.0
            .first()
            .and_then(|c| c.issuer_name().to_der().ok())
            .unwrap_or_default()
            .into()
    }

    pub fn issuer_name(&self) -> String {
        self.0
            .first()
            .map(|c| format_x509_name(c.issuer_name()))
            .unwrap_or_default()
    }

    pub fn subject(&self) -> Bytes {
        self.0
            .first()
            .and_then(|c| c.subject_name().to_der().ok())
            .unwrap_or_default()
            .into()
    }

    pub fn subject_name(&self) -> String {
        self.0
            .first()
            .map(|c| format_x509_name(c.subject_name()))
            .unwrap_or_default()
    }

    pub fn fingerprint(&self) -> Bytes {
        self.0
            .first()
            .map(|c| {
                c.digest(MessageDigest::sha1())
                    .map(|d| d.to_vec().into())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }

    pub fn certs(&self) -> Vec<Bytes> {
        self.0.iter().flat_map(|c| c.to_der().map(|c| c.into())).collect()
    }
}

pub struct Pkcs8Certificate {
    pkey: PKey<Private>,
    certs: CertList,
}

impl Pkcs8Certificate {
    pub fn from_pkcs12(data: &[u8], password: &str) -> anyhow::Result<Self> {
        let pkcs12 = Pkcs12::from_der(data)?;
        let parsed = pkcs12.parse2(password)?;
        if let (Some(pkey), Some(cert)) = (parsed.pkey, parsed.cert) {
            let mut certs = vec![cert];
            if let Some(ca) = parsed.ca {
                certs.extend(ca);
            }
            Ok(Self {
                pkey,
                certs: CertList(certs),
            })
        } else {
            Err(anyhow!("No certificate chain found in the PKCS12!"))
        }
    }

    pub fn from_pkcs8(data: &[u8]) -> anyhow::Result<Self> {
        let pkey = PKey::private_key_from_pem(data)?;
        let stack = X509::stack_from_pem(data)?;

        Ok(Self {
            pkey,
            certs: CertList(stack.into_iter().collect()),
        })
    }
}

impl ClientCertificate for Pkcs8Certificate {
    fn issuer(&self) -> Bytes {
        self.certs.issuer()
    }

    fn issuer_name(&self) -> String {
        self.certs.issuer_name()
    }

    fn subject(&self) -> Bytes {
        self.certs.subject()
    }

    fn subject_name(&self) -> String {
        self.certs.subject_name()
    }

    fn fingerprint(&self) -> Bytes {
        self.certs.fingerprint()
    }

    fn certs(&self) -> Vec<Bytes> {
        self.certs.certs()
    }

    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> anyhow::Result<Bytes> {
        scheme.sign(&self.pkey, data)
    }
}

pub(crate) struct Pkcs11Certificate {
    driver_path: PathBuf,
    pin: SecretString,
    key_id: Option<Bytes>,
    certs: CertList,
    mechanisms: Vec<MechanismType>,
}

/// The mechanism for a scheme, all of them ones that leave the hashing to us: tokens support those widest.
fn pkcs11_mechanism(scheme: SignatureScheme) -> anyhow::Result<Mechanism<'static>> {
    Ok(match scheme {
        SignatureScheme::RsaPkcs1Raw | SignatureScheme::RsaPkcs1(_) => Mechanism::RsaPkcs,
        SignatureScheme::RsaPss(digest) => {
            let (hash_alg, mgf) = match digest {
                DigestType::Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256),
                DigestType::Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384),
                DigestType::Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512),
                other => anyhow::bail!("No RSA-PSS with {other:?}"),
            };
            Mechanism::RsaPkcsPss(PkcsPssParams {
                hash_alg,
                mgf,
                s_len: digest.hash_len().try_into()?,
            })
        }
        SignatureScheme::Ecdsa(_) => Mechanism::Ecdsa,
        SignatureScheme::Ed25519 => Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
    })
}

impl Pkcs11Certificate {
    fn init_session(driver_path: &Path, pin: &str) -> anyhow::Result<(Pkcs11, Slot, Session)> {
        debug!("Initializing PKCS11");
        let pkcs11 = Pkcs11::new(driver_path)?;
        match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            // Each use loads the module anew, and one that a previous use left in memory, as SoftHSM, is still set up
            Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(e) => return Err(e.into()),
        }

        let slots = pkcs11.get_slots_with_token()?;

        debug!("Total slots: {}", slots.len());
        let slot = slots.into_iter().next().context("No slots found")?;

        let user_pin = AuthPin::new(pin.to_owned().into());

        debug!("Opening session");
        let session = pkcs11.open_ro_session(slot)?;

        debug!("Authenticating user");
        session.login(UserType::User, Some(&user_pin))?;

        Ok((pkcs11, slot, session))
    }

    pub fn new(driver_path: PathBuf, pin: SecretString, key_id: Option<Bytes>) -> anyhow::Result<Self> {
        let (pkcs11, slot, session) = Self::init_session(&driver_path, pin.expose_secret())?;

        // without the list the token is taken to do what every one does, PKCS#1 v1.5
        let mechanisms = pkcs11.get_mechanism_list(slot).unwrap_or_else(|e| {
            debug!("Cannot list the token's mechanisms: {e}");
            Vec::new()
        });

        let mut cert_template = vec![
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::CertificateType(CertificateType::X_509),
        ];

        if let Some(ref key_id) = key_id {
            cert_template.push(Attribute::Id(key_id.to_vec()));
        }

        let mut certs = Vec::new();

        debug!("Reading certificates");

        for obj in session.find_objects(&cert_template)? {
            if let Some(Attribute::Value(value)) =
                session.get_attributes(obj, &[AttributeType::Value])?.into_iter().next()
            {
                certs.push(X509::from_der(&value)?);
            }
        }

        Ok(Self {
            driver_path,
            pin,
            key_id,
            certs: CertList(certs),
            mechanisms,
        })
    }

    fn key_type(&self) -> anyhow::Result<KeyType> {
        let certificate = self.certs.0.first().context("No certificate on the token")?;
        Ok(match certificate.public_key()?.id() {
            Id::EC => KeyType::EC,
            Id::ED25519 => KeyType::EC_EDWARDS,
            _ => KeyType::RSA,
        })
    }
}

impl ClientCertificate for Pkcs11Certificate {
    fn issuer(&self) -> Bytes {
        self.certs.issuer()
    }

    fn issuer_name(&self) -> String {
        self.certs.issuer_name()
    }

    fn subject(&self) -> Bytes {
        self.certs.subject()
    }

    fn subject_name(&self) -> String {
        self.certs.subject_name()
    }

    fn fingerprint(&self) -> Bytes {
        self.certs.fingerprint()
    }

    fn certs(&self) -> Vec<Bytes> {
        self.certs.certs()
    }

    fn supports(&self, scheme: SignatureScheme) -> bool {
        let fits = self
            .certs
            .0
            .first()
            .and_then(|cert| cert.public_key().ok())
            .is_some_and(|key| scheme.fits(&key));

        fits && match pkcs11_mechanism(scheme) {
            Ok(Mechanism::RsaPkcs) => true,
            Ok(mechanism) => self.mechanisms.contains(&mechanism.mechanism_type()),
            Err(_) => false,
        }
    }

    fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> anyhow::Result<Bytes> {
        let (_pkcs11, _, session) = Self::init_session(&self.driver_path, self.pin.expose_secret())?;

        let mut priv_key_template = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sign(true),
            Attribute::KeyType(self.key_type()?),
        ];

        if let Some(ref key_id) = self.key_id {
            priv_key_template.push(Attribute::Id(key_id.to_vec()));
        }

        debug!("Looking up for private key");

        let key = session
            .find_objects(&priv_key_template)?
            .into_iter()
            .next()
            .context("No private key!")?;

        let always_auth = matches!(
            session
                .get_attributes(key, &[AttributeType::AlwaysAuthenticate])?
                .into_iter()
                .next(),
            Some(Attribute::AlwaysAuthenticate(true))
        );

        if always_auth {
            debug!("Authenticating for additional context");
            let user_pin = AuthPin::new(self.pin.expose_secret().to_owned().into());
            session.login(UserType::ContextSpecific, Some(&user_pin))?;
        }

        debug!("Signing with {scheme:?}");

        let signature = session.sign(&pkcs11_mechanism(scheme)?, key, &scheme.prepare(data)?)?;

        match scheme {
            // PKCS#11 returns r | s
            SignatureScheme::Ecdsa(_) => ecdsa_to_der(&signature),
            _ => Ok(signature.into()),
        }
    }
}

#[cfg(windows)]
pub mod windows {
    use std::{mem, ptr, slice};

    use anyhow::anyhow;
    use bytes::Bytes;
    use openssl::x509::X509;
    use tracing::debug;
    use windows_sys::Win32::{Foundation::GetLastError, Security::Cryptography::*};

    use super::{CertList, ClientCertificate};
    use crate::crypto::{DigestType, SignatureScheme, ecdsa_to_der};

    const HCCE_LOCAL_MACHINE: HCERTCHAINENGINE = 0x1 as HCERTCHAINENGINE;
    const MY_ENCODING_TYPE: CERT_QUERY_ENCODING_TYPE = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;

    pub struct SystemCertificate {
        cert_context: *const CERT_CONTEXT,
        key_handle: NCRYPT_KEY_HANDLE,
        certs: CertList,
    }

    unsafe impl Send for SystemCertificate {}
    unsafe impl Sync for SystemCertificate {}

    impl SystemCertificate {
        pub fn new(common_name: &str) -> anyhow::Result<Self> {
            unsafe {
                let store_name: Vec<u16> = "MY".encode_utf16().chain([0]).collect();

                debug!("Opening LocalMachine MY certificate store");

                let store = CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    HCRYPTPROV_LEGACY::default(),
                    (CERT_SYSTEM_STORE_LOCAL_MACHINE_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT)
                        | CERT_STORE_OPEN_EXISTING_FLAG
                        | CERT_STORE_READONLY_FLAG,
                    store_name.as_ptr() as _,
                );
                if store.is_null() {
                    return Err(win32_err("CertOpenStore"));
                }

                let pattern: Vec<u16> = common_name.encode_utf16().chain([0]).collect();

                debug!("Searching for certificate with subject containing '{}'", common_name);

                let found = CertFindCertificateInStore(
                    store,
                    MY_ENCODING_TYPE,
                    0,
                    CERT_FIND_SUBJECT_STR,
                    pattern.as_ptr() as _,
                    ptr::null(),
                );

                if found.is_null() {
                    CertCloseStore(store, 0);
                    return Err(anyhow!("No certificate matching '{}' in LocalMachine\\MY", common_name));
                }

                let cert_context = CertDuplicateCertificateContext(found);
                CertCloseStore(store, 0);

                let chain = match Self::build_chain(cert_context) {
                    Ok(c) => c,
                    Err(e) => {
                        CertFreeCertificateContext(cert_context);
                        return Err(e);
                    }
                };

                let mut x509_list = Vec::with_capacity(chain.len());
                for der in &chain {
                    match X509::from_der(der) {
                        Ok(x) => x509_list.push(x),
                        Err(e) => {
                            CertFreeCertificateContext(cert_context);
                            return Err(e.into());
                        }
                    }
                }
                let certs = CertList(x509_list);

                debug!("Acquiring CNG private key (silent)");

                let mut handle: HCRYPTPROV_OR_NCRYPT_KEY_HANDLE = 0;
                let mut key_spec: CERT_KEY_SPEC = 0;
                let ok = CryptAcquireCertificatePrivateKey(
                    cert_context,
                    CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG,
                    ptr::null(),
                    &mut handle,
                    &mut key_spec,
                    ptr::null_mut(),
                );
                if ok == 0 {
                    let err = win32_err("CryptAcquireCertificatePrivateKey");
                    CertFreeCertificateContext(cert_context);
                    return Err(err);
                }

                let key_handle = handle as NCRYPT_KEY_HANDLE;

                let group = match get_string_property(key_handle, NCRYPT_ALGORITHM_GROUP_PROPERTY) {
                    Ok(g) => g,
                    Err(e) => {
                        let _ = NCryptFreeObject(key_handle);
                        CertFreeCertificateContext(cert_context);
                        return Err(e);
                    }
                };
                if group != "RSA" && group != "ECDSA" {
                    let _ = NCryptFreeObject(key_handle);
                    CertFreeCertificateContext(cert_context);
                    return Err(anyhow!("Unsupported private key algorithm group: {}", group));
                }

                Ok(Self {
                    cert_context,
                    key_handle,
                    certs,
                })
            }
        }

        unsafe fn build_chain(ctx: *const CERT_CONTEXT) -> anyhow::Result<Vec<Vec<u8>>> {
            unsafe {
                let param: CERT_CHAIN_PARA = CERT_CHAIN_PARA {
                    cbSize: mem::size_of::<CERT_CHAIN_PARA>() as u32,
                    ..mem::zeroed()
                };
                let mut chain_ctx: *mut CERT_CHAIN_CONTEXT = ptr::null_mut();

                let result = CertGetCertificateChain(
                    HCCE_LOCAL_MACHINE,
                    ctx,
                    ptr::null(),
                    ptr::null_mut(),
                    &param,
                    0,
                    ptr::null(),
                    &mut chain_ctx,
                );

                let mut out = Vec::new();

                if result != 0 && !chain_ctx.is_null() {
                    if (*chain_ctx).cChain > 0 {
                        let first = *(*chain_ctx).rgpChain;
                        let elements = slice::from_raw_parts((*first).rgpElement, (*first).cElement as usize);
                        for (idx, el) in elements.iter().enumerate() {
                            if idx != 0 && ((**el).TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED) != 0 {
                                break;
                            }
                            let c = (**el).pCertContext;
                            let der = slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize);
                            out.push(der.to_vec());
                        }
                    }
                    CertFreeCertificateChain(chain_ctx);
                } else {
                    let der = slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize);
                    out.push(der.to_vec());
                }

                Ok(out)
            }
        }
    }

    impl SystemCertificate {
        fn sign_hash(
            &self,
            hash: &[u8],
            padding: *const core::ffi::c_void,
            flags: NCRYPT_FLAGS,
        ) -> anyhow::Result<Bytes> {
            let sign = |buf: &mut [u8]| -> anyhow::Result<usize> {
                let buf_ptr = if buf.is_empty() {
                    ptr::null_mut()
                } else {
                    buf.as_mut_ptr()
                };
                let mut size: u32 = 0;
                let status = unsafe {
                    NCryptSignHash(
                        self.key_handle,
                        padding,
                        hash.as_ptr(),
                        hash.len() as u32,
                        buf_ptr,
                        buf.len() as u32,
                        &mut size,
                        flags | NCRYPT_SILENT_FLAG,
                    )
                };
                if status != 0 {
                    return Err(anyhow!("NCryptSignHash failed: 0x{:08x}", status));
                }
                Ok(size as usize)
            };

            let mut buf = vec![0u8; sign(&mut [])?];
            let size = sign(&mut buf)?;
            buf.truncate(size);
            Ok(buf.into())
        }
    }

    impl Drop for SystemCertificate {
        fn drop(&mut self) {
            unsafe {
                if self.key_handle != 0 {
                    let _ = NCryptFreeObject(self.key_handle);
                }
                if !self.cert_context.is_null() {
                    CertFreeCertificateContext(self.cert_context);
                }
            }
        }
    }

    impl ClientCertificate for SystemCertificate {
        fn issuer(&self) -> Bytes {
            self.certs.issuer()
        }

        fn issuer_name(&self) -> String {
            self.certs.issuer_name()
        }

        fn subject(&self) -> Bytes {
            self.certs.subject()
        }

        fn subject_name(&self) -> String {
            self.certs.subject_name()
        }

        fn fingerprint(&self) -> Bytes {
            self.certs.fingerprint()
        }

        fn certs(&self) -> Vec<Bytes> {
            self.certs.certs()
        }

        fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> anyhow::Result<Bytes> {
            let data = scheme.prepare(data)?;

            match scheme {
                SignatureScheme::RsaPkcs1Raw | SignatureScheme::RsaPkcs1(_) => {}
                SignatureScheme::RsaPss(digest) => {
                    let padding = BCRYPT_PSS_PADDING_INFO {
                        pszAlgId: match digest {
                            DigestType::Sha256 => BCRYPT_SHA256_ALGORITHM,
                            DigestType::Sha384 => BCRYPT_SHA384_ALGORITHM,
                            DigestType::Sha512 => BCRYPT_SHA512_ALGORITHM,
                            other => return Err(anyhow!("No RSA-PSS with {:?}", other)),
                        },
                        cbSalt: digest.hash_len() as u32,
                    };
                    return self.sign_hash(&data, ptr::from_ref(&padding).cast(), NCRYPT_PAD_PSS_FLAG);
                }
                // CNG returns r | s
                SignatureScheme::Ecdsa(_) => return ecdsa_to_der(&self.sign_hash(&data, ptr::null(), 0)?),
                SignatureScheme::Ed25519 => return Err(anyhow!("CNG has no Ed25519 keys")),
            }

            unsafe {
                let flags = NCRYPT_SILENT_FLAG | NCRYPT_PAD_PKCS1_FLAG;
                let mut needed: u32 = 0;

                let status = NCryptEncrypt(
                    self.key_handle,
                    data.as_ptr(),
                    data.len() as u32,
                    ptr::null(),
                    ptr::null_mut(),
                    0,
                    &mut needed,
                    flags,
                );
                if status != 0 {
                    return Err(anyhow!("NCryptEncrypt(size) failed: 0x{:08x}", status));
                }

                let mut buf = vec![0u8; needed as usize];
                let mut written: u32 = 0;
                let status = NCryptEncrypt(
                    self.key_handle,
                    data.as_ptr(),
                    data.len() as u32,
                    ptr::null(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut written,
                    flags,
                );
                if status != 0 {
                    return Err(anyhow!("NCryptEncrypt failed: 0x{:08x}", status));
                }

                buf.truncate(written as usize);
                Ok(Bytes::from(buf))
            }
        }
    }

    fn win32_err(label: &str) -> anyhow::Error {
        let code = unsafe { GetLastError() };
        anyhow!("{} failed: 0x{:08x}", label, code)
    }

    unsafe fn get_string_property(
        key: NCRYPT_KEY_HANDLE,
        property: windows_sys::core::PCWSTR,
    ) -> anyhow::Result<String> {
        unsafe {
            let mut size: u32 = 0;
            let status = NCryptGetProperty(key, property, ptr::null_mut(), 0, &mut size, 0);
            if status != 0 {
                return Err(anyhow!("NCryptGetProperty(size) failed: 0x{:08x}", status));
            }
            let mut buf = vec![0u8; size as usize];
            let status = NCryptGetProperty(key, property, buf.as_mut_ptr(), buf.len() as u32, &mut size, 0);
            if status != 0 {
                return Err(anyhow!("NCryptGetProperty failed: 0x{:08x}", status));
            }
            let utf16 = slice::from_raw_parts(buf.as_ptr() as *const u16, buf.len() / 2);
            let len = utf16.iter().position(|&c| c == 0).unwrap_or(utf16.len());
            Ok(String::from_utf16_lossy(&utf16[..len]))
        }
    }
}

/// Client certificate whose private key stays in the macOS keychain.
///
/// The counterpart of the Windows `SystemCertificate`: the identity is looked
/// up by a substring of its subject, first in the caller's default keychain
/// search list (which also covers CryptoTokenKit smart cards), then in the
/// System keychain, where a root daemon's machine certificate normally lives.
#[cfg(target_os = "macos")]
pub mod macos {
    use anyhow::{Context, anyhow};
    use bytes::Bytes;
    use openssl::{pkey::Id, x509::X509};
    use security_framework::{
        identity::SecIdentity,
        item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult},
        key::{Algorithm, SecKey},
        os::macos::keychain::SecKeychain,
        policy::SecPolicy,
        trust::SecTrust,
    };
    use tracing::debug;

    use super::{CertList, ClientCertificate};
    use crate::crypto::{DigestType, SignatureScheme};

    const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

    pub struct SystemCertificate {
        key: SecKey,
        certs: CertList,
    }

    impl SystemCertificate {
        pub fn new(common_name: &str) -> anyhow::Result<Self> {
            debug!(
                "Searching keychain for identity with subject containing '{}'",
                common_name
            );

            let (identity, cert) = match Self::find_identity(None, common_name)? {
                Some(found) => found,
                None => {
                    debug!("Not found in default keychains, trying {}", SYSTEM_KEYCHAIN);
                    let system = SecKeychain::open(SYSTEM_KEYCHAIN).context("Cannot open System keychain")?;
                    Self::find_identity(Some(system), common_name)?
                        .ok_or_else(|| anyhow!("No identity matching '{}' in the keychain", common_name))?
                }
            };

            let certs = CertList(Self::build_chain(&identity, cert)?);

            let entity = certs.0.first().context("Empty certificate chain")?;
            if !matches!(entity.public_key()?.id(), Id::RSA | Id::EC) {
                anyhow::bail!("Certificate public key is neither RSA nor EC");
            }

            debug!("Acquiring private key reference");

            let key = identity.private_key().context("Cannot get private key for identity")?;

            Ok(Self { key, certs })
        }

        fn find_identity(
            keychain: Option<SecKeychain>,
            common_name: &str,
        ) -> anyhow::Result<Option<(SecIdentity, X509)>> {
            let mut options = ItemSearchOptions::new();
            options.class(ItemClass::identity()).load_refs(true).limit(Limit::All);
            if let Some(keychain) = keychain {
                options.keychains(&[keychain]);
            }

            // errSecItemNotFound surfaces as an error; an empty search is not a failure here.
            let results = match options.search() {
                Ok(results) => results,
                Err(e) if e.code() == -25300 => return Ok(None),
                Err(e) => return Err(e).context("Keychain identity search failed"),
            };

            for result in results {
                let SearchResult::Ref(Reference::Identity(identity)) = result else {
                    continue;
                };
                let Ok(cert) = identity.certificate() else {
                    continue;
                };
                let Ok(x509) = X509::from_der(&cert.to_der()) else {
                    continue;
                };
                // Mirrors CERT_FIND_SUBJECT_STR on Windows: a substring match against any subject RDN value.
                let matches = x509
                    .subject_name()
                    .entries()
                    .filter_map(|e| e.data().to_string().ok())
                    .any(|v| v.contains(common_name));
                if matches {
                    debug!("Found identity: {}", cert.subject_summary());
                    return Ok(Some((identity, x509)));
                }
            }

            Ok(None)
        }

        /// Builds the chain from the keychain's trust store, leaving out the
        /// self-signed root as the Windows implementation does. Trust
        /// evaluation failing is not fatal: the gateway does its own
        /// validation, and a partial chain still carries the entity cert.
        fn build_chain(identity: &SecIdentity, entity: X509) -> anyhow::Result<Vec<X509>> {
            let cert = identity.certificate()?;
            let trust = SecTrust::create_with_certificates(&[cert], &[SecPolicy::create_x509()])?;

            if let Err(e) = trust.evaluate_with_error() {
                debug!("Certificate trust evaluation failed: {}", e);
            }

            let mut out = vec![entity];

            for c in trust.chain().iter().skip(1) {
                let x509 = X509::from_der(&c.to_der())?;
                let self_signed = x509.subject_name().try_cmp(x509.issuer_name())? == std::cmp::Ordering::Equal;
                if self_signed {
                    break;
                }
                out.push(x509);
            }

            Ok(out)
        }
    }

    impl ClientCertificate for SystemCertificate {
        fn issuer(&self) -> Bytes {
            self.certs.issuer()
        }

        fn issuer_name(&self) -> String {
            self.certs.issuer_name()
        }

        fn subject(&self) -> Bytes {
            self.certs.subject()
        }

        fn subject_name(&self) -> String {
            self.certs.subject_name()
        }

        fn fingerprint(&self) -> Bytes {
            self.certs.fingerprint()
        }

        fn certs(&self) -> Vec<Bytes> {
            self.certs.certs()
        }

        /// The PKCS#1 v1.5 algorithm is the one that pads the bytes as they are, without adding a
        /// `DigestInfo`: IKEv1 signs the bare hash, and for IKEv2 `prepare` has added it.
        fn sign(&self, scheme: SignatureScheme, data: &[u8]) -> anyhow::Result<Bytes> {
            let algorithm = match scheme {
                SignatureScheme::RsaPkcs1Raw | SignatureScheme::RsaPkcs1(_) => Algorithm::RSASignatureDigestPKCS1v15Raw,
                SignatureScheme::RsaPss(DigestType::Sha256) => Algorithm::RSASignatureDigestPSSSHA256,
                SignatureScheme::RsaPss(DigestType::Sha384) => Algorithm::RSASignatureDigestPSSSHA384,
                SignatureScheme::RsaPss(DigestType::Sha512) => Algorithm::RSASignatureDigestPSSSHA512,
                SignatureScheme::Ecdsa(DigestType::Sha256) => Algorithm::ECDSASignatureDigestX962SHA256,
                SignatureScheme::Ecdsa(DigestType::Sha384) => Algorithm::ECDSASignatureDigestX962SHA384,
                SignatureScheme::Ecdsa(DigestType::Sha512) => Algorithm::ECDSASignatureDigestX962SHA512,
                other => anyhow::bail!("The keychain does not sign with {other:?}"),
            };

            let signature = self
                .key
                .create_signature(algorithm, &scheme.prepare(data)?)
                .map_err(|e| anyhow!("SecKeyCreateSignature failed: {}", e))?;
            Ok(signature.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        bn::{BigNum, MsbOption},
        rsa::Rsa,
        x509::{
            X509NameBuilder,
            extension::{BasicConstraints, SubjectAlternativeName},
        },
    };

    use super::*;

    const GATEWAY_NAME: &str = "gw.example.com";
    const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// A certificate signed by `issuer`, or self-signed without one. A CA when `ca`, otherwise a gateway
    /// certificate valid for [`GATEWAY_NAME`] and [`GATEWAY_IP`].
    fn certificate(cn: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>, ca: bool) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder
            .set_issuer_name(issuer.map_or(&name, |(cert, _)| cert.subject_name()))
            .unwrap();
        builder.set_pubkey(key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();

        let mut constraints = BasicConstraints::new();
        if ca {
            constraints.critical().ca();
        } else {
            let san = SubjectAlternativeName::new()
                .dns(GATEWAY_NAME)
                .ip(&GATEWAY_IP.to_string())
                .build(&builder.x509v3_context(issuer.map(|(cert, _)| cert.as_ref()), None))
                .unwrap();
            builder.append_extension(san).unwrap();
        }
        builder.append_extension(constraints.build().unwrap()).unwrap();

        builder
            .sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha256())
            .unwrap();
        builder.build()
    }

    fn rsa_key() -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
    }

    /// An internal CA and the gateway certificate it issued, both DER-encoded.
    fn internal_ca() -> (Bytes, Bytes) {
        let ca_key = rsa_key();
        let ca = certificate("Internal CA", &ca_key, None, true);
        let gateway = certificate("gateway", &rsa_key(), Some((&ca, &ca_key)), false);

        (ca.to_der().unwrap().into(), gateway.to_der().unwrap().into())
    }

    fn fingerprint(cert: &Bytes) -> String {
        let cert_list = CertList::from_ipsec(&[cert]).unwrap();
        key_to_english(cert_list.fingerprint()[0..16].try_into().unwrap()).join(" ")
    }

    #[tokio::test]
    async fn test_no_validation_accepts_anything() {
        validate_peer_certificates(&[], &IkeCertificateValidation::None, None, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_fingerprint_validation() {
        let (ca, gateway) = internal_ca();

        // the server name plays no part
        let trusted = IkeCertificateValidation::Fingerprints(vec![fingerprint(&gateway)]);
        validate_peer_certificates(
            &[gateway.clone(), ca.clone()],
            &trusted,
            Some("other.example.com"),
            None,
        )
        .await
        .unwrap();

        // the gateway certificate must come first, as the one AUTH is verified with
        let (_, impostor) = internal_ca();
        assert!(
            validate_peer_certificates(&[impostor, gateway.clone()], &trusted, None, None)
                .await
                .is_err()
        );

        let ca_only = IkeCertificateValidation::Fingerprints(vec![fingerprint(&ca)]);
        assert!(
            validate_peer_certificates(&[gateway.clone(), ca], &ca_only, None, None)
                .await
                .is_err()
        );

        let empty = IkeCertificateValidation::Fingerprints(Vec::new());
        assert!(
            validate_peer_certificates(std::slice::from_ref(&gateway), &empty, None, None)
                .await
                .is_err()
        );

        assert!(validate_peer_certificates(&[], &trusted, None, None).await.is_err());
    }

    #[tokio::test]
    async fn test_trusted_anchor_validation() {
        let (ca, gateway) = internal_ca();
        let trusted = IkeCertificateValidation::TrustedIssuers(vec![ca.clone()]);

        let single = std::slice::from_ref(&gateway);
        let chain = [gateway.clone(), ca];

        validate_peer_certificates(single, &trusted, Some(GATEWAY_NAME), None)
            .await
            .unwrap();
        validate_peer_certificates(&chain, &trusted, Some(GATEWAY_NAME), Some(GATEWAY_IP))
            .await
            .unwrap();
        validate_peer_certificates(single, &trusted, None, Some(GATEWAY_IP))
            .await
            .unwrap();

        // either one matching is enough
        validate_peer_certificates(single, &trusted, Some("other.example.com"), Some(GATEWAY_IP))
            .await
            .unwrap();
        validate_peer_certificates(single, &trusted, Some(GATEWAY_NAME), Some(Ipv4Addr::new(192, 0, 2, 2)))
            .await
            .unwrap();

        let err = validate_peer_certificates(single, &trusted, Some("other.example.com"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("other.example.com"), "{err}");

        assert!(
            validate_peer_certificates(single, &trusted, None, Some(Ipv4Addr::new(192, 0, 2, 2)))
                .await
                .is_err()
        );

        let err = validate_peer_certificates(single, &trusted, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs the server name or IP address"), "{err}");

        let other = IkeCertificateValidation::TrustedIssuers(vec![internal_ca().0]);
        assert!(
            validate_peer_certificates(single, &other, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );

        let system_only = IkeCertificateValidation::TrustedIssuers(Vec::new());
        assert!(
            validate_peer_certificates(single, &system_only, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );

        assert!(
            validate_peer_certificates(&[], &trusted, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_trusted_anchor_validation_with_intermediate() {
        let root_key = rsa_key();
        let root = certificate("Root CA", &root_key, None, true);
        let intermediate_key = rsa_key();
        let intermediate = certificate("Intermediate CA", &intermediate_key, Some((&root, &root_key)), true);
        let gateway = certificate("gateway", &rsa_key(), Some((&intermediate, &intermediate_key)), false);

        let root = Bytes::from(root.to_der().unwrap());
        let intermediate = Bytes::from(intermediate.to_der().unwrap());
        let gateway = Bytes::from(gateway.to_der().unwrap());

        let trusted = IkeCertificateValidation::TrustedIssuers(vec![root]);
        validate_peer_certificates(
            &[gateway.clone(), intermediate.clone()],
            &trusted,
            Some(GATEWAY_NAME),
            None,
        )
        .await
        .unwrap();

        // the intermediate is not a root, and without it the chain is incomplete
        assert!(
            validate_peer_certificates(std::slice::from_ref(&gateway), &trusted, Some(GATEWAY_NAME), None)
                .await
                .is_err()
        );

        let intermediate_only = IkeCertificateValidation::TrustedIssuers(vec![intermediate]);
        validate_peer_certificates(&[gateway], &intermediate_only, Some(GATEWAY_NAME), None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_trusted_anchor_validation_rejects_invalid_root() {
        let (ca, gateway) = internal_ca();
        let trusted = IkeCertificateValidation::TrustedIssuers(vec![ca, Bytes::from_static(b"not a certificate")]);

        let err = validate_peer_certificates(&[gateway], &trusted, Some(GATEWAY_NAME), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid trusted root certificate"), "{err}");
    }
}
