//! Logins to a strongSwan gateway, each followed by traffic through the tunnel. `tests/strongswan/run.sh` starts
//! the gateway and runs these; its connections are in `tests/strongswan/swanctl.conf`.

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use isakmp::{
    ErrorKind,
    crypto::GroupType,
    esp::{EspCodec, EspEncapType},
    ikev2::{
        config::Ikev2Config,
        model::{ConfigurationAttributeType, DhGroup, EapType},
        payload::{IdentificationPayload, TrafficSelector},
        service::{AuthResult, Ikev2AuthRequest, Ikev2Service, Ikev2Step, PeerRequest},
        session::Ikev2Session,
    },
    model::{Identity, IkeCertificateValidation},
    session::{IsakmpSession, SessionType},
    transport::{EspHandler, UdpTransport},
};
use pnet_packet::{
    MutablePacket, Packet,
    icmp::{IcmpPacket, IcmpTypes, checksum as icmp_checksum, echo_request::MutableEchoRequestPacket},
    ip::IpNextHeaderProtocols,
    ipv4::{Ipv4Packet, MutableIpv4Packet, checksum as ipv4_checksum},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc::{UnboundedReceiver, unbounded_channel},
};

/// The host behind the gateway.
const INNER_HOST: Ipv4Addr = Ipv4Addr::new(10, 98, 0, 1);

fn gateway_address() -> Ipv4Addr {
    std::env::var("STRONGSWAN_ADDRESS")
        .expect("run this with tests/strongswan/run.sh")
        .parse()
        .unwrap()
}

fn certificate_file(name: &str) -> Vec<u8> {
    let directory = std::env::var("STRONGSWAN_CERTS").expect("run this with tests/strongswan/run.sh");
    std::fs::read(PathBuf::from(directory).join(name)).unwrap()
}

fn pre_shared_key(key: &str) -> Identity {
    Identity::PreSharedKey {
        key: key.as_bytes().to_vec().into(),
    }
}

/// ESP goes over the IKE socket here, and there is no NAT on the way to the container.
fn config(id: &str) -> Ikev2Config {
    Ikev2Config {
        id_i: Some(IdentificationPayload::email(id)),
        id_r: Some(IdentificationPayload::fqdn("gw.example.com")),
        ts_r: vec![TrafficSelector::ipv4_range(
            Ipv4Addr::new(10, 98, 0, 0),
            Ipv4Addr::new(10, 98, 0, 255),
        )],
        force_udp_encapsulation: true,
        // the gateway does not have the first, so that every login goes through INVALID_KE_PAYLOAD
        dh_groups: vec![DhGroup::Ecp521, DhGroup::Ecp256],
        ..Ikev2Config::default()
    }
}

fn auth_request() -> Ikev2AuthRequest {
    let roots = vec![certificate_file("ca.der").into()];
    Ikev2AuthRequest {
        server_name: Some("gw.example.com".to_owned()),
        ..Ikev2AuthRequest::new(IkeCertificateValidation::TrustedIssuers(roots))
    }
}

struct Client {
    service: Ikev2Service,
    session: Ikev2Session,
    socket: Arc<UdpSocket>,
    esp: UnboundedReceiver<Bytes>,
}

impl Client {
    /// Runs IKE_SA_INIT.
    async fn connect(identity: Identity, config: Ikev2Config) -> Self {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        socket.connect((gateway_address(), 4500)).await.unwrap();
        let (SocketAddr::V4(local), SocketAddr::V4(gateway)) =
            (socket.local_addr().unwrap(), socket.peer_addr().unwrap())
        else {
            panic!("not IPv4")
        };

        let (sender, esp) = unbounded_channel();
        let handler: EspHandler = Box::new(move |data| {
            let _ = sender.send(data);
        });

        let session = Ikev2Session::new(identity, SessionType::Initiator).unwrap();
        let transport = UdpTransport::with_esp_handler(socket.clone(), session.new_codec(), Some(handler));
        let force = config.force_udp_encapsulation;
        let mut service = Ikev2Service::new(Box::new(transport), session.clone(), config).unwrap();

        let local = SocketAddrV4::new(*local.ip(), local.port());
        let result = service.init_ike_sa(local, gateway).await.unwrap();
        assert!(!result.local_nat && !result.remote_nat, "{result:?}");
        assert_eq!(result.udp_encapsulation, force);

        Self {
            service,
            session,
            socket,
            esp,
        }
    }

    /// Runs an IKE_AUTH that needs no answers.
    async fn login(&mut self) -> AuthResult {
        match self.service.authenticate(auth_request()).await.unwrap() {
            Ikev2Step::Done(result) => *result,
            step => panic!("expected the login to finish, got {step:?}"),
        }
    }

    /// Pings the host behind the gateway through the current child SA.
    async fn ping(&mut self, source: Ipv4Addr) -> bool {
        let codec = |spi, params| {
            let mut codec = EspCodec::new(source, gateway_address(), EspEncapType::None);
            codec.set_params(spi, params);
            codec
        };
        let (esp_in, esp_out) = (self.session.esp_in(), self.session.esp_out());
        let (inbound, outbound) = (codec(esp_in.spi, esp_in), codec(esp_out.spi, esp_out));

        // the gateway may have yet to install an SA it has just agreed to
        for _ in 0..3 {
            let packet = outbound.encode(&echo_request(source)).unwrap();
            self.socket.send(&packet).await.unwrap();

            while let Ok(Some(data)) = tokio::time::timeout(Duration::from_millis(500), self.esp.recv()).await {
                let Ok(packet) = inbound.decode(&data) else { continue };
                let ip = Ipv4Packet::new(&packet).unwrap();
                let icmp = IcmpPacket::new(ip.payload()).unwrap();
                if icmp.get_icmp_type() == IcmpTypes::EchoReply {
                    assert_eq!((ip.get_source(), ip.get_destination()), (INNER_HOST, source));
                    return true;
                }
            }
        }

        false
    }

    /// Pings, rekeys the child SA and then the IKE SA, pinging in between, and closes the IKE SA.
    async fn exercise(mut self, source: Ipv4Addr) {
        assert!(self.ping(source).await, "no echo through the first child SA");

        let before = (self.session.esp_in(), self.session.esp_out());
        self.service.rekey_child_sa().await.unwrap();
        let after = (self.session.esp_in(), self.session.esp_out());
        assert_ne!(before.0.spi, after.0.spi);
        assert_ne!(before.1.spi, after.1.spi);
        assert_ne!(before.1.sk_e, after.1.sk_e);

        assert!(self.ping(source).await, "no echo through the rekeyed child SA");

        self.service.check_liveness().await.unwrap();
        let before = (self.session.initiator_spi(), self.session.responder_spi());
        self.service.rekey_ike_sa().await.unwrap();
        assert_ne!(self.session.initiator_spi(), before.0);
        assert_ne!(self.session.responder_spi(), before.1);
        assert!(!self.session.is_previous_sa(before.0, before.1));

        // a child SA from the new IKE SA's keys
        self.service.check_liveness().await.unwrap();
        self.service.rekey_child_sa().await.unwrap();
        assert!(self.ping(source).await, "no echo after the IKE SA rekey");

        self.service.delete_ike_sa().await.unwrap();
    }
}

fn echo_request(source: Ipv4Addr) -> Vec<u8> {
    const PAYLOAD: &[u8] = b"isakmp interop";
    let len = Ipv4Packet::minimum_packet_size() + MutableEchoRequestPacket::minimum_packet_size() + PAYLOAD.len();

    let mut buffer = vec![0u8; len];
    let mut ip = MutableIpv4Packet::new(&mut buffer).unwrap();
    ip.set_version(4);
    ip.set_header_length(5);
    ip.set_total_length(len as u16);
    ip.set_ttl(64);
    ip.set_next_level_protocol(IpNextHeaderProtocols::Icmp);
    ip.set_source(source);
    ip.set_destination(INNER_HOST);

    let mut echo = MutableEchoRequestPacket::new(ip.payload_mut()).unwrap();
    echo.set_icmp_type(IcmpTypes::EchoRequest);
    echo.set_identifier(1);
    echo.set_payload(PAYLOAD);
    let checksum = icmp_checksum(&IcmpPacket::new(echo.packet()).unwrap());
    echo.set_checksum(checksum);

    let checksum = ipv4_checksum(&ip.to_immutable());
    ip.set_checksum(checksum);
    buffer
}

fn assigned_address(result: &AuthResult) -> Ipv4Addr {
    let office_mode = result.office_mode.as_ref().expect("no address assigned");
    assert_eq!(office_mode.ip_address.octets()[..3], [10, 99, 0]);
    assert_eq!(office_mode.dns, [INNER_HOST]);
    office_mode.ip_address
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_pre_shared_key() {
    let mut client = Client::connect(pre_shared_key("a shared key"), config("psk@example.com")).await;
    let result = client.login().await;
    assert!(client.session.esp_in().cipher.is_aead());
    client.exercise(assigned_address(&result)).await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_pre_shared_key_with_cbc() {
    let mut client = Client::connect(pre_shared_key("a shared key"), config("psk-cbc@example.com")).await;
    let result = client.login().await;
    assert!(!client.session.esp_in().cipher.is_aead());
    client.exercise(assigned_address(&result)).await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_wrong_pre_shared_key_is_refused() {
    let mut client = Client::connect(pre_shared_key("another key"), config("psk@example.com")).await;
    let err = client.service.authenticate(auth_request()).await.unwrap_err();
    assert!(err.to_string().contains("AuthenticationFailed"), "{err}");
    assert_eq!(err.kind(), ErrorKind::Authentication);
}

/// Our own addresses on both ends of the tunnel, with nothing for the gateway to assign.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_login_without_an_assigned_address() {
    let config = Ikev2Config {
        config_request: Vec::new(),
        ..config("psk-static@example.com")
    };
    let mut client = Client::connect(pre_shared_key("a shared key"), config).await;
    let result = client.login().await;

    assert!(result.office_mode.is_none());
    // narrowed from all of IPv4
    assert_eq!(
        result.ts_i,
        [TrafficSelector::ipv4_range(
            Ipv4Addr::new(10, 97, 0, 0),
            Ipv4Addr::new(10, 97, 0, 255)
        )]
    );
    client.exercise(Ipv4Addr::new(10, 97, 0, 7)).await;
}

/// Logs in with the client certificate of a kind of key, to a gateway with one of the same kind.
async fn certificate_login(kind: &str, change: impl FnOnce(&mut Ikev2Config)) {
    let identity = Identity::Pkcs8 {
        data: certificate_file(&format!("identity-{kind}.pem")),
        hybrid_auth: false,
    };
    let mut config = config(&format!("{kind}@example.com"));
    change(&mut config);
    let mut client = Client::connect(identity, config).await;
    let result = client.login().await;
    client.exercise(assigned_address(&result)).await;
}

/// RSASSA-PSS both ways, the only signature the connection allows.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_rsa_certificate() {
    certificate_login("rsa", |_| {}).await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_rsa_signature_the_gateway_does_not_allow() {
    let identity = Identity::Pkcs8 {
        data: certificate_file("identity-rsa.pem"),
        hybrid_auth: false,
    };
    let config = Ikev2Config {
        rsa_pss: false,
        ..config("rsa@example.com")
    };
    let mut client = Client::connect(identity, config).await;
    let err = client.service.authenticate(auth_request()).await.unwrap_err();
    assert!(err.to_string().contains("AuthenticationFailed"), "{err}");
    assert_eq!(err.kind(), ErrorKind::Authentication);
}

/// AUTH method 14 with RSASSA-PKCS1-v1_5, and method 1.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_rsa_certificate_without_pss() {
    let id = |config: &mut Ikev2Config| config.id_i = Some(IdentificationPayload::email("rsa-pkcs1@example.com"));
    certificate_login("rsa", |config| {
        id(config);
        config.rsa_pss = false;
    })
    .await;
    certificate_login("rsa", |config| {
        id(config);
        config.signature_hashes.clear();
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_ecdsa_certificate() {
    certificate_login("ecdsa", |_| {}).await;
}

/// AUTH method 10, for a gateway without RFC 7427.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_ecdsa_certificate_without_signature_hashes() {
    certificate_login("ecdsa", |config| config.signature_hashes.clear()).await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_ed25519_certificate() {
    certificate_login("ed25519", |_| {}).await;
}

/// Runs EAP-MSCHAPv2 up to the password, after an EAP-Identity that the service answers by itself.
async fn mschapv2_challenge() -> Client {
    let mut client = Client::connect(Identity::None, config("mschapv2@example.com")).await;
    let request = Ikev2AuthRequest {
        username: "user".to_owned(),
        ..auth_request()
    };

    let step = client.service.authenticate(request).await.unwrap();
    let Ikev2Step::NeedsChallenge(prompt) = step else {
        panic!("expected a challenge, got {step:?}")
    };
    assert_eq!(prompt.eap_type(), Some(EapType::MsChapV2));
    client
}

/// The gateway accepts nothing but an AUTH keyed by the MSK here, and so do we.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_eap_mschapv2() {
    let mut client = mschapv2_challenge().await;
    let step = client
        .service
        .answer_challenge(Bytes::from("mschapv2 pässword"))
        .await
        .unwrap();
    let Ikev2Step::Done(result) = step else {
        panic!("expected the login to finish, got {step:?}")
    };
    client.exercise(assigned_address(&result)).await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_wrong_eap_mschapv2_password_is_refused() {
    let mut client = mschapv2_challenge().await;
    let err = client.service.answer_challenge(Bytes::from("wrong")).await.unwrap_err();
    assert!(err.to_string().contains("wrong user name or password"), "{err}");
    assert_eq!(err.kind(), ErrorKind::Authentication);
}

/// Held while the gateway checks a password with PAM: now and then it refuses the right one if another login has it
/// check a wrong one at the same time.
static PAM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_eap_gtc() {
    let mut client = Client::connect(Identity::None, config("gtc@example.com")).await;

    let step = client.service.authenticate(auth_request()).await.unwrap();
    let Ikev2Step::NeedsChallenge(prompt) = step else {
        panic!("expected a challenge, got {step:?}")
    };
    assert_eq!(prompt.eap_type(), Some(EapType::GenericTokenCard));

    let pam = PAM.lock().await;
    let step = client
        .service
        .answer_challenge(Bytes::from_static(b"gtc password"))
        .await
        .unwrap();
    drop(pam);
    let Ikev2Step::Done(result) = step else {
        panic!("expected the login to finish, got {step:?}")
    };
    client.exercise(assigned_address(&result)).await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_wrong_eap_gtc_password_is_refused() {
    let mut client = Client::connect(Identity::None, config("gtc@example.com")).await;
    client.service.authenticate(auth_request()).await.unwrap();
    let _pam = PAM.lock().await;
    let err = client
        .service
        .answer_challenge(Bytes::from_static(b"wrong"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("EAP authentication failed"), "{err}");
}

/// The gateway rekeys the child SA a few seconds in, and then deletes the old one.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_gateway_rekeys_the_child_sa() {
    gateway_child_rekey("psk-rekey@example.com").await;
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_gateway_rekeys_the_child_sa_with_forward_secrecy() {
    gateway_child_rekey("psk-rekey-pfs@example.com").await;
}

async fn gateway_child_rekey(id: &str) {
    let mut client = Client::connect(pre_shared_key("a shared key"), config(id)).await;
    let source = assigned_address(&client.login().await);
    assert!(client.ping(source).await);

    let before = client.session.esp_in().spi;
    let mut outcomes = Vec::new();
    while outcomes.len() < 2 {
        let request = client
            .service
            .poll_request(Duration::from_secs(10))
            .await
            .unwrap()
            .expect("the gateway did not rekey");
        outcomes.push(client.service.handle_request(&request).await.unwrap());
    }

    // the Delete is of the SA just replaced, so the tunnel lives on
    assert_eq!(outcomes, [PeerRequest::ChildSaRekeyed, PeerRequest::Other]);
    assert_ne!(client.session.esp_in().spi, before);
    assert!(client.ping(source).await, "no echo through the rekeyed child SA");
    client.service.delete_ike_sa().await.unwrap();
}

/// X25519 for the IKE SA, and child SAs that take it and a group the client does not guess.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_perfect_forward_secrecy() {
    for id in ["psk-x25519@example.com", "psk-ecp384@example.com"] {
        let config = Ikev2Config {
            // the gateway has to take part
            pfs_groups: vec![DhGroup::Curve25519, DhGroup::Ecp384],
            dh_groups: vec![DhGroup::Curve25519],
            ..config(id)
        };
        let mut client = Client::connect(pre_shared_key("a shared key"), config).await;
        let result = client.login().await;
        assert_eq!(client.session.dh_group(), GroupType::X25519);
        client.exercise(assigned_address(&result)).await;
    }
}

#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_gateway_without_forward_secrecy_is_refused() {
    let config = Ikev2Config {
        pfs_groups: vec![DhGroup::Curve25519],
        ..config("psk@example.com")
    };
    let mut client = Client::connect(pre_shared_key("a shared key"), config).await;
    client.login().await;
    let err = client.service.rekey_child_sa().await.unwrap_err();
    assert!(err.to_string().contains("NoProposalChosen"), "{err}");
    assert_eq!(err.kind(), ErrorKind::NoProposal);
}

/// The gateway replaces the IKE SA, and the tunnel goes on with keys from the new one.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_gateway_rekeys_the_ike_sa() {
    let mut client = Client::connect(pre_shared_key("a shared key"), config("psk-rekey-ike@example.com")).await;
    let source = assigned_address(&client.login().await);

    let before = client.session.initiator_spi();
    let mut outcomes = Vec::new();
    while outcomes.len() < 2 {
        let request = client
            .service
            .poll_request(Duration::from_secs(10))
            .await
            .unwrap()
            .expect("the gateway did not rekey");
        outcomes.push(client.service.handle_request(&request).await.unwrap());
    }

    // the Delete is of the SA just replaced
    assert_eq!(outcomes, [PeerRequest::IkeSaRekeyed, PeerRequest::Other]);
    assert_ne!(client.session.initiator_spi(), before);
    client.service.check_liveness().await.unwrap();
    assert!(client.ping(source).await);
    client.service.rekey_child_sa().await.unwrap();
    assert!(
        client.ping(source).await,
        "no echo through a child SA of the new IKE SA"
    );
    client.service.delete_ike_sa().await.unwrap();
}

/// Without an expected identity, the gateway's has to be in its certificate.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_gateway_identity_is_checked() {
    for (id, id_r, accepted) in [
        ("gtc@example.com", None, true),
        ("wrong-id@example.com", None, false),
        ("wrong-id@example.com", Some("other.example.com"), true),
    ] {
        let config = Ikev2Config {
            id_r: id_r.map(IdentificationPayload::fqdn),
            ..config(id)
        };
        let mut client = Client::connect(Identity::None, config).await;
        let result = client.service.authenticate(auth_request()).await;
        match result {
            Ok(_) => assert!(accepted, "{id} {id_r:?}"),
            Err(e) => {
                assert!(!accepted, "{id} {id_r:?}: {e:#}");
                assert!(e.to_string().contains("not in its certificate"), "{e}");
            }
        }
    }
}

/// Why `force_udp_encapsulation` exists: with no NAT, strongSwan does not send ESP to the IKE socket.
#[tokio::test]
#[ignore = "needs a gateway, see tests/strongswan/run.sh"]
async fn test_esp_is_not_in_udp_without_a_nat() {
    let config = Ikev2Config {
        force_udp_encapsulation: false,
        config_request: vec![ConfigurationAttributeType::InternalIp4Address],
        ..config("psk@example.com")
    };
    let mut client = Client::connect(pre_shared_key("a shared key"), config).await;
    let source = client.login().await.office_mode.unwrap().ip_address;
    assert!(!client.ping(source).await);
    client.service.delete_ike_sa().await.unwrap();
}
