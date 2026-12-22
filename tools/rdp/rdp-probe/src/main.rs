//! Prototype: whether IronRDP gets through NLA (CredSSP) on a real server.
//!
//! Usage: `RDP_PASSWORD=... rdp-probe --host dc01 -u user -d DOMAIN -o /tmp/dc01.png` Without the
//! `RDP_PASSWORD` variable the password is taken from a hidden prompt. The password is not printed
//! anywhere. TLS certificate validation is turned off here, because this is only a probe; the
//! application must ask about trusting the certificate.

use std::io::Write as _;
use std::net::{TcpStream, ToSocketAddrs as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use clap::Parser;
use ironrdp_connector::credssp::KerberosConfig;
use ironrdp_connector::{BitmapConfig, ConnectionResult, Credentials};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp_pdu::rdp::capability_sets::{
    BitmapCodecs, MajorPlatformType, RailSupportLevel, client_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput};
use sspi::network_client::reqwest_network_client::ReqwestNetworkClient;
use tokio_rustls::rustls;

#[derive(Parser)]
#[command(about = "NLA probe for IronRDP")]
struct Cli {
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 3389)]
    port: u16,
    #[arg(short, long)]
    user: String,
    #[arg(short, long)]
    domain: Option<String>,
    /// Output PNG file with the first frame.
    #[arg(short, long, default_value = "probe.png")]
    output: PathBuf,
    /// Requested desktop width.
    #[arg(long, default_value_t = 1280)]
    width: u16,
    /// Requested desktop height.
    #[arg(long, default_value_t = 800)]
    height: u16,
    /// Enables Kerberos (requires the full host name, e.g. dc01.example.local).
    #[arg(long)]
    kerberos: bool,
    /// KDC address (tcp://host:88) or a KKDCP proxy (https://...); detected by sspi by default.
    #[arg(long)]
    kdc: Option<String>,
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

#[expect(
    deprecated,
    reason = "`enable_audio_playback` has to be given anyway, and says all we need"
)]
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let password = match std::env::var("RDP_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => rpassword::prompt_password(format!("Password for {}: ", cli.user))?,
    };

    let started = Instant::now();
    let config = ironrdp_connector::Config {
        credentials: Credentials::UsernamePassword {
            username: cli.user.clone(),
            password,
        },
        domain: cli.domain.clone(),
        enable_tls: false,
        enable_credssp: true,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        // Fields added in ironrdp-connector 0.12 with the values that 0.10 sent hard-coded: one
        // monitor without a physical description, a LAN link, an ordinary desktop (no RemoteApp),
        // no microphone and no EGFX graphics pipeline (we do not register its channel).
        monitor_layout: None,
        monitor_extended_layout: None,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        connection_type: ConnectionType::Lan,
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        enable_audio_capture: false,
        support_dyn_vc_gfx_protocol: false,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: ironrdp_connector::DesktopSize {
            width: cli.width,
            height: cli.height,
        },
        // `ironrdp-connector` 0.10 with `bitmap: None` announced surface commands with the RemoteFX
        // codec and frame acknowledgment anyway; since 0.12 the absence of this configuration means
        // ordinary bitmaps only. We give it explicitly, so that the server sends the image the same
        // way as before.
        bitmap: Some(BitmapConfig {
            lossy_compression: false,
            color_depth: 32,
            drawing_orders: false,
            codecs: client_codecs_capabilities(&[]).unwrap_or_else(|_| BitmapCodecs(Vec::new())),
        }),
        client_build: 0,
        client_name: "keja-probe".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        platform: MajorPlatformType::UNIX,
        enable_server_pointer: false,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        audio_playback_mode: None,
        rdp_version: RdpVersion::V5_PLUS,
        dynamic_time_zone: None,
        redirect_multiple_audio_devices: false,
        compression_type: None,
        pointer_software_rendering: true,
        multitransport_flags: None,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
    };

    let kerberos = if cli.kerberos {
        let client_name = hostname();
        Some(
            KerberosConfig::new_with_kdc_url(cli.kdc.clone(), client_name)
                .context("Kerberos configuration")?,
        )
    } else {
        None
    };

    let (result, mut framed) =
        connect(config, &cli.host, cli.port, kerberos).context("connection and NLA")?;
    println!(
        "NLA OK ({}) after {} ms; desktop {}x{}",
        if cli.kerberos {
            "Kerberos, or NTLM if the server chose it"
        } else {
            "NTLM"
        },
        started.elapsed().as_millis(),
        result.desktop_size.width,
        result.desktop_size.height
    );

    let mut image = DecodedImage::new(
        PixelFormat::RgbA32,
        result.desktop_size.width,
        result.desktop_size.height,
    );
    let frames = read_first_frame(result, &mut framed, &mut image).context("receiving a frame")?;
    println!("Graphics updates received: {frames}");
    save_png(&cli.output, &image)?;
    println!(
        "Saved {} ({}x{})",
        cli.output.display(),
        image.width(),
        image.height()
    );
    Ok(())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "keja".to_owned())
}

fn connect(
    config: ironrdp_connector::Config,
    host: &str,
    port: u16,
    kerberos: Option<KerberosConfig>,
) -> anyhow::Result<(ConnectionResult, ironrdp_blocking::Framed<Tls>)> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .context("host address not found")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).context("TCP")?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    let client_addr = tcp.local_addr()?;
    let mut framed = ironrdp_blocking::Framed::new(tcp);
    let mut connector = ironrdp_connector::ClientConnector::new(config, client_addr);
    let should_upgrade =
        ironrdp_blocking::connect_begin(&mut framed, &mut connector).context("initial phase")?;

    let (tls, server_public_key) =
        tls_upgrade(framed.into_inner_no_leftover(), host).context("TLS")?;
    let upgraded = ironrdp_blocking::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_blocking::Framed::new(tls);
    let mut network = ReqwestNetworkClient;
    let result = ironrdp_blocking::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut network,
        host.to_owned().into(),
        server_public_key,
        kerberos,
    )
    .context("CredSSP / finalization")?
    // The probe does not follow a redirection to another server.
    .into_connected()
    .context("redirection")?;
    Ok((result, framed))
}

fn tls_upgrade(stream: TcpStream, host: &str) -> anyhow::Result<(Tls, Vec<u8>)> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let verifier = PinnedCert {
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions are supported by the provider")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    // CredSSP does not support TLS session resumption.
    config.resumption = rustls::client::Resumption::disabled();
    let client = rustls::ClientConnection::new(Arc::new(config), host.to_owned().try_into()?)?;
    let mut tls = rustls::StreamOwned::new(client, stream);
    tls.flush()?;
    let cert = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .context("no server certificate")?;
    let key = public_key_of(cert)?;
    Ok((tls, key))
}

fn public_key_of(cert: &[u8]) -> anyhow::Result<Vec<u8>> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(cert)?;
    Ok(cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .context("the public key is not byte-aligned")?
        .to_owned())
}

/// Reads PDUs until the first graphics update, then a little longer, to collect a full frame.
fn read_first_frame(
    result: ConnectionResult,
    framed: &mut ironrdp_blocking::Framed<Tls>,
    image: &mut DecodedImage,
) -> anyhow::Result<usize> {
    let mut stage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut updates = 0usize;
    let mut quiet_after_first = 0;
    while Instant::now() < deadline {
        let (action, payload) = match framed.read_pdu() {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if updates > 0 {
                    break;
                }
                quiet_after_first += 1;
                if quiet_after_first > 2 {
                    bail!("the server sent no graphics in 15 s");
                }
                continue;
            }
            Err(e) => return Err(anyhow::Error::new(e).context("reading a frame")),
        };
        let received_at = framed.last_read_at();
        for out in stage.process(image, action, &payload, received_at)? {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => framed.write_all(&frame)?,
                ActiveStageOutput::GraphicsUpdate(_) => updates += 1,
                ActiveStageOutput::Terminate(reason) => {
                    bail!("the server ended the session: {reason:?}")
                }
                _ => {}
            }
        }
    }
    if updates == 0 {
        bail!("no graphics updates");
    }
    Ok(updates)
}

fn save_png(path: &std::path::Path, image: &DecodedImage) -> anyhow::Result<()> {
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut enc = png::Encoder::new(file, u32::from(image.width()), u32::from(image.height()));
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(image.data())?;
    Ok(())
}

/// As in the RDP process the signature of the TLS handshake is checked (the peer must have the
/// certificate's private key), but the certificate itself is not judged or shown: this is only a
/// probe.
#[derive(Debug)]
struct PinnedCert {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
