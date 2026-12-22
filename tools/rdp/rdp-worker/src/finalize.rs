//! Finishing an RDP connection after TLS: CredSSP and the rest of the `ClientConnector` sequence.
//!
//! It replaces `ironrdp_blocking::connect_finalize` (ironrdp-blocking 0.14, MIT OR Apache-2.0; the
//! CredSSP part is carried over unchanged) with two differences. The caller chooses the way of
//! signing in, because the original always allows NTLM next to Kerberos. And a frame that could not
//! be processed is described in the log, with the number of auto-detect requests handled before it:
//! servers with licensing send them on the MCS message channel in every phase. Up to 0.12 the
//! library ended the connection on such a request ("decode during ... LicenseExchangeState::...",
//! "MultitransportRequestPdu ... received 10 bytes, expected 28 bytes"); since 0.13 it answers it by
//! itself, which the tests below check.

use std::io::{Read, Write};

use ironrdp_blocking::{Framed, Upgraded};
use ironrdp_connector::credssp::{CredsspAuth, CredsspProcessGenerator, CredsspSequence};
use ironrdp_connector::sspi::credssp::ClientState;
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::sspi::network_client::NetworkClient;
use ironrdp_connector::{
    ClientConnector, ClientConnectorState, ConnectionResult, ConnectorError, ConnectorErrorKind,
    ConnectorResult, Sequence as _, ServerName, custom_err, general_err,
};
use ironrdp_core::{WriteBuf, decode};
use ironrdp_pdu::mcs::McsMessage;
use ironrdp_pdu::x224::X224;

/// Most message channel PDUs (auto-detection) answered while connecting. A real server sends a few
/// round-trip measurements; the limit only stops a server that never moves to the next phase.
const MAX_SIDE_PDUS: u32 = 1024;

pub(crate) fn connect_finalize<S>(
    _: Upgraded,
    mut connector: ClientConnector,
    framed: &mut Framed<S>,
    network_client: &mut impl NetworkClient,
    server_name: ServerName,
    server_public_key: Vec<u8>,
    auth: CredsspAuth,
) -> ConnectorResult<ConnectionResult>
where
    S: Read + Write,
{
    let mut buf = WriteBuf::new();
    if connector.should_perform_credssp() {
        perform_credssp_step(
            &mut connector,
            framed,
            network_client,
            &mut buf,
            server_name,
            server_public_key,
            auth,
        )?;
    }
    let mut side_pdus = 0u32;
    loop {
        buf.clear();
        // We do not set up the UDP transport: the server's request is refused, and the connection
        // stays on TCP (`ironrdp_blocking::connect_finalize` does the same).
        if connector.should_perform_multitransport() {
            let written = connector.skip_multitransport(&mut buf)?;
            if let Some(len) = written.size() {
                framed
                    .write_all(&buf[..len])
                    .map_err(|e| custom_err!("write all", e))?;
            }
            continue;
        }
        let written = if let Some(hint) = connector.next_pdu_hint() {
            let pdu = framed
                .read_by_hint(hint)
                .map_err(|e| custom_err!("read frame by hint", e))?;
            if on_message_channel(&connector, &pdu) {
                side_pdus += 1;
                // Every frame renews the read time limit, so a server that sends only these would
                // keep the connecting going without end.
                if side_pdus > MAX_SIDE_PDUS {
                    return Err(general_err!(
                        "too many message channel PDUs while connecting"
                    ));
                }
            }
            // `step` takes the state on an error, so the frame description is made before it.
            let header = side_phase(&connector).map(|_| describe_frame(&connector, &pdu));
            connector.step(&pdu, framed.last_read_at(), &mut buf).inspect_err(|_| {
                if let Some(header) = &header {
                    crate::log(format!(
                        "connecting: could not process a frame ({header}); message channel PDUs up to now: {side_pdus}"
                    ));
                }
            })?
        } else {
            connector.step_no_input(&mut buf)?
        };
        if let Some(len) = written.size() {
            framed
                .write_all(&buf[..len])
                .map_err(|e| custom_err!("write all", e))?;
        }
        if let Some(outcome) = connector.state.take_outcome() {
            if side_pdus > 0 {
                crate::log(format!(
                    "connecting: handled message channel PDUs outside the auto-detect phase: {side_pdus}"
                ));
            }
            // We do not support redirection to another server (Server Redirection): it ends with an
            // error.
            return outcome.into_connected();
        }
    }
}

/// Phases after the one meant for auto-detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SidePhase {
    /// Licensing: every PDU goes to the license decoder.
    Licensing,
    /// After licensing: a PDU of the message channel must be a UDP transport request.
    Multitransport,
    /// Capability exchange and finalization: every PDU goes to the Share Control decoder.
    Activation,
}

/// Connection phase together with the I/O and user channels. `None` outside the phases from
/// [`SidePhase`].
fn side_phase(connector: &ClientConnector) -> Option<(SidePhase, u16, u16)> {
    match &connector.state {
        ClientConnectorState::LicensingExchange {
            io_channel_id,
            user_channel_id,
            ..
        } => Some((SidePhase::Licensing, *io_channel_id, *user_channel_id)),
        ClientConnectorState::MultitransportBootstrapping {
            io_channel_id,
            user_channel_id,
            ..
        } => Some((SidePhase::Multitransport, *io_channel_id, *user_channel_id)),
        ClientConnectorState::CapabilitiesExchange {
            connection_activation,
            ..
        }
        | ClientConnectorState::ConnectionFinalization {
            connection_activation,
            ..
        } => Some((
            SidePhase::Activation,
            connection_activation.io_channel_id(),
            connection_activation.user_channel_id(),
        )),
        _ => None,
    }
}

/// Whether the frame came on the message channel in one of the phases of [`SidePhase`].
fn on_message_channel(connector: &ClientConnector, pdu: &[u8]) -> bool {
    side_phase(connector).is_some()
        && matches!(
            decode::<X224<McsMessage<'_>>>(pdu),
            Ok(X224(McsMessage::SendDataIndication(data)))
                if Some(data.channel_id) == connector.message_channel_id
        )
}

/// Description of the frame headers for the log: the phase, the MCS channel, the flags of the
/// security header, and in licensing also the license preamble. Without the content, because that
/// may contain license data.
fn describe_frame(connector: &ClientConnector, pdu: &[u8]) -> String {
    let phase = side_phase(connector);
    let channels = match phase {
        Some((_, io_channel_id, _)) => format!(
            "I/O {io_channel_id}, messages {}",
            connector
                .message_channel_id
                .map_or_else(|| "none".to_owned(), |c| c.to_string())
        ),
        None => String::new(),
    };
    let name = match phase {
        Some((SidePhase::Licensing, ..)) => "licensing",
        Some((SidePhase::Multitransport, ..)) => "after licensing",
        Some((SidePhase::Activation, ..)) => "activation",
        None => "other phase",
    };
    match decode::<X224<McsMessage<'_>>>(pdu) {
        Ok(X224(McsMessage::SendDataIndication(data))) => {
            let d = &data.user_data;
            let u16_at = |i: usize| d.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
            let hex16 = |v: Option<u16>| v.map_or_else(|| "?".to_owned(), |v| format!("0x{v:04X}"));
            let hex8 = |v: Option<&u8>| v.map_or_else(|| "?".to_owned(), |v| format!("0x{v:02X}"));
            let mut out = format!(
                "{name}: channel {} ({channels}), data {} B, security flags {}",
                data.channel_id,
                d.len(),
                hex16(u16_at(0)),
            );
            if matches!(phase, Some((SidePhase::Licensing, ..))) {
                out.push_str(&format!(
                    ", type {}, preamble flags {}, size from the preamble {}",
                    hex8(d.get(4)),
                    hex8(d.get(5)),
                    u16_at(6).map_or_else(|| "?".to_owned(), |v| v.to_string()),
                ));
            }
            out
        }
        Ok(X224(McsMessage::DisconnectProviderUltimatum(_))) => {
            format!("{name}: MCS disconnect from the server ({channels})")
        }
        Ok(X224(_)) => format!("{name}: another MCS message ({channels})"),
        Err(e) => format!("{name}: frame {} B, not MCS: {e}", pdu.len()),
    }
}

fn resolve_generator(
    generator: &mut CredsspProcessGenerator<'_>,
    network_client: &mut impl NetworkClient,
) -> ConnectorResult<ClientState> {
    let mut state = generator.start();
    loop {
        match state {
            GeneratorState::Suspended(request) => {
                let response = network_client.send(&request).map_err(|e| {
                    ConnectorError::new("network client send", ConnectorErrorKind::Credssp(e))
                })?;
                state = generator.resume(Ok(response));
            }
            GeneratorState::Completed(client_state) => {
                break client_state
                    .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)));
            }
        }
    }
}

fn perform_credssp_step<S>(
    connector: &mut ClientConnector,
    framed: &mut Framed<S>,
    network_client: &mut impl NetworkClient,
    buf: &mut WriteBuf,
    server_name: ServerName,
    server_public_key: Vec<u8>,
    auth: CredsspAuth,
) -> ConnectorResult<()>
where
    S: Read + Write,
{
    let selected_protocol = match connector.state {
        ClientConnectorState::Credssp {
            selected_protocol, ..
        } => selected_protocol,
        _ => return Err(general_err!("invalid connector state for CredSSP sequence")),
    };
    let (mut sequence, mut ts_request) = CredsspSequence::init(
        connector.config.credentials.clone(),
        connector.config.domain.as_deref(),
        selected_protocol,
        server_name,
        server_public_key,
        auth,
    )?;
    loop {
        let client_state = {
            let mut generator = sequence.process_ts_request(ts_request);
            resolve_generator(&mut generator, network_client)?
        };
        buf.clear();
        let written = sequence.handle_process_result(client_state, buf)?;
        if let Some(len) = written.size() {
            framed
                .write_all(&buf[..len])
                .map_err(|e| custom_err!("write all", e))?;
        }
        let Some(hint) = sequence.next_pdu_hint() else {
            break;
        };
        let pdu = framed
            .read_by_hint(hint)
            .map_err(|e| custom_err!("read frame by hint", e))?;
        match sequence.decode_server_message(&pdu)? {
            Some(next) => ts_request = next,
            None => break,
        }
    }
    connector.mark_credssp_as_done();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_connector::connection_activation::ConnectionActivationSequence;
    use ironrdp_connector::credssp::KerberosConfig;
    use ironrdp_connector::{Config, LicenseCache, State as _, Written};
    use ironrdp_pdu::mcs::SendDataIndication;
    use ironrdp_pdu::rdp::autodetect::{AutoDetectReqPdu, AutoDetectRequest, AutoDetectRspPdu};
    use ironrdp_pdu::rdp::server_license::LicenseInformation;
    use std::borrow::Cow;

    const IO: u16 = 1003;
    const USER: u16 = 1007;
    const MSG: u16 = 1008;

    #[derive(Debug)]
    struct NoCache;

    impl LicenseCache for NoCache {
        fn get_license(&self, _: LicenseInformation) -> ConnectorResult<Option<Vec<u8>>> {
            Ok(None)
        }
        fn store_license(&self, _: LicenseInformation) -> ConnectorResult<()> {
            Ok(())
        }
    }

    fn config() -> Config {
        crate::build_config(&rdp_proto::ConnectParams {
            host: "h".into(),
            port: 3389,
            username: "u".into(),
            domain: None,
            password: String::new(),
            kerberos: false,
            kdc: None,
            width: 800,
            height: 600,
            profile: rdp_proto::LinkProfile::Fast,
            webauthn: false,
            smartcard: rdp_proto::CardRedirect::Off,
            hardware_decoding: true,
            tunnel_port: None,
            audio: false,
            scale: 100,
            window: None,
            modern_tls: false,
        })
    }

    fn connector(state: ClientConnectorState) -> ClientConnector {
        let mut c = ClientConnector::new(config(), "127.0.0.1:1".parse().unwrap());
        c.message_channel_id = Some(MSG);
        c.state = state;
        c
    }

    fn licensing_connector() -> ClientConnector {
        connector(ClientConnectorState::LicensingExchange {
            io_channel_id: IO,
            user_channel_id: USER,
            license_exchange: ironrdp_connector::LicenseExchangeSequence::new(
                IO,
                String::new(),
                None,
                [0; 4],
                std::sync::Arc::new(NoCache),
            ),
        })
    }

    /// The phase after licensing: the library waits for a UDP transport request or Demand Active.
    fn multitransport_connector() -> ClientConnector {
        connector(ClientConnectorState::MultitransportBootstrapping {
            io_channel_id: IO,
            user_channel_id: USER,
            message_channel_id: Some(MSG),
            requests_seen: 0,
        })
    }

    fn rtt_request(sequence_number: u16) -> Vec<u8> {
        ironrdp_core::encode_vec(&AutoDetectReqPdu::new(AutoDetectRequest::rtt_continuous(
            sequence_number,
        )))
        .unwrap()
    }

    /// Checks that `written` is an RTT response with the number `sequence_number` on the message
    /// channel.
    fn assert_rtt_response(buf: &WriteBuf, written: Written, sequence_number: u16) {
        let n = written.size().expect("RTT response");
        let X224(McsMessage::SendDataRequest(rsp)) =
            decode::<X224<McsMessage<'_>>>(&buf[..n]).unwrap()
        else {
            panic!("expected SendDataRequest");
        };
        assert_eq!((rsp.initiator_id, rsp.channel_id), (USER, MSG));
        let rsp = decode::<AutoDetectRspPdu>(&rsp.user_data).unwrap();
        assert_eq!(rsp.response.sequence_number(), sequence_number);
    }

    fn indication(channel_id: u16, user_data: Vec<u8>) -> Vec<u8> {
        let pdu = McsMessage::SendDataIndication(SendDataIndication {
            initiator_id: USER,
            channel_id,
            user_data: Cow::Owned(user_data),
        });
        ironrdp_core::encode_vec(&X224(pdu)).unwrap()
    }

    /// First answer of the client in CredSSP and, when the server chooses NTLM, its reaction.
    fn sign_in(auth: CredsspAuth) -> (Vec<u8>, ConnectorResult<ClientState>) {
        use sspi::credssp::TsRequest;
        struct NoNetwork;
        impl NetworkClient for NoNetwork {
            fn send(&self, _: &sspi::generator::NetworkRequest) -> sspi::Result<Vec<u8>> {
                Err(sspi::Error::new(
                    sspi::ErrorKind::NoAuthenticatingAuthority,
                    "no network",
                ))
            }
        }
        let config = crate::build_config(&crate::tests::connect_params());
        let (mut sequence, request) = CredsspSequence::init(
            config.credentials,
            Some("example.com"),
            ironrdp_pdu::nego::SecurityProtocol::HYBRID,
            "srv.example.com".to_owned().into(),
            vec![1; 270],
            auth,
        )
        .unwrap();
        let ClientState::ReplyNeeded(first) =
            resolve_generator(&mut sequence.process_ts_request(request), &mut NoNetwork).unwrap()
        else {
            panic!("no first message");
        };
        // NegTokenResp of SPNEGO: accept-incomplete, supportedMech NTLMSSP.
        let ntlm = [
            0xa1, 0x15, 0x30, 0x13, 0xa0, 0x03, 0x0a, 0x01, 0x01, 0xa1, 0x0c, 0x06, 0x0a, 0x2b,
            0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
        ];
        let answer = TsRequest {
            nego_tokens: Some(ntlm.to_vec()),
            ..first.clone()
        };
        let reaction = resolve_generator(&mut sequence.process_ts_request(answer), &mut NoNetwork);
        (first.nego_tokens.unwrap(), reaction)
    }

    /// With Kerberos chosen the client neither offers NTLM nor follows a server that asks for it.
    #[test]
    fn kerberos_never_falls_back_to_ntlm() {
        let contains = |token: &[u8], part: &[u8]| token.windows(part.len()).any(|w| w == part);
        let ntlm_oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
        let kerberos = || {
            let kdc = Some("tcp://127.0.0.1:1".to_owned());
            Some(KerberosConfig::new_with_kdc_url(kdc, "me".to_owned()).unwrap())
        };
        let (first, reaction) = sign_in(CredsspAuth::Kerberos(kerberos()));
        assert!(!contains(&first, &ntlm_oid) && !contains(&first, b"NTLMSSP"));
        let Err(error) = reaction else {
            panic!("NTLM must be refused");
        };
        assert!(matches!(error.kind(), ConnectorErrorKind::Credssp(_)));
        // The check would notice NTLM: the mode that allows it offers it.
        let (first, _) = sign_in(CredsspAuth::Negotiate(kerberos()));
        assert!(contains(&first, &ntlm_oid));
    }

    fn step(c: &mut ClientConnector, frame: &[u8], buf: &mut WriteBuf) -> Written {
        buf.clear();
        c.step(frame, None, buf).unwrap()
    }

    /// The case from the reports of 2026-12-07 and 2026-12-10: servers with licensing measure the
    /// connection also after the phase meant for it. The library answers and stays in its phase.
    #[test]
    fn rtt_request_is_answered_in_every_later_phase() {
        let activation = || ConnectionActivationSequence::new(config(), IO, USER);
        let connectors = [
            licensing_connector(),
            multitransport_connector(),
            connector(ClientConnectorState::CapabilitiesExchange {
                connection_activation: activation(),
            }),
            connector(ClientConnectorState::ConnectionFinalization {
                connection_activation: activation(),
            }),
        ];
        for mut c in connectors {
            let phase = c.state.name();
            let mut buf = WriteBuf::new();
            let request = rtt_request(9);
            assert_eq!(request.len(), 10);
            let frame = indication(MSG, request);
            assert!(on_message_channel(&c, &frame));
            let written = step(&mut c, &frame, &mut buf);
            assert_rtt_response(&buf, written, 9);
            // A heartbeat (SEC_HEARTBEAT) and a frame shorter than the security header.
            for data in [vec![0x00, 0x40, 0, 0, 0, 1, 1, 1], vec![0x00]] {
                let written = step(&mut c, &indication(MSG, data), &mut buf);
                assert!(written.size().is_none(), "{phase}");
            }
            assert_eq!(c.state.name(), phase);
            // PDUs of the phase itself are not counted.
            assert!(!on_message_channel(
                &c,
                &indication(IO, vec![0x80, 0, 0, 0])
            ));
        }
    }

    #[test]
    fn frames_are_described_without_their_content() {
        let c = licensing_connector();
        assert!(
            describe_frame(&c, &indication(IO, vec![0x80, 0, 0, 0, 3, 0x83, 8, 0])).contains(
                "channel 1003 (I/O 1003, messages 1008), data 8 B, security flags 0x0080, type 0x03"
            )
        );
        let c = multitransport_connector();
        assert!(
            describe_frame(&c, &indication(MSG, rtt_request(1))).contains(
                "after licensing: channel 1008 (I/O 1003, messages 1008), data 10 B, security flags 0x1000"
            )
        );
    }

    #[test]
    fn multitransport_request_after_licensing_is_declined() {
        let mut c = multitransport_connector();
        // A security header with SEC_TRANSPORT_REQ, requestId 5, UDP-FEC-R, 16 bytes of cookie.
        let mut req = vec![0x02, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0];
        req.extend([0xAB; 16]);
        let mut buf = WriteBuf::new();
        step(&mut c, &indication(MSG, req), &mut buf);
        assert!(c.should_perform_multitransport());
        buf.clear();
        // The refusal (E_ABORT) goes back through the message channel, and the phase waits for the
        // next PDU.
        let n = c
            .skip_multitransport(&mut buf)
            .unwrap()
            .size()
            .expect("refusal");
        let X224(McsMessage::SendDataRequest(rsp)) =
            decode::<X224<McsMessage<'_>>>(&buf[..n]).unwrap()
        else {
            panic!("expected SendDataRequest");
        };
        assert_eq!((rsp.initiator_id, rsp.channel_id), (USER, MSG));
        assert_eq!(c.state.name(), "MultitransportBootstrapping");
    }
}
