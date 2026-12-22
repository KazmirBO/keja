//! Finishing an RDP connection after TLS: CredSSP and the rest of the `ClientConnector` sequence.
//!
//! It replaces `ironrdp_blocking::connect_finalize` (ironrdp-blocking 0.12, MIT OR Apache-2.0; the
//! CredSSP part is carried over unchanged) with one difference: from licensing to the end of the
//! sequence a PDU from the MCS message channel that is not a UDP transport request does not go to
//! the decoder of the current phase. The client announces the message channel and
//! `SUPPORT_NET_CHAR_AUTODETECT`, so the server may send auto-detect requests also after the phase
//! meant for them before licensing. `ironrdp-connector` (0.10 to 0.12) separates the channels only
//! before the first license PDU, and then decodes every PDU the way the current phase requires, and
//! ends the connection with an error: in licensing "decode during ... LicenseExchangeState::...",
//! and after it "MultitransportRequestPdu ... not enough bytes ... received 10 bytes, expected 28
//! bytes" (an RTT measurement request has 10 bytes with the security header; reported 2026-12-10
//! with an older Windows server). The main branch of IronRDP already separates the channels in all
//! these phases (`step_message_channel_pdu`), but this change did not make it into 0.12.0.

use std::io::{Read, Write};

use ironrdp_blocking::{Framed, Upgraded};
use ironrdp_connector::credssp::{CredsspProcessGenerator, CredsspSequence, KerberosConfig};
use ironrdp_connector::sspi::credssp::ClientState;
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::sspi::network_client::NetworkClient;
use ironrdp_connector::{
    ClientConnector, ClientConnectorState, ConnectionResult, ConnectorError, ConnectorErrorKind,
    ConnectorResult, Sequence as _, ServerName, Written, custom_err, encode_send_data_request,
    general_err,
};
use ironrdp_core::{WriteBuf, decode};
use ironrdp_pdu::mcs::McsMessage;
use ironrdp_pdu::rdp::autodetect::{
    AutoDetectReqPdu, AutoDetectRequest, AutoDetectResponse, AutoDetectRspPdu,
};
use ironrdp_pdu::rdp::headers::{BasicSecurityHeader, BasicSecurityHeaderFlags};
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
    kerberos_config: Option<KerberosConfig>,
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
            kerberos_config,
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
            match message_channel_side_pdu(&connector, &pdu, &mut buf)? {
                Some(written) => {
                    side_pdus += 1;
                    // Every frame renews the read time limit, so a server that sends only these
                    // would keep the connecting going without end.
                    if side_pdus > MAX_SIDE_PDUS {
                        return Err(general_err!(
                            "too many message channel PDUs while connecting"
                        ));
                    }
                    written
                }
                None => {
                    // `step` takes the state on an error, so the frame description is made before
                    // it.
                    let header = side_phase(&connector).map(|_| describe_frame(&connector, &pdu));
                    connector.step(&pdu, framed.last_read_at(), &mut buf).inspect_err(|_| {
                        if let Some(header) = &header {
                            crate::log(format!(
                                "connecting: could not process a frame ({header}); message channel PDUs handled earlier: {side_pdus}"
                            ));
                        }
                    })?
                }
            }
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

/// Phases in which `ironrdp-connector` waits for a PDU and does not separate the MCS channels.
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

/// Whether the security header of a message channel PDU has the flag `flag`. A PDU shorter than the
/// header has none.
fn security_flag(user_data: &[u8], flag: BasicSecurityHeaderFlags) -> bool {
    decode::<BasicSecurityHeader>(user_data).is_ok_and(|header| header.flags.contains(flag))
}

/// A PDU from the message channel received between licensing and the end of the connection
/// sequence. It answers an RTT request like `ironrdp-connector` in the auto-detect phase before
/// licensing, and skips other PDUs of this channel; the connection phase stays unchanged and keeps
/// waiting for its PDU. The exception is a UDP transport request (`SEC_TRANSPORT_REQ`) in the phase
/// after licensing: this is the PDU the library waits for there, and the refusal is sent by the
/// loop in `connect_finalize`. `None` means that the frame belongs to the sequence of the current
/// phase (or the phase is a different one).
fn message_channel_side_pdu(
    connector: &ClientConnector,
    pdu: &[u8],
    buf: &mut WriteBuf,
) -> ConnectorResult<Option<Written>> {
    let Some((phase, _, user_channel_id)) = side_phase(connector) else {
        return Ok(None);
    };
    let Some(message_channel_id) = connector.message_channel_id else {
        return Ok(None);
    };
    let Ok(X224(McsMessage::SendDataIndication(data))) = decode::<X224<McsMessage<'_>>>(pdu) else {
        return Ok(None);
    };
    if data.channel_id != message_channel_id {
        return Ok(None);
    }
    if phase == SidePhase::Multitransport
        && security_flag(&data.user_data, BasicSecurityHeaderFlags::TRANSPORT_REQ)
    {
        return Ok(None);
    }
    if let Ok(AutoDetectReqPdu {
        request: AutoDetectRequest::RttRequest {
            sequence_number, ..
        },
        ..
    }) = decode::<AutoDetectReqPdu>(&data.user_data)
    {
        let response = AutoDetectRspPdu::new(AutoDetectResponse::RttResponse { sequence_number });
        let n = encode_send_data_request(user_channel_id, message_channel_id, &response, buf)?;
        return Ok(Some(Written::from_size(n)?));
    }
    Ok(Some(Written::Nothing))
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
    kerberos_config: Option<KerberosConfig>,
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
        kerberos_config,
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
    use ironrdp_connector::{Config, LicenseCache, State as _};
    use ironrdp_pdu::mcs::SendDataIndication;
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

    #[test]
    fn rtt_request_on_message_channel_is_answered_during_licensing() {
        let c = licensing_connector();
        let req = ironrdp_core::encode_vec(&AutoDetectReqPdu::new(
            AutoDetectRequest::rtt_connect_time(7),
        ))
        .unwrap();
        let mut buf = WriteBuf::new();
        let written = message_channel_side_pdu(&c, &indication(MSG, req), &mut buf)
            .unwrap()
            .expect("message channel PDU");
        assert_rtt_response(&buf, written, 7);
        // The licensing phase was not touched.
        assert_eq!(c.state.name(), "LicensingExchange");
    }

    #[test]
    fn other_message_channel_pdu_is_skipped_and_io_channel_goes_to_licensing() {
        let c = licensing_connector();
        let mut buf = WriteBuf::new();
        let skipped =
            message_channel_side_pdu(&c, &indication(MSG, vec![0x00, 0x40, 0, 0]), &mut buf)
                .unwrap()
                .expect("message channel PDU");
        assert!(skipped.size().is_none());
        assert!(
            message_channel_side_pdu(&c, &indication(IO, vec![0x80, 0, 0, 0]), &mut buf)
                .unwrap()
                .is_none()
        );
        assert!(
            describe_frame(&c, &indication(IO, vec![0x80, 0, 0, 0, 3, 0x83, 8, 0])).contains(
                "channel 1003 (I/O 1003, messages 1008), data 8 B, security flags 0x0080, type 0x03"
            )
        );
    }

    #[test]
    fn outside_licensing_nothing_is_intercepted() {
        let mut c = licensing_connector();
        c.state = ClientConnectorState::ConnectionInitiationSendRequest;
        let mut buf = WriteBuf::new();
        assert!(
            message_channel_side_pdu(&c, &indication(MSG, vec![0; 8]), &mut buf)
                .unwrap()
                .is_none()
        );
    }

    /// The case from the report of 2026-12-10: an RTT request (10 bytes with the security header)
    /// after licensing, where the library decodes the message channel only as a UDP transport
    /// request.
    #[test]
    fn rtt_request_after_licensing_is_answered_instead_of_multitransport_decode() {
        let mut c = multitransport_connector();
        let req = rtt_request(9);
        assert_eq!(req.len(), 10);
        let frame = indication(MSG, req);
        let mut buf = WriteBuf::new();
        let written = message_channel_side_pdu(&c, &frame, &mut buf)
            .unwrap()
            .expect("message channel PDU");
        assert_rtt_response(&buf, written, 9);
        assert_eq!(c.state.name(), "MultitransportBootstrapping");
        // Without the interception the same frame ends the connection with a decoding error. When
        // this assertion stops passing after an IronRDP update, the library already separates the
        // channels itself and the interception in this module can be removed.
        assert!(c.step(&frame, None, &mut WriteBuf::new()).is_err());
    }

    #[test]
    fn multitransport_request_after_licensing_goes_to_connector_and_is_declined() {
        let mut c = multitransport_connector();
        // A security header with SEC_TRANSPORT_REQ, requestId 5, UDP-FEC-R, 16 bytes of cookie.
        let mut req = vec![0x02, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0];
        req.extend([0xAB; 16]);
        let frame = indication(MSG, req);
        let mut buf = WriteBuf::new();
        assert!(
            message_channel_side_pdu(&c, &frame, &mut buf)
                .unwrap()
                .is_none()
        );
        c.step(&frame, None, &mut buf).unwrap();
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

    #[test]
    fn other_message_channel_pdu_after_licensing_is_skipped() {
        let c = multitransport_connector();
        let mut buf = WriteBuf::new();
        // A heartbeat (SEC_HEARTBEAT) and a frame shorter than the security header.
        for data in [vec![0x00, 0x40, 0, 0, 0, 1, 1, 1], vec![0x00]] {
            let skipped = message_channel_side_pdu(&c, &indication(MSG, data), &mut buf)
                .unwrap()
                .expect("message channel PDU");
            assert!(skipped.size().is_none());
        }
        // Demand Active on the I/O channel stays for the library.
        assert!(
            message_channel_side_pdu(&c, &indication(IO, vec![0; 8]), &mut buf)
                .unwrap()
                .is_none()
        );
        assert!(
            describe_frame(&c, &indication(MSG, rtt_request(1))).contains(
                "after licensing: channel 1008 (I/O 1003, messages 1008), data 10 B, security flags 0x1000"
            )
        );
    }

    #[test]
    fn rtt_request_during_activation_is_answered() {
        let activation = || ConnectionActivationSequence::new(config(), IO, USER);
        for state in [
            ClientConnectorState::CapabilitiesExchange {
                connection_activation: activation(),
            },
            ClientConnectorState::ConnectionFinalization {
                connection_activation: activation(),
            },
        ] {
            let c = connector(state);
            let mut buf = WriteBuf::new();
            let written = message_channel_side_pdu(&c, &indication(MSG, rtt_request(3)), &mut buf)
                .unwrap()
                .expect("message channel PDU");
            assert_rtt_response(&buf, written, 3);
            // A UDP transport request outside its phase is skipped, as in the main branch of
            // IronRDP.
            let skipped =
                message_channel_side_pdu(&c, &indication(MSG, vec![0x02, 0, 0, 0]), &mut buf)
                    .unwrap()
                    .expect("message channel PDU");
            assert!(skipped.size().is_none());
            assert!(
                message_channel_side_pdu(&c, &indication(IO, vec![0; 8]), &mut buf)
                    .unwrap()
                    .is_none()
            );
        }
    }
}
