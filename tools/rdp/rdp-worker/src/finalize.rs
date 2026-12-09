//! Dokończenie połączenia RDP po TLS: CredSSP i reszta sekwencji `ClientConnector`.
//!
//! Zastępuje `ironrdp_blocking::connect_finalize` (ironrdp-blocking 0.12, MIT OR Apache-2.0; część
//! CredSSP jest przeniesiona bez zmian) jedną różnicą: w fazie licencjonowania PDU z kanału
//! komunikatów MCS nie trafia do dekodera licencji. Klient zgłasza kanał komunikatów i
//! `SUPPORT_NET_CHAR_AUTODETECT`, więc serwer może wysyłać żądania auto-detekcji także między
//! komunikatami licencji. `ironrdp-connector` (0.10 do 0.12) rozdziela kanały tylko przed pierwszym
//! PDU licencji, a potem każde PDU dekoduje jako licencję i kończy połączenie błędem
//! "decode during ... LicenseExchangeState::...".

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
use ironrdp_pdu::x224::X224;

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
        // Transportu UDP nie zestawiamy: żądanie serwera dostaje odmowę, a połączenie zostaje na TCP
        // (tak samo robi `ironrdp_blocking::connect_finalize`).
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
            match licensing_side_pdu(&connector, &pdu, &mut buf)? {
                Some(written) => {
                    side_pdus += 1;
                    written
                }
                None => {
                    // `step` zabiera stan przy błędzie, więc opis ramki powstaje przed nim.
                    let licensing = matches!(
                        connector.state,
                        ClientConnectorState::LicensingExchange { .. }
                    );
                    let header = licensing.then(|| describe_frame(&connector, &pdu));
                    connector.step(&pdu, framed.last_read_at(), &mut buf).inspect_err(|_| {
                        if let Some(header) = &header {
                            crate::log(format!(
                                "licencjonowanie: nie udało się przetworzyć ramki ({header}); wcześniej pominięto PDU kanału komunikatów: {side_pdus}"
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
                    "licencjonowanie: obsłużono PDU kanału komunikatów: {side_pdus}"
                ));
            }
            // Przekierowania na inny serwer (Server Redirection) nie obsługujemy: kończy się błędem.
            return outcome.into_connected();
        }
    }
}

/// PDU z kanału komunikatów odebrane w fazie licencjonowania. Na żądanie RTT odpowiada jak
/// `ironrdp-connector` w fazie auto-detekcji przed licencją, inne PDU tego kanału pomija.
/// `None` oznacza, że ramka należy do sekwencji licencji (albo faza jest inna).
fn licensing_side_pdu(
    connector: &ClientConnector,
    pdu: &[u8],
    buf: &mut WriteBuf,
) -> ConnectorResult<Option<Written>> {
    let ClientConnectorState::LicensingExchange {
        user_channel_id, ..
    } = connector.state
    else {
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

/// Opis nagłówków ramki do dziennika: kanał MCS, flagi nagłówka zabezpieczeń i preambuła
/// licencji. Bez treści, bo ta może zawierać dane licencji.
fn describe_frame(connector: &ClientConnector, pdu: &[u8]) -> String {
    let channels = match connector.state {
        ClientConnectorState::LicensingExchange { io_channel_id, .. } => format!(
            "I/O {io_channel_id}, komunikatów {}",
            connector
                .message_channel_id
                .map_or_else(|| "brak".to_owned(), |c| c.to_string())
        ),
        _ => String::new(),
    };
    match decode::<X224<McsMessage<'_>>>(pdu) {
        Ok(X224(McsMessage::SendDataIndication(data))) => {
            let d = &data.user_data;
            let u16_at = |i: usize| d.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
            let hex16 = |v: Option<u16>| v.map_or_else(|| "?".to_owned(), |v| format!("0x{v:04X}"));
            let hex8 = |v: Option<&u8>| v.map_or_else(|| "?".to_owned(), |v| format!("0x{v:02X}"));
            format!(
                "kanał {} ({channels}), dane {} B, flagi zabezpieczeń {}, typ {}, flagi preambuły {}, rozmiar z preambuły {}",
                data.channel_id,
                d.len(),
                hex16(u16_at(0)),
                hex8(d.get(4)),
                hex8(d.get(5)),
                u16_at(6).map_or_else(|| "?".to_owned(), |v| v.to_string()),
            )
        }
        Ok(X224(McsMessage::DisconnectProviderUltimatum(_))) => {
            format!("rozłączenie MCS od serwera ({channels})")
        }
        Ok(X224(_)) => format!("inny komunikat MCS ({channels})"),
        Err(e) => format!("ramka {} B, nie MCS: {e}", pdu.len()),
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

    fn licensing_connector() -> ClientConnector {
        let config: Config = crate::build_config(&rdp_proto::ConnectParams {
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
        });
        let mut c = ClientConnector::new(config, "127.0.0.1:1".parse().unwrap());
        c.message_channel_id = Some(MSG);
        c.state = ClientConnectorState::LicensingExchange {
            io_channel_id: IO,
            user_channel_id: USER,
            license_exchange: ironrdp_connector::LicenseExchangeSequence::new(
                IO,
                String::new(),
                None,
                [0; 4],
                std::sync::Arc::new(NoCache),
            ),
        };
        c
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
        let written = licensing_side_pdu(&c, &indication(MSG, req), &mut buf)
            .unwrap()
            .expect("PDU kanału komunikatów");
        let n = written.size().expect("odpowiedź RTT");
        let X224(McsMessage::SendDataRequest(rsp)) =
            decode::<X224<McsMessage<'_>>>(&buf[..n]).unwrap()
        else {
            panic!("oczekiwano SendDataRequest");
        };
        assert_eq!((rsp.initiator_id, rsp.channel_id), (USER, MSG));
        let rsp = decode::<AutoDetectRspPdu>(&rsp.user_data).unwrap();
        assert_eq!(rsp.response.sequence_number(), 7);
        // Faza licencji nie została ruszona.
        assert_eq!(c.state.name(), "LicensingExchange");
    }

    #[test]
    fn other_message_channel_pdu_is_skipped_and_io_channel_goes_to_licensing() {
        let c = licensing_connector();
        let mut buf = WriteBuf::new();
        let skipped = licensing_side_pdu(&c, &indication(MSG, vec![0x00, 0x40, 0, 0]), &mut buf)
            .unwrap()
            .expect("PDU kanału komunikatów");
        assert!(skipped.size().is_none());
        assert!(
            licensing_side_pdu(&c, &indication(IO, vec![0x80, 0, 0, 0]), &mut buf)
                .unwrap()
                .is_none()
        );
        assert!(describe_frame(&c, &indication(IO, vec![0x80, 0, 0, 0, 3, 0x83, 8, 0])).contains(
            "kanał 1003 (I/O 1003, komunikatów 1008), dane 8 B, flagi zabezpieczeń 0x0080, typ 0x03"
        ));
    }

    #[test]
    fn outside_licensing_nothing_is_intercepted() {
        let mut c = licensing_connector();
        c.state = ClientConnectorState::ConnectionInitiationSendRequest;
        let mut buf = WriteBuf::new();
        assert!(
            licensing_side_pdu(&c, &indication(MSG, vec![0; 8]), &mut buf)
                .unwrap()
                .is_none()
        );
    }
}
