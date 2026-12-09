//! Przekierowanie kluczy bezpieczeństwa do sesji RDP (WebAuthn, [MS-RDPEWA]): kanał dynamiczny
//! `WebAuthN_Channel`, przez który zdalny pulpit prosi o operację na kluczu podłączonym do tego
//! komputera (np. YubiKey) i dostaje jej wynik.
//!
//! Protokół kanału i wykonanie operacji przez systemowe API Windows pochodzą z crate'ów
//! `ironrdp-rdpewa` i `ironrdp-rdpewa-native`. Ten moduł opakowuje klienta kanału z dwóch powodów:
//! błąd dekodowania żądania nie może kończyć sesji, a odpowiedź gotowa po czasie (użytkownik
//! potwierdza operację w oknie systemu) musi wrócić przez pętlę sesji. Kanał jest rejestrowany
//! tylko dla hostów z włączonym ustawieniem; bez niego sesja działa dokładnie jak dotąd.
//!
//! Serwer jest niezaufany: błędne żądanie jest pomijane z wpisem w dzienniku i nie kończy sesji,
//! a każdą operację na kluczu użytkownik potwierdza w oknie systemu.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Sender;

use ironrdp_core::{Encode, EncodeResult, WriteCursor};
use ironrdp_dvc::{
    DvcChannelListener, DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor, DynamicChannelId,
};
use ironrdp_pdu::PduResult;
use ironrdp_rdpewa::{CHANNEL_NAME, RdpewaClient, RdpewaClientHandler, RdpewaResponseSender};
use ironrdp_svc::{ChannelFlags, SvcMessage};

/// Odpowiedź gotowa po czasie: użytkownik potwierdził albo odrzucił operację w oknie systemu.
/// Pętla sesji wysyła ją kanałem o podanym identyfikatorze (`encode_reply`).
pub(crate) struct Reply {
    pub channel_id: u32,
    pub data: Vec<u8>,
}

/// Tworzy wykonawcę operacji dla nowo otwartego kanału.
pub(crate) type HandlerFactory = Box<dyn FnMut() -> Box<dyn RdpewaClientHandler> + Send>;

/// Nasłuch kanału. Windows otwiera i zamyka `WebAuthN_Channel` przy każdej operacji, więc każde
/// otwarcie dostaje świeżego klienta.
pub(crate) struct Listener {
    replies: Sender<Reply>,
    handler: HandlerFactory,
}

impl Listener {
    pub(crate) fn new(replies: Sender<Reply>, handler: HandlerFactory) -> Self {
        Self { replies, handler }
    }
}

impl DvcChannelListener for Listener {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn create(&mut self, _channel_id: DynamicChannelId) -> Option<Box<dyn DvcClientProcessor>> {
        Some(Box::new(Channel::new(
            (self.handler)(),
            self.replies.clone(),
        )))
    }
}

/// Jeden otwarty kanał: klient kanału WebAuthn, którego błędy nie kończą sesji.
struct Channel {
    client: RdpewaClient,
    /// Identyfikator kanału, znany od `start`; potrzebny odpowiedziom wysyłanym po czasie.
    id: Arc<AtomicU32>,
}

impl Channel {
    fn new(handler: Box<dyn RdpewaClientHandler>, replies: Sender<Reply>) -> Self {
        let id = Arc::new(AtomicU32::new(0));
        let reply_id = Arc::clone(&id);
        let client = RdpewaClient::new(handler).with_response_sender_factory(move || {
            let (id, replies) = (Arc::clone(&reply_id), replies.clone());
            RdpewaResponseSender::new(move |data| {
                // Sesja mogła się skończyć, zanim użytkownik odpowiedział: odpowiedź przepada.
                let _ = replies.send(Reply {
                    channel_id: id.load(Ordering::Acquire),
                    data,
                });
            })
        });
        Self { client, id }
    }
}

ironrdp_core::impl_as_any!(Channel);

impl DvcProcessor for Channel {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.id.store(channel_id, Ordering::Release);
        Ok(convert(self.client.start(channel_id)))
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        Ok(convert(self.client.process(channel_id, payload)))
    }

    fn close(&mut self, channel_id: u32) {
        self.client.close(channel_id);
    }
}

impl DvcClientProcessor for Channel {}

/// Błąd klienta (żądanie serwera, którego nie dało się zdekodować) nie kończy sesji: trafia do
/// dziennika, bez treści żądania.
fn convert<E: std::fmt::Display>(result: Result<Vec<DvcMessage>, E>) -> Vec<DvcMessage> {
    result.unwrap_or_else(|e| {
        crate::log(format!("WebAuthn: pominięto żądanie serwera: {e}"));
        Vec::new()
    })
}

/// Odpowiedź wysłana po czasie jako komunikaty kanału dynamicznego.
pub(crate) fn encode_reply(reply: Reply) -> EncodeResult<Vec<SvcMessage>> {
    ironrdp_dvc::encode_dvc_messages(
        reply.channel_id,
        vec![Box::new(Raw(reply.data))],
        ChannelFlags::empty(),
    )
}

/// Gotowe bajty komunikatu kanału.
struct Raw(Vec<u8>);

impl Encode for Raw {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ironrdp_core::ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "WebAuthnRaw"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for Raw {}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use ironrdp_rdpewa::{RdpewaRequest, RdpewaResponse, RpcCommand, S_OK, StubRdpewaHandler};

    use super::*;

    fn bytes(message: &DvcMessage) -> Vec<u8> {
        ironrdp_core::encode_vec(message.as_ref()).expect("kodowanie")
    }

    fn listener() -> Listener {
        let (tx, _rx) = channel();
        Listener::new(
            tx,
            Box::new(|| {
                Box::new(StubRdpewaHandler {
                    api_version: 7,
                    uvpaa: true,
                })
            }),
        )
    }

    #[test]
    fn channel_answers_api_version() {
        let mut listener = listener();
        assert_eq!(listener.channel_name(), "WebAuthN_Channel");
        let mut channel = listener.create(5).expect("kanał");
        assert!(channel.start(5).expect("start").is_empty());

        let request = RdpewaRequest {
            command: RpcCommand::ApiVersion,
            flags: 0,
            rp_id: None,
            timeout_ms: 0,
            transaction_id: Vec::new(),
            client_data_json: None,
            webauthn_para: None,
            request_body: Vec::new(),
            raw: Default::default(),
        }
        .encode()
        .expect("żądanie");
        let out = channel.process(5, &request).expect("odpowiedź");
        assert_eq!(out.len(), 1);
        let response = RdpewaResponse::decode(&bytes(&out[0])).expect("dekodowanie");
        assert_eq!(response.hresult, S_OK);
        assert_eq!(response.payload_u32().expect("wersja"), 7);
    }

    #[test]
    fn malformed_request_is_skipped_without_ending_the_session() {
        let mut listener = listener();
        let mut channel = listener.create(1).expect("kanał");
        let out = channel
            .process(1, &[0xFF, 0x00, 0x13])
            .expect("bez błędu sesji");
        assert!(out.is_empty());
    }

    #[test]
    fn late_reply_is_encoded_for_its_channel() {
        let messages = encode_reply(Reply {
            channel_id: 9,
            data: vec![1, 2, 3],
        })
        .expect("kodowanie");
        assert_eq!(messages.len(), 1);
    }
}
