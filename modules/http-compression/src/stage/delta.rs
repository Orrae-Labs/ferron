//! Streaming `dcz` and `dcb` encoders (RFC 9842 sections 4 and 5) for
//! dynamic responses.
//!
//! The encoders borrow the dictionary, and a response body must be
//! `'static`. So one producer future owns the dictionary and the body,
//! encodes each chunk, and hands the output to the body through a
//! one-slot channel. The body polls the producer itself; nothing is
//! spawned, and dropping the body drops the producer.

use std::io::{self, Write as _};
use std::sync::Arc;

use bytes::Bytes;
use ferron_compression_dictionary::{brotli_window_log, zstd_window_log, DictionaryCoding};
use futures_channel::mpsc;
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, StreamBody};

use crate::dictionary::LoadedDictionary;

/// The same level the module uses for plain Zstandard.
const ZSTD_LEVEL: i32 = 4;
/// The same quality the module uses for plain Brotli.
const BROTLI_QUALITY: u32 = 4;
/// Size of the buffer each Brotli step writes into.
const BROTLI_OUTPUT_LEN: usize = 16384;

/// Compresses `body` against `dictionary` with `coding`.
///
/// `expected_content_len` sizes the window so the whole dictionary and
/// that much content stay reachable. The window never exceeds what RFC
/// 9842 lets a client require, so a wrong guess only costs ratio.
pub(super) fn compress_with_dictionary(
    body: UnsyncBoxBody<Bytes, io::Error>,
    dictionary: Arc<LoadedDictionary>,
    coding: DictionaryCoding,
    expected_content_len: u64,
) -> UnsyncBoxBody<Bytes, io::Error> {
    let (sender, receiver) = mpsc::channel::<io::Result<Bytes>>(0);
    let producer = produce(body, dictionary, coding, expected_content_len, sender);
    let producer_output = futures_util::stream::once(producer).filter_map(|()| async { None });
    StreamBody::new(
        futures_util::stream::select(receiver, producer_output)
            .map(|chunk| chunk.map(http_body::Frame::data)),
    )
    .boxed_unsync()
}

async fn produce(
    body: UnsyncBoxBody<Bytes, io::Error>,
    dictionary: Arc<LoadedDictionary>,
    coding: DictionaryCoding,
    expected_content_len: u64,
    mut sender: mpsc::Sender<io::Result<Bytes>>,
) {
    let encoded = encode(body, &dictionary, coding, expected_content_len, &mut sender).await;
    if let Err(error) = encoded {
        // The body ends with this error. If the body was dropped, there is
        // nobody left to tell.
        let _receiver_gone = sender.send(Err(error)).await;
    }
}

async fn encode(
    mut body: UnsyncBoxBody<Bytes, io::Error>,
    dictionary: &LoadedDictionary,
    coding: DictionaryCoding,
    expected_content_len: u64,
    sender: &mut mpsc::Sender<io::Result<Bytes>>,
) -> io::Result<()> {
    let mut encoder = DeltaEncoder::new(dictionary, coding, expected_content_len)?;
    send(sender, encoder.take_output()).await?;
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame?.into_data() {
            encoder.write(&chunk)?;
            send(sender, encoder.take_output()).await?;
        }
    }
    send(sender, encoder.finish()?).await
}

async fn send(sender: &mut mpsc::Sender<io::Result<Bytes>>, output: Vec<u8>) -> io::Result<()> {
    if output.is_empty() {
        return Ok(());
    }
    sender
        .send(Ok(Bytes::from(output)))
        .await
        .map_err(|_receiver_gone| io::Error::from(io::ErrorKind::BrokenPipe))
}

/// One response's encoder. It borrows the dictionary content.
enum DeltaEncoder<'dictionary> {
    Zstandard(zstd::stream::write::Encoder<'dictionary, Vec<u8>>),
    Brotli(Box<BrotliDelta>),
}

impl<'dictionary> DeltaEncoder<'dictionary> {
    /// Starts the stream with the RFC 9842 header: the coding's magic
    /// number and the dictionary hash.
    fn new(
        dictionary: &'dictionary LoadedDictionary,
        coding: DictionaryCoding,
        expected_content_len: u64,
    ) -> io::Result<Self> {
        let header = coding.header(&dictionary.hash);
        let dictionary_len = u64::try_from(dictionary.content.len()).unwrap_or(u64::MAX);
        match coding {
            DictionaryCoding::Zstandard => {
                let mut encoder = zstd::stream::write::Encoder::with_ref_prefix(
                    header,
                    ZSTD_LEVEL,
                    &dictionary.content,
                )?;
                encoder.window_log(zstd_window_log(dictionary_len, expected_content_len))?;
                encoder.include_checksum(true)?;
                Ok(Self::Zstandard(encoder))
            }
            DictionaryCoding::Brotli => Ok(Self::Brotli(Box::new(BrotliDelta::new(
                header,
                &dictionary.content,
                brotli_window_log(dictionary_len, expected_content_len),
            )))),
        }
    }

    fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
        match self {
            Self::Zstandard(encoder) => encoder.write_all(chunk),
            Self::Brotli(encoder) => encoder.run(
                chunk,
                brotli::enc::encode::BrotliEncoderOperation::BROTLI_OPERATION_PROCESS,
            ),
        }
    }

    /// The output produced so far and not yet taken.
    fn take_output(&mut self) -> Vec<u8> {
        match self {
            Self::Zstandard(encoder) => std::mem::take(encoder.get_mut()),
            Self::Brotli(encoder) => std::mem::take(&mut encoder.output),
        }
    }

    /// Ends the stream and returns the rest of the output.
    fn finish(self) -> io::Result<Vec<u8>> {
        match self {
            Self::Zstandard(encoder) => encoder.finish(),
            Self::Brotli(mut encoder) => {
                encoder.run(
                    &[],
                    brotli::enc::encode::BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
                )?;
                Ok(encoder.output)
            }
        }
    }
}

/// A Brotli encoder with a custom dictionary, fed one chunk at a time.
struct BrotliDelta {
    state: brotli::enc::encode::BrotliEncoderStateStruct<brotli::enc::StandardAlloc>,
    /// Output not yet taken, starting with the RFC 9842 header.
    output: Vec<u8>,
    buffer: Box<[u8]>,
}

impl BrotliDelta {
    fn new(header: Vec<u8>, dictionary: &[u8], window_log: u8) -> Self {
        use brotli::enc::encode::BrotliEncoderParameter;

        let mut state = brotli::enc::encode::BrotliEncoderStateStruct::new(
            brotli::enc::StandardAlloc::default(),
        );
        state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, BROTLI_QUALITY);
        state.set_parameter(
            BrotliEncoderParameter::BROTLI_PARAM_LGWIN,
            u32::from(window_log),
        );
        // With a custom dictionary, brotli turns off its built-in
        // dictionary (`use_dictionary = false` in
        // `set_custom_dictionary_with_optional_precomputed_hasher`), which
        // keeps the output correct for decoders that attach the dictionary
        // as a compound dictionary, as RFC 9842 decoders do. The dictionary
        // is copied into the encoder's window. Recheck when upgrading
        // brotli.
        state.set_custom_dictionary(dictionary.len(), dictionary);
        Self {
            state,
            output: header,
            buffer: vec![0_u8; BROTLI_OUTPUT_LEN].into_boxed_slice(),
        }
    }

    /// Feeds `input` (empty for `FINISH`) and collects the output.
    fn run(
        &mut self,
        input: &[u8],
        operation: brotli::enc::encode::BrotliEncoderOperation,
    ) -> io::Result<()> {
        use brotli::enc::encode::BrotliEncoderOperation;

        let mut available_in = input.len();
        let mut input_offset = 0;
        let mut no_metablock_callback =
            |_context: &mut brotli::interface::PredictionModeContextMap<
                brotli::InputReferenceMut<'_>,
            >,
             _commands: &mut [brotli::interface::StaticCommand],
             _input: brotli::InputPair<'_>,
             _allocator: &mut brotli::enc::StandardAlloc| ();
        loop {
            let mut available_out = self.buffer.len();
            let mut output_offset = 0;
            let progressed = self.state.compress_stream(
                operation,
                &mut available_in,
                input,
                &mut input_offset,
                &mut available_out,
                &mut self.buffer,
                &mut output_offset,
                &mut None,
                &mut no_metablock_callback,
            );
            if !progressed {
                return Err(io::Error::other("brotli encoder refused its input"));
            }
            let produced = self.buffer.get(..output_offset).ok_or_else(|| {
                io::Error::other("brotli encoder reported more output than its buffer holds")
            })?;
            self.output.extend_from_slice(produced);
            let done = match operation {
                BrotliEncoderOperation::BROTLI_OPERATION_FINISH => self.state.is_finished(),
                BrotliEncoderOperation::BROTLI_OPERATION_PROCESS
                | BrotliEncoderOperation::BROTLI_OPERATION_FLUSH
                | BrotliEncoderOperation::BROTLI_OPERATION_EMIT_METADATA => {
                    available_in == 0 && !self.state.has_more_output()
                }
            };
            if done {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use ferron_compression_dictionary::DictionaryHash;
    use http_body_util::Full;

    use super::*;

    fn dictionary(content: &'static [u8]) -> Arc<LoadedDictionary> {
        Arc::new(LoadedDictionary {
            content: Bytes::from_static(content),
            hash: DictionaryHash::of_content(content),
        })
    }

    fn chunked_body(chunks: Vec<&'static [u8]>) -> UnsyncBoxBody<Bytes, io::Error> {
        StreamBody::new(futures_util::stream::iter(
            chunks
                .into_iter()
                .map(|chunk| Ok(http_body::Frame::data(Bytes::from_static(chunk)))),
        ))
        .boxed_unsync()
    }

    fn collect(body: UnsyncBoxBody<Bytes, io::Error>) -> io::Result<Vec<u8>> {
        futures_executor::block_on(body.collect()).map(|collected| collected.to_bytes().to_vec())
    }

    /// Decodes a `dcz` stream the way RFC 9842 section 5 describes: check
    /// the 40-byte header, then decode Zstandard with the dictionary as a
    /// raw prefix.
    fn decode_dcz(stream: &[u8], dictionary: &LoadedDictionary) -> Vec<u8> {
        let header = DictionaryCoding::Zstandard.header(&dictionary.hash);
        let compressed = stream.strip_prefix(header.as_slice()).expect("dcz header");
        let mut zstd_reader =
            zstd::stream::read::Decoder::with_ref_prefix(compressed, &dictionary.content).unwrap();
        let mut decoded = Vec::new();
        zstd_reader.read_to_end(&mut decoded).unwrap();
        decoded
    }

    /// Decodes a `dcb` stream (RFC 9842 section 4): check the 36-byte
    /// header, then decode Brotli with the dictionary attached.
    fn decode_dcb(stream: &[u8], dictionary: &LoadedDictionary) -> Vec<u8> {
        let header = DictionaryCoding::Brotli.header(&dictionary.hash);
        let compressed = stream.strip_prefix(header.as_slice()).expect("dcb header");
        let mut decoded = Vec::new();
        let mut input_buffer = [0_u8; 4096];
        let mut output_buffer = [0_u8; 4096];
        brotli_decompressor::BrotliDecompressCustomDict(
            &mut io::Cursor::new(compressed),
            &mut decoded,
            &mut input_buffer,
            &mut output_buffer,
            dictionary.content.to_vec(),
        )
        .unwrap();
        decoded
    }

    const TEMPLATE: &[u8] = b"<!doctype html><html><head><title>Article</title>\
        <link rel=stylesheet href=/site.css></head><body><header>Site</header><main>";

    #[test]
    fn dcz_round_trips_across_chunks() {
        let dictionary = dictionary(TEMPLATE);
        let chunks: Vec<&'static [u8]> = vec![TEMPLATE, b"first article", b"</main></body></html>"];
        let expected = chunks.concat();
        let stream = collect(compress_with_dictionary(
            chunked_body(chunks),
            Arc::clone(&dictionary),
            DictionaryCoding::Zstandard,
            0,
        ))
        .unwrap();
        assert_eq!(decode_dcz(&stream, &dictionary), expected);
    }

    #[test]
    fn dcb_round_trips_across_chunks() {
        let dictionary = dictionary(TEMPLATE);
        let chunks: Vec<&'static [u8]> = vec![TEMPLATE, b"first article", b"</main></body></html>"];
        let expected = chunks.concat();
        let stream = collect(compress_with_dictionary(
            chunked_body(chunks),
            Arc::clone(&dictionary),
            DictionaryCoding::Brotli,
            0,
        ))
        .unwrap();
        assert_eq!(decode_dcb(&stream, &dictionary), expected);
    }

    #[test]
    fn the_dictionary_shrinks_content_that_repeats_it() {
        // RFC 9842 section 1: content that shares most of its bytes with
        // the dictionary compresses to far less than the content.
        let dictionary = dictionary(TEMPLATE);
        for coding in DictionaryCoding::ALL {
            let stream = collect(compress_with_dictionary(
                Full::new(Bytes::from_static(TEMPLATE))
                    .map_err(|never| match never {})
                    .boxed_unsync(),
                Arc::clone(&dictionary),
                coding,
                0,
            ))
            .unwrap();
            let payload_len = stream.len() - coding.header_len();
            assert!(
                payload_len < TEMPLATE.len() / 4,
                "{coding:?}: {payload_len} bytes for {} bytes of content",
                TEMPLATE.len()
            );
        }
    }

    #[test]
    fn an_empty_body_is_a_valid_stream() {
        let dictionary = dictionary(TEMPLATE);
        for coding in DictionaryCoding::ALL {
            let stream = collect(compress_with_dictionary(
                chunked_body(Vec::new()),
                Arc::clone(&dictionary),
                coding,
                0,
            ))
            .unwrap();
            let decoded = match coding {
                DictionaryCoding::Zstandard => decode_dcz(&stream, &dictionary),
                DictionaryCoding::Brotli => decode_dcb(&stream, &dictionary),
            };
            assert!(decoded.is_empty(), "{coding:?}");
        }
    }

    #[test]
    fn a_body_error_ends_the_stream_with_that_error() {
        let dictionary = dictionary(TEMPLATE);
        let failing = StreamBody::new(futures_util::stream::iter([
            Ok(http_body::Frame::data(Bytes::from_static(b"partial"))),
            Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "backend went away",
            )),
        ]))
        .boxed_unsync();
        let error = collect(compress_with_dictionary(
            failing,
            dictionary,
            DictionaryCoding::Zstandard,
            0,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
}
