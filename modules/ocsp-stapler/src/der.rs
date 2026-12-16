//! Minimal DER parsing helpers used to extract signed bytes from an OCSP response.

use anyhow::{Result, bail};

/// Extract the exact DER bytes of `tbsResponseData` (first element of
/// `BasicOcspResponse` SEQUENCE) from the raw `BasicOcspResponse` DER.
///
/// ```text
/// BasicOcspResponse ::= SEQUENCE {
///   tbsResponseData    ResponseData,
///   signatureAlgorithm AlgorithmIdentifier,
///   signature          BIT STRING,
///   certs          [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
/// ```
///
/// The signature is computed over the DER encoding of `tbsResponseData` as it
/// appears on the wire, so we must slice the original bytes rather than
/// re-encoding via `rasn`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn extract_tbs_bytes(basic_der: &[u8]) -> Result<Vec<u8>> {
    let outer = parse_tlv(basic_der, 0)?;
    if outer.tag != 0x30 {
        bail!("expected outer SEQUENCE (0x30), got {:#x}", outer.tag);
    }
    // First child is tbsResponseData, at the start of the outer content.
    let tbs = parse_tlv(basic_der, outer.content.start)?;
    if tbs.tag != 0x30 {
        bail!(
            "expected tbsResponseData SEQUENCE (0x30), got {:#x}",
            tbs.tag
        );
    }
    // Include tag+length+value. `parse_tlv` checked `content.end <= basic_der.len()`.
    basic_der
        .get(tbs.start..tbs.content.end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| anyhow::anyhow!("tbsResponseData out of bounds"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tlv {
    tag: u8,
    /// Offset of the tag byte.
    start: usize,
    content: std::range::Range<usize>,
}

/// Reads the DER TLV that starts at `offset`.
///
/// The tag is the single byte at `offset`, so a high-tag-number form is not
/// recognized. Lengths are the short form or the long form with one to four
/// length octets; the indefinite form and longer lengths are errors, as is a
/// header or content that runs past the end of `data`. Unlike DER, a long-form
/// length need not be minimal: `0x81 0x05` reads as length 5.
fn parse_tlv(data: &[u8], offset: usize) -> Result<Tlv> {
    let Some(&[tag, len_byte]) = data.get(offset..).and_then(<[u8]>::first_chunk::<2>) else {
        bail!("TLV out of bounds at offset {offset}");
    };
    let (length, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2)
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            bail!("unsupported DER length at offset {offset}");
        }
        let Some(length_bytes) = offset
            .checked_add(2)
            .and_then(|start| data.get(start..)?.get(..num_bytes))
        else {
            bail!("TLV length bytes out of bounds");
        };
        let mut len = 0usize;
        for b in length_bytes {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + num_bytes)
    };
    let content_start = offset.saturating_add(header_len);
    let content_end = content_start.saturating_add(length);
    if content_end > data.len() {
        bail!(
            "TLV content out of bounds: offset {} len {} data len {}",
            offset,
            length,
            data.len()
        );
    }
    Ok(Tlv {
        tag,
        start: offset,
        content: (content_start..content_end).into(),
    })
}

#[cfg(test)]
mod tests {
    use rasn::types::{GeneralizedTime, Integer, OctetString};
    use rasn_ocsp::{
        BasicOcspResponse, CertId, CertStatus, ResponderId, ResponseData, SingleResponse,
    };
    use rasn_pkix::AlgorithmIdentifier;

    use super::{Tlv, extract_tbs_bytes, parse_tlv};

    fn tlv(tag: u8, start: usize, content: std::ops::Range<usize>) -> Tlv {
        Tlv {
            tag,
            start,
            content: content.into(),
        }
    }

    #[test]
    fn short_form_length_up_to_127() {
        let mut data = vec![0x04, 0x7F];
        data.resize(2 + 127, 0);
        assert_eq!(parse_tlv(&data, 0).unwrap(), tlv(0x04, 0, 2..129));
    }

    #[test]
    fn long_form_with_one_length_octet() {
        let mut data = vec![0x04, 0x81, 0x80];
        data.resize(3 + 128, 0);
        assert_eq!(parse_tlv(&data, 0).unwrap(), tlv(0x04, 0, 3..131));
    }

    #[test]
    fn long_form_with_four_length_octets() {
        // Length 1 in four octets: minimal length encoding is not enforced.
        let data = [0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0xAA];
        assert_eq!(parse_tlv(&data, 0).unwrap(), tlv(0x04, 0, 6..7));
    }

    #[test]
    fn long_form_with_five_length_octets_is_refused() {
        let data = [0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0xAA];
        assert_eq!(
            parse_tlv(&data, 0).unwrap_err().to_string(),
            "unsupported DER length at offset 0"
        );
    }

    #[test]
    fn indefinite_length_is_refused() {
        let data = [0x30, 0x80, 0x00, 0x00];
        assert_eq!(
            parse_tlv(&data, 0).unwrap_err().to_string(),
            "unsupported DER length at offset 0"
        );
    }

    #[test]
    fn header_past_end_is_refused() {
        assert_eq!(
            parse_tlv(&[0x30], 0).unwrap_err().to_string(),
            "TLV out of bounds at offset 0"
        );
        assert_eq!(
            parse_tlv(&[0x30, 0x00], 1).unwrap_err().to_string(),
            "TLV out of bounds at offset 1"
        );
    }

    #[test]
    fn length_octets_past_end_are_refused() {
        assert_eq!(
            parse_tlv(&[0x30, 0x82, 0x01], 0).unwrap_err().to_string(),
            "TLV length bytes out of bounds"
        );
    }

    #[test]
    fn content_ending_at_data_end_is_accepted() {
        assert_eq!(
            parse_tlv(&[0x30, 0x01, 0xAA], 0).unwrap(),
            tlv(0x30, 0, 2..3)
        );
    }

    #[test]
    fn content_past_end_is_refused() {
        assert_eq!(
            parse_tlv(&[0x30, 0x02, 0xAA], 0).unwrap_err().to_string(),
            "TLV content out of bounds: offset 0 len 2 data len 3"
        );
    }

    #[test]
    fn tlv_at_nonzero_offset() {
        let data = [0x30, 0x03, 0x04, 0x01, 0xAA];
        assert_eq!(parse_tlv(&data, 2).unwrap(), tlv(0x04, 2, 4..5));
    }

    fn basic_response() -> BasicOcspResponse {
        let time = GeneralizedTime::default();
        BasicOcspResponse {
            tbs_response_data: ResponseData {
                version: Integer::from(0),
                // 200 bytes, so both SEQUENCEs use long-form lengths.
                responder_id: ResponderId::ByKey(OctetString::from(vec![0x5A; 200])),
                produced_at: time,
                responses: vec![SingleResponse {
                    cert_id: CertId {
                        hash_algorithm: AlgorithmIdentifier {
                            algorithm: rasn::types::Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256.to_owned(),
                            parameters: None,
                        },
                        issuer_name_hash: OctetString::from(vec![1; 32]),
                        issuer_key_hash: OctetString::from(vec![2; 32]),
                        serial_number: Integer::from(42),
                    },
                    cert_status: CertStatus::Good,
                    this_update: time,
                    next_update: Some(time),
                    single_extensions: None,
                }],
                response_extensions: None,
            },
            signature_algorithm: AlgorithmIdentifier {
                algorithm: rasn::types::Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256.to_owned(),
                parameters: None,
            },
            signature: rasn::types::BitString::from_slice(&[0xC3; 64]),
            certs: None,
        }
    }

    // Requirement: the signed bytes are the DER of tbsResponseData exactly as
    // it appears inside BasicOcspResponse.
    #[test]
    fn extracts_tbs_response_data_from_basic_response() {
        let response = basic_response();
        let basic_der = rasn::der::encode(&response).unwrap();
        let tbs_der = rasn::der::encode(&response.tbs_response_data).unwrap();
        assert!(
            tbs_der.len() > 255,
            "the fixture must need a long-form length"
        );
        assert_eq!(extract_tbs_bytes(&basic_der).unwrap(), tbs_der);
    }

    #[test]
    fn non_sequence_outer_is_refused() {
        let mut basic_der = rasn::der::encode(&basic_response()).unwrap();
        basic_der[0] = 0x31;
        assert_eq!(
            extract_tbs_bytes(&basic_der).unwrap_err().to_string(),
            "expected outer SEQUENCE (0x30), got 0x31"
        );
    }
}
