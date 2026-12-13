//! Minimal DER parsing helpers used to extract signed bytes from an OCSP response.

use anyhow::{bail, Result};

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
    let (tag, _len, header_len, _, _) = parse_tlv(basic_der, 0)?;
    if tag != 0x30 {
        bail!("expected outer SEQUENCE (0x30), got {tag:#x}");
    }
    // First child is tbsResponseData at `header_len`.
    let (tbs_tag, _tbs_len, _tbs_header_len, _, tbs_end) = parse_tlv(basic_der, header_len)?;
    if tbs_tag != 0x30 {
        bail!("expected tbsResponseData SEQUENCE (0x30), got {tbs_tag:#x}");
    }
    // Include tag+length+value. `parse_tlv` checked `tbs_end <= basic_der.len()`.
    basic_der
        .get(header_len..tbs_end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| anyhow::anyhow!("tbsResponseData out of bounds"))
}

/// Minimal DER TLV parser returning
/// `(tag, length, header_len, content_start, content_end)`.
fn parse_tlv(data: &[u8], offset: usize) -> Result<(u8, usize, usize, usize, usize)> {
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
    Ok((tag, length, header_len, content_start, content_end))
}
