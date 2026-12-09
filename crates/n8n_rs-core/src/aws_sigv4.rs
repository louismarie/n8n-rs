use crate::error::EngineError;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Input parameters for AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signing.
#[derive(Debug, Clone)]
pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub query_params: &'a [(String, String)],
    pub headers: &'a BTreeMap<String, String>,
    pub payload: &'a [u8],
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub region: &'a str,
    pub service: &'a str,
    /// UTC timestamp in AWS compact ISO-8601 format (`YYYYMMDDTHHMMSSZ`), e.g. `20130524T000000Z`.
    pub amz_date: &'a str,
}

/// Deterministic output of AWS Signature Version 4 signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4SignedOutput {
    pub canonical_request: String,
    pub canonical_request_hash: String,
    pub credential_scope: String,
    pub string_to_sign: String,
    pub signed_headers: String,
    pub payload_sha256: String,
    pub signature: String,
    pub authorization_header: String,
    pub amz_date: String,
}

/// Lowercase hex SHA-256 hash of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes HMAC-SHA256 raw 32-byte digest.
fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> Result<Vec<u8>, EngineError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| EngineError::Crypto(format!("SigV4 HMAC-SHA256 init error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// AWS SigV4 RFC 3986 URI encoding.
/// When `encode_slash` is `false`, `/` path separators are preserved (used for S3 canonical URI).
pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved || (!encode_slash && byte == b'/') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Normalizes a header value per AWS SigV4 spec: trim leading/trailing whitespace and collapse
/// internal consecutive spaces/tabs into a single space.
fn normalize_header_value(val: &str) -> String {
    let mut out = String::new();
    let mut in_space = false;
    for ch in val.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

/// Derives the AWS SigV4 signing key (`kSigning`).
///
/// `kDate = HMAC("AWS4" + secret, date_stamp)`
/// `kRegion = HMAC(kDate, region)`
/// `kService = HMAC(kRegion, service)`
/// `kSigning = HMAC(kService, "aws4_request")`
pub fn derive_sigv4_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Vec<u8>, EngineError> {
    let mut k_secret = Vec::with_capacity(4 + secret_access_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_access_key.as_bytes());

    let k_date = hmac_sha256_raw(&k_secret, date_stamp.as_bytes())?;
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256_raw(&k_region, service.as_bytes())?;
    hmac_sha256_raw(&k_service, b"aws4_request")
}

/// Signs an HTTP request using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
pub fn sign_aws_v4(req: &SigV4Request<'_>) -> Result<SigV4SignedOutput, EngineError> {
    if req.amz_date.len() < 8 {
        return Err(EngineError::Crypto(format!(
            "invalid AWS SigV4 x-amz-date '{}': expected YYYYMMDDTHHMMSSZ",
            req.amz_date
        )));
    }
    let date_stamp = req.amz_date.get(..8).unwrap_or("");
    let method = req.method.trim().to_ascii_uppercase();

    // 1. Canonical URI (normalize empty -> `/`, preserve `/` for S3/AWS paths)
    let raw_uri = if req.canonical_uri.is_empty() {
        "/"
    } else {
        req.canonical_uri
    };
    let canonical_uri = aws_uri_encode(raw_uri, false);

    // 2. Canonical Query String (URI-encoded keys & values sorted lexicographically)
    let mut encoded_query: Vec<(String, String)> = req
        .query_params
        .iter()
        .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect();
    encoded_query.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let canonical_query_string = encoded_query
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    // 3. Payload hash (use existing x-amz-content-sha256 if caller supplied one, else SHA-256)
    let mut norm_headers: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in req.headers {
        let lower = k.trim().to_ascii_lowercase();
        if lower == "authorization" {
            continue;
        }
        norm_headers.insert(lower, normalize_header_value(v));
    }
    let payload_sha256 = norm_headers
        .get("x-amz-content-sha256")
        .cloned()
        .unwrap_or_else(|| sha256_hex(req.payload));
    norm_headers
        .entry("x-amz-content-sha256".to_string())
        .or_insert_with(|| payload_sha256.clone());
    norm_headers
        .entry("x-amz-date".to_string())
        .or_insert_with(|| req.amz_date.to_string());
    if let Some(tok) = req.session_token {
        if !tok.is_empty() {
            norm_headers
                .entry("x-amz-security-token".to_string())
                .or_insert_with(|| normalize_header_value(tok));
        }
    }

    // 4. Canonical Headers & Signed Headers
    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(norm_headers.len());
    for (k, v) in &norm_headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    // 5. Canonical Request
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query_string}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());

    // 6. String to Sign
    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, req.region, req.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        req.amz_date, credential_scope, canonical_request_hash
    );

    // 7. Signing Key & Signature
    let signing_key =
        derive_sigv4_signing_key(req.secret_access_key, date_stamp, req.region, req.service)?;
    let sig_bytes = hmac_sha256_raw(&signing_key, string_to_sign.as_bytes())?;
    let signature = hex::encode(sig_bytes);

    let authorization_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        req.access_key_id, credential_scope, signed_headers, signature
    );

    Ok(SigV4SignedOutput {
        canonical_request,
        canonical_request_hash,
        credential_scope,
        string_to_sign,
        signed_headers,
        payload_sha256,
        signature,
        authorization_header,
        amz_date: req.amz_date.to_string(),
    })
}

/// Verifies an incoming `Authorization: AWS4-HMAC-SHA256 ...` header in constant time.
pub fn verify_aws_v4_authorization(
    method: &str,
    canonical_uri: &str,
    query_params: &[(String, String)],
    all_headers: &BTreeMap<String, String>,
    payload: &[u8],
    expected_access_key_id: &str,
    expected_secret_access_key: &str,
) -> Result<bool, EngineError> {
    let Some(auth) = all_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
    else {
        return Ok(false);
    };
    let Some(rest) = auth.trim().strip_prefix("AWS4-HMAC-SHA256 ") else {
        return Ok(false);
    };

    let mut credential = None;
    let mut signed_headers_str = None;
    let mut supplied_sig = None;
    for part in rest.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("Credential=") {
            credential = Some(v.trim());
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed_headers_str = Some(v.trim());
        } else if let Some(v) = p.strip_prefix("Signature=") {
            supplied_sig = Some(v.trim());
        }
    }
    let (Some(cred), Some(sh_str), Some(sig_hex)) = (credential, signed_headers_str, supplied_sig)
    else {
        return Ok(false);
    };

    let cred_parts: Vec<&str> = cred.split('/').collect();
    if cred_parts.len() != 5 || cred_parts.get(4) != Some(&"aws4_request") {
        return Ok(false);
    }
    let akid = cred_parts.first().copied().unwrap_or("");
    let region = cred_parts.get(2).copied().unwrap_or("");
    let service = cred_parts.get(3).copied().unwrap_or("");
    if !crate::nodes_pass3::constant_time_eq(akid.as_bytes(), expected_access_key_id.as_bytes()) {
        return Ok(false);
    }

    let amz_date = all_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-amz-date"))
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    if amz_date.len() < 8 || amz_date.get(..8) != cred_parts.get(1).copied() {
        return Ok(false);
    }

    // Reconstruct strictly the subset of headers named in `SignedHeaders`
    let mut subset = BTreeMap::new();
    for hname in sh_str.split(';') {
        let lower = hname.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if let Some((_, val)) = all_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
        {
            subset.insert(lower, val.clone());
        } else {
            return Ok(false);
        }
    }

    let recomputed = sign_aws_v4(&SigV4Request {
        method,
        canonical_uri,
        query_params,
        headers: &subset,
        payload,
        access_key_id: expected_access_key_id,
        secret_access_key: expected_secret_access_key,
        session_token: None,
        region,
        service,
        amz_date,
    })?;

    Ok(crate::nodes_pass3::constant_time_eq(
        recomputed.signature.as_bytes(),
        sig_hex.to_ascii_lowercase().as_bytes(),
    ))
}
