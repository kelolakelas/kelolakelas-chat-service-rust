use crate::{Error, Result, model::Actor};
use axum::http::{HeaderMap, header::AUTHORIZATION};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
struct Header {
    alg: String,
}
#[derive(Deserialize)]
struct Claims {
    user_id: Option<String>,
    tenant_id: Option<String>,
    role_id: Option<String>,
    member_id: Option<String>,
    is_parent: Option<bool>,
    exp: Option<f64>,
    nbf: Option<f64>,
}

/// The actor and the token expiry in whole Unix seconds, when it has one.
pub(crate) fn authenticate_any(
    headers: &HeaderMap,
    secret: &[u8],
    previous_secret: Option<&[u8]>,
) -> Result<(Actor, Option<f64>)> {
    let (scheme, token) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .ok_or(Error::Unauthorized)?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(Error::Unauthorized);
    }
    parse(token, secret)
        .or_else(|| {
            previous_secret
                .filter(|prev| !prev.is_empty() && *prev != secret)
                .and_then(|prev| parse(token, prev))
        })
        .ok_or(Error::Unauthorized)
}

fn parse(token: &str, secret: &[u8]) -> Option<(Actor, Option<f64>)> {
    if secret.is_empty() {
        return None;
    }
    let mut parts = token.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
    let alg = match header.alg.as_str() {
        "HS256" => ring::hmac::HMAC_SHA256,
        "HS384" => ring::hmac::HMAC_SHA384,
        "HS512" => ring::hmac::HMAC_SHA512,
        _ => return None,
    };
    let key = ring::hmac::Key::new(alg, secret);
    ring::hmac::verify(
        &key,
        format!("{h}.{p}").as_bytes(),
        &URL_SAFE_NO_PAD.decode(s).ok()?,
    )
    .ok()?;
    let c: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as f64;
    if c.exp.is_some_and(|v| now >= v.trunc()) || c.nbf.is_some_and(|v| now < v.trunc()) {
        return None;
    }
    let user = Uuid::parse_str(c.user_id.as_deref()?).ok()?;
    let tenant = match c.tenant_id.as_deref().filter(|s| !s.is_empty()) {
        Some(v) => Uuid::parse_str(v).ok()?,
        None => Uuid::nil(),
    };
    let parent = c.is_parent.unwrap_or(false);
    if user.is_nil() || (!parent && tenant.is_nil()) {
        return None;
    }
    let actor = Actor {
        user,
        tenant,
        parent,
        role: c
            .role_id
            .and_then(|s| Uuid::parse_str(&s).ok())
            .unwrap_or_default(),
        member: c
            .member_id
            .and_then(|s| Uuid::parse_str(&s).ok())
            .unwrap_or_default(),
    };
    Some((actor, c.exp.map(f64::trunc)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn sign(c: Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#);
        let p = URL_SAFE_NO_PAD.encode(c.to_string());
        let raw = format!("{h}.{p}");
        let tag = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test-secret"),
            raw.as_bytes(),
        );
        format!("{raw}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }
    #[test]
    fn rejects_bad_signature_expired_and_missing_scope() {
        let user = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let token = sign(json!({"user_id":user,"tenant_id":tenant}));
        assert_eq!(parse(&token, b"test-secret").unwrap().0.tenant, tenant);
        let expiring = sign(json!({"user_id":user,"tenant_id":tenant,"exp":4_000_000_000.9_f64}));
        assert_eq!(parse(&token, b"test-secret").unwrap().1, None);
        assert_eq!(
            parse(&expiring, b"test-secret").unwrap().1,
            Some(4_000_000_000.0)
        );
        assert!(parse(&token, b"wrong").is_none());
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        assert!(authenticate_any(&headers, b"rotated", Some(b"test-secret")).is_ok());
        assert!(authenticate_any(&headers, b"rotated", Some(b"other")).is_err());
        for c in [
            json!({"user_id":user}),
            json!({"user_id":user,"is_parent":true,"exp":1}),
            json!({"user_id":Uuid::nil(),"is_parent":true}),
            json!({"user_id":user,"tenant_id":"invalid","is_parent":true}),
        ] {
            assert!(parse(&sign(c), b"test-secret").is_none());
        }
        assert!(
            parse(
                &sign(json!({"user_id":user,"is_parent":true})),
                b"test-secret"
            )
            .unwrap()
            .0
            .parent
        );
    }
}
