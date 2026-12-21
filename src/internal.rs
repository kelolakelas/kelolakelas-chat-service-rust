//! Input and proof contracts for the credential-only Chat writes.
use crate::{Error, Result};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) struct PaymentLinkInput {
    pub request_id: Uuid,
    pub tenant_id: Uuid,
    pub parent_user_id: Uuid,
    pub transaction_id: Uuid,
    pub checkout_session_url: String,
    pub invoice_expires_at: OffsetDateTime,
}

impl PaymentLinkInput {
    pub fn validate(&self, now: OffsetDateTime) -> Result<()> {
        if [
            self.request_id,
            self.tenant_id,
            self.parent_user_id,
            self.transaction_id,
        ]
        .iter()
        .any(Uuid::is_nil)
            || self.invoice_expires_at
                == OffsetDateTime::parse(
                    "0001-01-01T00:00:00Z",
                    &time::format_description::well_known::Rfc3339,
                )
                .expect("Go zero time")
        {
            return Err(Error::Invalid);
        }
        if self.invoice_expires_at <= now {
            return Err(Error::PaymentLinkInactive);
        }
        if !valid_checkout_url(&self.checkout_session_url) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

fn valid_checkout_url(raw: &str) -> bool {
    // Check the original bytes: WHATWG URL parsing normalizes some malformed
    // inputs (including padded URLs and empty userinfo). The stored text must
    // remain the original caller URL, not a normalized URL.
    if raw.len() > 1800 || raw.trim() != raw || raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    // Go net/url rejects malformed percent escapes in the path and fragment,
    // but preserves RawQuery without decoding it.
    let (without_fragment, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let path = without_fragment
        .split_once('?')
        .map_or(without_fragment, |(p, _)| p);
    if [path, fragment].iter().any(|s| {
        let bytes = s.as_bytes();
        bytes.iter().enumerate().any(|(i, b)| {
            *b == b'%'
                && !bytes
                    .get(i + 1..i + 3)
                    .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
    }) {
        return false;
    }
    url::Url::parse(raw).is_ok_and(|url| {
        url.host_str().is_some() && url.username().is_empty() && url.password().is_none()
    })
}

pub(crate) struct LifecycleInput {
    pub event_id: Uuid,
    pub request_id: Uuid,
    pub tenant_id: Uuid,
    pub parent_id: Uuid,
}

impl LifecycleInput {
    pub fn validate(&self) -> Result<()> {
        if [
            self.event_id,
            self.request_id,
            self.tenant_id,
            self.parent_id,
        ]
        .iter()
        .any(Uuid::is_nil)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

// Academic's persisted projection is the sole authority for actor, version,
// text, and the optional deadline. The caller supplies only identifiers.
#[derive(Debug, Deserialize)]
pub(crate) struct LifecycleProof {
    pub id: Uuid,
    pub request_id: Uuid,
    pub version: i64,
    pub kind: String,
    pub tenant_id: Uuid,
    pub parent_id: Uuid,
    pub actor_user_id: Uuid,
    pub actor_kind: String,
    pub class_name: String,
    pub student_first_name: String,
    pub body: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub invoice_expires_at: Option<OffsetDateTime>,
}

impl LifecycleProof {
    pub fn validate(&self, input: &LifecycleInput) -> Result<()> {
        if self.id != input.event_id
            || self.request_id != input.request_id
            || self.tenant_id != input.tenant_id
            || self.parent_id != input.parent_id
            || self.actor_user_id.is_nil()
            || self.version < 0
            || self.body.trim().is_empty()
            || self.body.chars().count() > 8192
        {
            return Err(Error::NotFound);
        }
        let parent = self.actor_kind == "parent" && self.actor_user_id == self.parent_id;
        let member = self.actor_kind == "member";
        let valid = match self.kind.as_str() {
            "created" => parent && self.invoice_expires_at.is_none(),
            "approved" => member,
            "recommendation_accepted" => parent,
            "rejected" => member && self.invoice_expires_at.is_none(),
            _ => false,
        };
        if !valid {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub fn validate_refresh(&self, input: &LifecycleInput, original: &Self) -> Result<()> {
        self.validate(input)?;
        if self.kind != original.kind
            || self.actor_kind != original.actor_kind
            || self.actor_user_id != original.actor_user_id
            || self.version != original.version
        {
            return Err(Error::NotFound);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_keeps_input_and_rejects_credentials() {
        for raw in [
            "https://pay.example.test/a?ref=y2",
            "http://localhost:8080/a",
            "https://example.test/a%20b?x=%",
        ] {
            assert!(valid_checkout_url(raw));
        }
        for raw in [
            "",
            "ftp://example.test/",
            " https://example.test",
            "https://@example.test",
            "https://user:pass@example.test",
            "https:///example.test",
            "http://",
            "https://example.test\n/a",
            "https://example.test/%",
            "https://example.test/a#%zz",
        ] {
            assert!(!valid_checkout_url(raw), "{raw:?}");
        }
        assert!(!valid_checkout_url(&format!(
            "https://example.test/{}",
            "a".repeat(1800)
        )));
    }

    #[test]
    fn refreshed_projection_may_change_body_and_expiry_but_not_identity() {
        let input = LifecycleInput {
            event_id: Uuid::new_v4(),
            request_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            parent_id: Uuid::new_v4(),
        };
        let make = || LifecycleProof {
            id: input.event_id,
            request_id: input.request_id,
            version: 1,
            kind: "approved".into(),
            tenant_id: input.tenant_id,
            parent_id: input.parent_id,
            actor_user_id: input.parent_id,
            actor_kind: "member".into(),
            class_name: "Class".into(),
            student_first_name: "Ana".into(),
            body: "Link".into(),
            invoice_expires_at: Some(OffsetDateTime::now_utc()),
        };
        let original = make();
        let mut current = make();
        current.body = "Expired".into();
        current.invoice_expires_at = None;
        assert_eq!(current.validate_refresh(&input, &original), Ok(()));
        current.version += 1;
        assert_eq!(
            current.validate_refresh(&input, &original),
            Err(Error::NotFound)
        );
        current.version = original.version;
        current.tenant_id = Uuid::new_v4();
        assert_eq!(
            current.validate_refresh(&input, &original),
            Err(Error::NotFound)
        );
        current.tenant_id = original.tenant_id;
        current.actor_user_id = Uuid::new_v4();
        assert_eq!(
            current.validate_refresh(&input, &original),
            Err(Error::NotFound)
        );
    }
}
