use crate::{Error, Result, model::Actor};
use prost_types::{Struct, Value, value::Kind};
use serde::Deserialize;
use std::time::Duration;
use tonic::{
    Request,
    client::Grpc,
    codegen::http::uri::PathAndQuery,
    transport::{Channel, Endpoint},
};
use tonic_prost::ProstCodec;
use uuid::Uuid;

// Field numbers/types from the pinned Identity tenant descriptor; permission
// and membership use google.protobuf.Struct, not a typed request.
#[derive(prost::Message)]
struct TenantRequest {
    #[prost(string, repeated, tag = "1")]
    tenant_ids: Vec<String>,
}
#[derive(prost::Message)]
struct TenantInfo {
    #[prost(string, tag = "1")]
    tenant_id: String,
    #[prost(string, tag = "2")]
    name: String,
}
#[derive(prost::Message)]
struct TenantResponse {
    #[prost(message, repeated, tag = "1")]
    tenants: Vec<TenantInfo>,
}

#[derive(Clone)]
pub struct Identity {
    channel: Channel,
    timeout: Duration,
}

impl Identity {
    pub fn new(host: &str, timeout: Duration) -> Result<Self> {
        let channel = Endpoint::from_shared(format!("http://{host}"))
            .map_err(|_| Error::Unavailable)?
            .connect_lazy();
        Ok(Self { channel, timeout })
    }

    async fn call<Q, R>(&self, path: &'static str, msg: Q) -> Result<R>
    where
        Q: prost::Message + Send + Sync + 'static,
        R: prost::Message + Default + Send + Sync + 'static,
    {
        tokio::time::timeout(self.timeout, async {
            let mut grpc = Grpc::new(self.channel.clone());
            grpc.ready().await.map_err(|_| Error::Unavailable)?;
            grpc.unary(
                Request::new(msg),
                PathAndQuery::from_static(path),
                ProstCodec::<Q, R>::default(),
            )
            .await
            .map(|r| r.into_inner())
            .map_err(|_| Error::Unavailable)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }

    async fn boolean(
        &self,
        path: &'static str,
        fields: &[(&str, String)],
        key: &str,
    ) -> Result<bool> {
        let request = Struct {
            fields: fields
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        Value {
                            kind: Some(Kind::StringValue(v.clone())),
                        },
                    )
                })
                .collect(),
        };
        bool_field(&self.call(path, request).await?, key)
    }

    pub(crate) async fn active(&self, a: Actor) -> Result<bool> {
        self.boolean(
            "/tenant.MembershipService/CheckActiveMembership",
            &[
                ("tenant_id", a.tenant.to_string()),
                ("member_id", a.member.to_string()),
            ],
            "active",
        )
        .await
    }

    pub(crate) async fn permission(&self, a: Actor, permission: &str) -> Result<bool> {
        self.boolean(
            "/tenant.PermissionService/CheckPermission",
            &[
                ("tenant_id", a.tenant.to_string()),
                ("role_id", a.role.to_string()),
                ("member_id", a.member.to_string()),
                ("permission", permission.to_string()),
            ],
            "allowed",
        )
        .await
    }

    pub(crate) async fn name(&self, tenant: Uuid) -> Result<String> {
        let id = tenant.to_string();
        let res: TenantResponse = self
            .call(
                "/tenant.TenantService/GetTenantPublicInfo",
                TenantRequest {
                    tenant_ids: vec![id.clone()],
                },
            )
            .await?;
        res.tenants
            .into_iter()
            .find(|x| x.tenant_id == id)
            .map(|x| x.name)
            .ok_or(Error::Unavailable)
    }
}

fn bool_field(response: &Struct, key: &str) -> Result<bool> {
    match response.fields.get(key).and_then(|x| x.kind.as_ref()) {
        Some(Kind::BoolValue(v)) => Ok(*v),
        _ => Err(Error::Unavailable),
    }
}

#[derive(Clone)]
pub struct Academic {
    url: String,
    credential: String,
    client: reqwest::Client,
}

#[derive(Deserialize)]
pub(crate) struct Subject {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub parent_id: Uuid,
    #[serde(default)]
    pub class_name: String,
    #[serde(default)]
    pub student_first_name: String,
    #[serde(default)]
    pub title: String,
}

impl Academic {
    pub fn new(url: &str, credential: &str, timeout: Duration) -> Result<Self> {
        let url = url.trim_end_matches('/');
        let parsed = url::Url::parse(url).map_err(|_| Error::Unavailable)?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || credential.is_empty()
        {
            return Err(Error::Unavailable);
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            url: url.to_owned(),
            credential: credential.to_owned(),
            client,
        })
    }

    pub(crate) async fn context(&self, kind: &str, id: Uuid) -> Result<Subject> {
        let segment = if kind == "report" {
            "reports"
        } else {
            "schedule-requests"
        };
        let mut resp = self
            .client
            .get(format!("{}/internal/chat-context/{segment}/{id}", self.url))
            .header("X-Internal-Service-Credential", &self.credential)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if resp.status().as_u16() == 404 {
            return Err(Error::NotFound);
        }
        if resp.status().as_u16() != 200 {
            return Err(Error::Unavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| Error::Unavailable)? {
            if body.len() + chunk.len() > 16384 {
                return Err(Error::Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        #[derive(Deserialize)]
        struct Envelope {
            data: Subject,
        }
        let envelope: Envelope = serde_json::from_slice(&body).map_err(|_| Error::Unavailable)?;
        Ok(envelope.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_permission_is_unavailable_not_denial() {
        assert_eq!(
            bool_field(&Struct::default(), "allowed"),
            Err(Error::Unavailable)
        );
        for kind in [
            Kind::BoolValue(false),
            Kind::BoolValue(true),
            Kind::StringValue("true".into()),
        ] {
            let expected = match kind {
                Kind::BoolValue(v) => Ok(v),
                _ => Err(Error::Unavailable),
            };
            let response = Struct {
                fields: [("allowed".to_owned(), Value { kind: Some(kind) })].into(),
            };
            assert_eq!(bool_field(&response, "allowed"), expected);
        }
    }
}
