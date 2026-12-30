//! Local REST and WebSocket port. The existing Go migrations own the shared schema.

mod auth;
mod http;
mod hub;
mod internal;
mod limits;
mod model;
mod peers;
mod push;
mod redis_bus;
#[cfg(test)]
mod redis_integration;
mod serve;
mod service;
mod store;
mod ticket;
mod ws;

pub use http::{router, router_with_previous};
pub use limits::{Clock, Limited, Limits, track};
pub use peers::{Academic, Identity};
pub use push::{PushConfig, PushWorker};
pub use redis_bus::RedisBus;
pub use serve::serve;
pub use service::Service;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    PaymentLinkInactive,
    Unauthorized,
    NotFound,
    Forbidden,
    Unavailable,
    Internal,
}

impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self::Internal
    }
}

type Result<T> = std::result::Result<T, Error>;
