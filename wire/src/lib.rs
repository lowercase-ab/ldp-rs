//! The pieces of ldp's client protocol that build tools share with
//! `ldp-client`, without its async runtime:
//!
//! - [`tls`]: how a connection string's `?pin=` decides which nodes to trust
//!   (`ldp_client::tls` re-exports it);
//! - [`oneshot`]: one blocking namespace request over a fresh connection,
//!   which the compile-time query macros (`ldp-client-macros`) use to
//!   describe SQL against a live node from nothing but the connection string
//!   (`LDP_SEEDS`), the namespace and a token.

pub mod oneshot;
pub mod tls;
