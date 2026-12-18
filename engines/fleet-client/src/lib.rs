//! Node identity and the Fleet Hub HTTP client for Brigade.
//!
//! This crate is the Rust port of the Python fleet client core
//! (`src/brigade/node.py`, `fleet_home_guard.py`, `fleet_client*.py` and
//! `worklore_client.py`). It reads and writes the same files and speaks the
//! same wire protocol, so a Python and a Rust client can share one node
//! identity, one `fleet.toml` and one hub.
//!
//! | Module | Covers |
//! | --- | --- |
//! | [`node`] | `.brigade/node.toml`: load, create once, never rewrite |
//! | [`home`] | `BRIGADE_HOME`, `fleet.toml`, private token files |
//! | [`transport`] | no proxy, same-origin GET redirects, deadlines, byte limits |
//! | [`client`] | [`FleetClient`]: one hub, its credentials, this node |
//! | [`claims`] | acquire, renew, release, inspect, admission and cleanup |
//! | [`reads`] | `/status`, `/sessions`, `/claims`, `/nodes`, `/preference`, `/events` |
//! | [`sessions`] | `POST /sessions` upsert and end |
//! | [`messages`] | message credential and the `/messages` read paths |
//! | [`policy`] | policy reads and read-only policy actions |
//! | [`worklore`] | `/work` items, queues, events and ownership |
//!
//! The client is async. Build it inside a Tokio runtime with time and IO
//! enabled. A synchronous caller wraps a call in
//! `tokio::runtime::Runtime::block_on`.
//!
//! No error, log line or `Debug` output of this crate contains a credential.
pub mod claims;
pub mod client;
pub mod error;
pub mod home;
pub mod messages;
pub mod node;
pub mod policy;
pub mod reads;
pub mod sessions;
pub mod transport;
pub mod worklore;

pub use claims::{
    ClaimAction, ClaimAdmission, ClaimDecision, ClaimLease, ClaimOptions, ClaimReason, ClaimScope,
    Lease,
};
pub use client::{Credential, FleetClient, JsonObject};
pub use error::{ErrorKind, FleetError, Result};
pub use home::{Env, FleetSettings, Secret, SettingsRequest};
pub use messages::{MessageAuthority, MessageCredential, MessagePage, SentQuery};
pub use node::NodeIdentity;
pub use policy::{PolicyCode, PolicyError};
pub use sessions::{SessionSnapshot, SessionWriteResult};
