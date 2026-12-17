//! Storage infrastructure. Route ownership remains with Python until S5.
pub mod maintenance;
pub mod memory;
pub mod memory_audit;
pub mod memory_verifier_generation;
/// One OS random source for registration tokens, memory ids and message ids.
pub mod platform;
pub mod policy;
pub mod policy_doc;
pub mod policy_write;
pub mod read;
pub mod schema;
pub mod writer;

// S9 route and observation infrastructure.
pub mod modes;
pub mod shadow;
pub mod telemetry;

// S5 and S7 native route domains.
pub mod claims;
pub mod messages;
pub mod verify_cas;
pub mod verify_cas_route;
pub mod wire;
pub mod worklore;
