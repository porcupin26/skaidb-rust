//! skaidb authentication and authorization (SPEC §8).
//!
//! - [`crypto`] — SHA-256 / HMAC / PBKDF2 primitives (no external deps),
//! - [`scram`] — SCRAM-SHA-256 credentials and proof verification,
//! - [`rbac`] — role-based access control with inheritance,
//! - [`client_id`] — the MQTT client-id patterns CONNECT is granted on.

pub mod client_id;
pub mod crypto;
pub mod rbac;
pub mod scram;

pub use rbac::{
    privilege_from_name, privilege_name, ClientIdAccess, MqttAclFacts, Object, Privilege, RbacError,
    RoleStore,
};
pub use scram::{random_salt, ScramCredential, DEFAULT_ITERATIONS};
