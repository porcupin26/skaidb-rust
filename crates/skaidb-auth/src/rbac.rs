//! Role-based access control (SPEC §8.2).
//!
//! Privileges are granted to roles on objects (the whole cluster, or a specific
//! table). Roles inherit privileges from roles granted to them. A role holding
//! `Admin` on the global object is a superuser. Granularity is keyspace/table;
//! row- and column-level control is a later phase.

use std::collections::{BTreeMap, BTreeSet};

use crate::client_id;

/// An access privilege (SPEC §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Privilege {
    Select,
    Insert,
    Update,
    Delete,
    Create,
    Drop,
    Grant,
    /// Read-only control-plane introspection (`SHOW CLUSTER`, `SHOW CONFIG`,
    /// `SHOW SLOW QUERIES`, and the matching read-only HTTP admin endpoints):
    /// lets an application role report cluster health and its effective
    /// config without an admin credential. Never authorizes a mutation.
    Monitor,
    /// See the advisor's findings: on a database, that database's own
    /// advice; on `*`, every category (host and suspected-bug findings
    /// included). Any privilege on a database already shows its advice;
    /// this one grants the view without granting the data.
    Advisor,
    /// MQTT: publish to topics matching a granted filter.
    Publish,
    /// MQTT: subscribe with filters covered by a granted filter.
    Subscribe,
    /// MQTT: connect under the client ids a granted pattern admits
    /// ([`Object::MqttClient`]); on [`Object::Global`], under every id.
    /// What a grant admits it also reserves from roles holding none
    /// ([`RoleStore::client_id_access`]).
    Connect,
    /// `CALL` a stored procedure. Held on the procedure (or on its
    /// database); it authorizes the CALL itself, never what the body does —
    /// the body's own footprint is checked against the invoker on top of it.
    Execute,
    /// Use the business-intelligence app on a BI node (`/bi`). Held on
    /// [`Object::Global`].
    ///
    /// Separate from `SELECT` because the two answer different questions.
    /// A role granted SELECT on a table may read it through a driver
    /// without being someone who should have an analytics console, a
    /// saved-query library and a dashboard on a shared node; and a role
    /// that should have all that still reads exactly the tables its SELECT
    /// grants allow — this privilege opens the door, it does not widen the
    /// room.
    Bi,
    /// Full control (superuser when held on [`Object::Global`]).
    Admin,
}

/// The object a privilege applies to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Object {
    /// The whole cluster — a grant here covers every table.
    Global,
    /// A specific table by name.
    Table(String),
    /// Every table in one database. The store matches objects exactly; the
    /// enforcement layer widens a table check to its database (it knows the
    /// session's database, the store does not).
    Database(String),
    /// An MQTT topic filter (`home/#`). Matching uses MQTT wildcard
    /// semantics in the enforcement layer (the store matches exactly);
    /// topic grants are NOT database-scoped — topics aren't.
    MqttTopic(String),
    /// A stored procedure by its canonical internal name. Like a table, the
    /// enforcement layer widens a procedure check to its database, so
    /// `GRANT EXECUTE ON DATABASE app` covers every procedure in `app`.
    Procedure(String),
    /// One column of a table — `GRANT SELECT (a, b) ON t` stores one of
    /// these per column. The store never matches a table check against
    /// it: the enforcement layer asks [`RoleStore::columns`] for the set a
    /// role holds and compares it to the columns a statement references
    /// (a table- or database-level grant covers every column and wins
    /// first).
    Column { table: String, column: String },
    /// An MQTT client-id pattern ([`crate::client_id`]). Only a
    /// [`Privilege::Connect`] grant on it admits or reserves ids; the store
    /// keeps an index of those ([`RoleStore::client_id_access`]).
    MqttClient(String),
}

#[derive(Debug, Clone, Default)]
struct Role {
    grants: BTreeMap<Object, BTreeSet<Privilege>>,
    inherits: BTreeSet<String>,
}

/// Canonical lowercase name of a privilege (stable storage/wire form).
pub fn privilege_name(p: Privilege) -> &'static str {
    match p {
        Privilege::Select => "select",
        Privilege::Insert => "insert",
        Privilege::Update => "update",
        Privilege::Delete => "delete",
        Privilege::Create => "create",
        Privilege::Drop => "drop",
        Privilege::Grant => "grant",
        Privilege::Monitor => "monitor",
        Privilege::Advisor => "advisor",
        Privilege::Publish => "publish",
        Privilege::Subscribe => "subscribe",
        Privilege::Connect => "connect",
        Privilege::Execute => "execute",
        Privilege::Bi => "bi",
        Privilege::Admin => "admin",
    }
}

/// Parse a privilege from its canonical name (case-insensitive).
pub fn privilege_from_name(s: &str) -> Option<Privilege> {
    Some(match s.to_ascii_lowercase().as_str() {
        "select" => Privilege::Select,
        "insert" => Privilege::Insert,
        "update" => Privilege::Update,
        "delete" => Privilege::Delete,
        "create" => Privilege::Create,
        "drop" => Privilege::Drop,
        "grant" => Privilege::Grant,
        "monitor" => Privilege::Monitor,
        "advisor" => Privilege::Advisor,
        "publish" => Privilege::Publish,
        "subscribe" => Privilege::Subscribe,
        "connect" => Privilege::Connect,
        "execute" => Privilege::Execute,
        "bi" => Privilege::Bi,
        "admin" => Privilege::Admin,
        _ => return None,
    })
}

/// Errors from RBAC operations.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RbacError {
    #[error("role {0:?} does not exist")]
    NoSuchRole(String),
    #[error("role {0:?} already exists")]
    RoleExists(String),
}

/// How a role stands with one MQTT client id
/// ([`RoleStore::client_id_access`]): a catalog fact. Whether that lets it
/// use the id is [`ClientIdAccess::allows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIdAccess {
    /// It holds CONNECT on `*`, or ADMIN on `*`, directly or inherited:
    /// every id.
    Unrestricted,
    /// One of its client-id patterns but `'*'` admits the id.
    Granted,
    /// Only its `'*'` admits the id: one that no grant reserves. That is
    /// exactly what a role holding no client-id grant may use, so it is
    /// not a grant OF the id ([`ClientIdAccess::by_grant`]).
    AnyUnreserved,
    /// It holds client-id patterns, and none admits the id.
    NotGranted,
    /// It holds none. `reserved`: a grant admits the id to a role that
    /// holds it ([`RoleStore::client_id_access`]).
    NoGrants { reserved: bool },
}

impl ClientIdAccess {
    /// Whether the role may use the id: a role holding client-id grants
    /// uses the ids they admit, and a role holding none any id no grant
    /// reserves.
    pub fn allows(self) -> bool {
        match self {
            ClientIdAccess::Unrestricted | ClientIdAccess::Granted | ClientIdAccess::AnyUnreserved => {
                true
            }
            ClientIdAccess::NotGranted => false,
            ClientIdAccess::NoGrants { reserved } => !reserved,
        }
    }

    /// Whether a grant gives the role the id — one of its patterns but
    /// `'*'`, or CONNECT or ADMIN on `*` — rather than a rule that admits
    /// any id no grant reserves: that of a role holding none (`NoGrants`),
    /// and a bare `'*'` (`AnyUnreserved`), which admits the same ids. Only
    /// such a role's CONNECT displaces another user's session under the id.
    pub fn by_grant(self) -> bool {
        matches!(self, ClientIdAccess::Unrestricted | ClientIdAccess::Granted)
    }
}

/// What the MQTT broker decides a connection by, read from one store at
/// once ([`RoleStore::mqtt_acl_facts`]) — so under one engine hold, all of
/// it as of one state of the grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttAclFacts {
    /// The role is in the store.
    pub role_exists: bool,
    /// Its topic filters for PUBLISH ([`RoleStore::mqtt_filters`]), possibly
    /// none; `None` when it holds ADMIN or PUBLISH on `*`.
    pub publish: Option<Vec<String>>,
    /// Its topic filters for SUBSCRIBE, likewise.
    pub subscribe: Option<Vec<String>>,
    /// Its verdict for the client id asked about; `None` when none was.
    pub client: Option<ClientIdAccess>,
    /// The roles generation of the store these were read from, read under
    /// the same hold — exactly the state they are as of. The engine's
    /// (`Database::roles_generation`, which moves only while it holds its
    /// lock exclusively); 0 from a bare [`RoleStore`], which keeps none.
    pub generation: u64,
}

/// An in-memory set of roles and their grants.
#[derive(Debug, Clone, Default)]
pub struct RoleStore {
    roles: BTreeMap<String, Role>,
    /// Literal client-id patterns ([`client_id::is_literal`]) → the roles
    /// granted CONNECT on them directly.
    client_literal: BTreeMap<String, BTreeSet<String>>,
    /// The other client-id patterns but [`client_id::ANY`] — a `*`, or a
    /// leading `%u` — → the roles granted CONNECT on them directly.
    client_wild: BTreeMap<String, BTreeSet<String>>,
}

impl RoleStore {
    pub fn new() -> Self {
        RoleStore::default()
    }

    /// Create a role. Errors if it already exists.
    pub fn create_role(&mut self, name: &str) -> Result<(), RbacError> {
        if self.roles.contains_key(name) {
            return Err(RbacError::RoleExists(name.to_string()));
        }
        self.roles.insert(name.to_string(), Role::default());
        Ok(())
    }

    /// Create a superuser role (holds `Admin` on the global object). Used to
    /// bootstrap the configured superuser on first start (SPEC §8.2).
    pub fn create_superuser(&mut self, name: &str) {
        let role = self.roles.entry(name.to_string()).or_default();
        role.grants
            .entry(Object::Global)
            .or_default()
            .insert(Privilege::Admin);
    }

    pub fn drop_role(&mut self, name: &str) -> Result<(), RbacError> {
        let role = self
            .roles
            .remove(name)
            .ok_or_else(|| RbacError::NoSuchRole(name.to_string()))?;
        for (object, privs) in &role.grants {
            if let Object::MqttClient(pattern) = object {
                if privs.contains(&Privilege::Connect) {
                    self.unindex_client(pattern, name);
                }
            }
        }
        Ok(())
    }

    pub fn role_exists(&self, name: &str) -> bool {
        self.roles.contains_key(name)
    }

    /// Grant `privilege` on `object` to `role`.
    pub fn grant(
        &mut self,
        role: &str,
        privilege: Privilege,
        object: Object,
    ) -> Result<(), RbacError> {
        let r = self
            .roles
            .get_mut(role)
            .ok_or_else(|| RbacError::NoSuchRole(role.to_string()))?;
        let pattern = match (&object, privilege) {
            (Object::MqttClient(p), Privilege::Connect) => Some(p.clone()),
            _ => None,
        };
        r.grants.entry(object).or_default().insert(privilege);
        if let Some(pattern) = pattern {
            if let Some(index) = self.client_index(&pattern) {
                index.entry(pattern).or_default().insert(role.to_string());
            }
        }
        Ok(())
    }

    /// Revoke `privilege` on `object` from `role` (direct grants only).
    pub fn revoke(
        &mut self,
        role: &str,
        privilege: Privilege,
        object: &Object,
    ) -> Result<(), RbacError> {
        let r = self
            .roles
            .get_mut(role)
            .ok_or_else(|| RbacError::NoSuchRole(role.to_string()))?;
        let removed = r
            .grants
            .get_mut(object)
            .is_some_and(|set| set.remove(&privilege));
        if let (true, Privilege::Connect, Object::MqttClient(pattern)) =
            (removed, privilege, object)
        {
            self.unindex_client(pattern, role);
        }
        Ok(())
    }

    /// The index `pattern`'s direct CONNECT holders are kept in; none for
    /// [`client_id::ANY`], which reserves nothing.
    fn client_index(&mut self, pattern: &str) -> Option<&mut BTreeMap<String, BTreeSet<String>>> {
        if pattern == client_id::ANY {
            None
        } else if client_id::is_literal(pattern) {
            Some(&mut self.client_literal)
        } else {
            Some(&mut self.client_wild)
        }
    }

    fn unindex_client(&mut self, pattern: &str, role: &str) {
        if let Some(index) = self.client_index(pattern) {
            if let Some(holders) = index.get_mut(pattern) {
                holders.remove(role);
                if holders.is_empty() {
                    index.remove(pattern);
                }
            }
        }
    }

    /// Grant membership: `member` inherits everything `parent` can do.
    pub fn grant_role(&mut self, member: &str, parent: &str) -> Result<(), RbacError> {
        if !self.roles.contains_key(parent) {
            return Err(RbacError::NoSuchRole(parent.to_string()));
        }
        let m = self
            .roles
            .get_mut(member)
            .ok_or_else(|| RbacError::NoSuchRole(member.to_string()))?;
        m.inherits.insert(parent.to_string());
        Ok(())
    }

    /// Remove a role-inheritance edge. Missing role/edge is a no-op.
    pub fn revoke_role(&mut self, member: &str, parent: &str) {
        if let Some(m) = self.roles.get_mut(member) {
            m.inherits.remove(parent);
        }
    }

    /// Every `(role, privilege, object)` grant plus `(role, "ROLE", parent)`
    /// inheritance edge — the `SHOW GRANTS` view.
    pub fn grants(&self, only: Option<&str>) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for (name, role) in &self.roles {
            if only.is_some_and(|o| o != name) {
                continue;
            }
            for (object, privs) in &role.grants {
                for p in privs {
                    out.push((
                        name.clone(),
                        privilege_name(*p).to_string(),
                        match object {
                            Object::Global => "*".to_string(),
                            Object::Table(t) => t.clone(),
                            Object::Database(d) => format!("db:{d}"),
                            Object::MqttTopic(f) => format!("topic:{f}"),
                            Object::Procedure(p) => format!("proc:{p}"),
                            Object::Column { table, column } => {
                                format!("col:{table}\u{1e}{column}")
                            }
                            Object::MqttClient(p) => format!("client:{p}"),
                        },
                    ));
                }
            }
            for parent in &role.inherits {
                out.push((name.clone(), "ROLE".to_string(), parent.clone()));
            }
        }
        out
    }

    /// Whether `role` may perform `privilege` on `object`, following role
    /// inheritance. `Admin`-on-global is a superuser; a privilege granted on
    /// the global object covers every table.
    pub fn has_privilege(&self, role: &str, privilege: Privilege, object: &Object) -> bool {
        let mut visited = BTreeSet::new();
        self.check(role, privilege, object, &mut visited)
    }

    /// Every MQTT topic filter granted to `role` (directly or inherited)
    /// for `privilege`. The MQTT enforcement layer wildcard-matches these;
    /// an empty result means the role has no topic ACLs configured.
    pub fn mqtt_filters(&self, role: &str, privilege: Privilege) -> Vec<String> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        self.collect_mqtt_filters(role, privilege, &mut visited, &mut out);
        out.sort();
        out.dedup();
        out
    }

    /// Every MQTT client-id pattern `role` holds CONNECT on, directly or
    /// inherited (sorted, deduplicated). Empty: it holds no client-id grant
    /// (CONNECT on `*` is [`RoleStore::client_id_access`]'s first question,
    /// not a pattern).
    pub fn mqtt_client_patterns(&self, role: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        self.collect_client_patterns(role, &mut visited, &mut out);
        out.sort();
        out.dedup();
        out
    }

    /// How `role` stands with the MQTT client id `client_id`:
    ///
    /// 1. CONNECT or ADMIN on `*` (directly or inherited): `Unrestricted`;
    /// 2. no client-id pattern: `NoGrants`, `reserved` when a grant
    ///    reserves the id;
    /// 3. one of its patterns but `'*'` admits the id, its own name standing
    ///    for `%u`: `Granted`;
    /// 4. it holds `'*'` and no grant reserves the id: `AnyUnreserved`;
    /// 5. otherwise `NotGranted`.
    ///
    /// A grant reserves the ids it admits: a pattern without `%u` (but
    /// `'*'`, which reserves nothing) every id it admits, whether or not
    /// any role holds it through another; a `%u` pattern each id it admits
    /// for a role `N` that holds it (directly or inherited), `N` standing
    /// for `%u`. `ON *` reserves nothing.
    pub fn client_id_access(&self, role: &str, client_id: &str) -> ClientIdAccess {
        if self.has_privilege(role, Privilege::Connect, &Object::Global) {
            return ClientIdAccess::Unrestricted;
        }
        let patterns = self.mqtt_client_patterns(role);
        if patterns.is_empty() {
            return ClientIdAccess::NoGrants {
                reserved: self.client_id_reserved(client_id),
            };
        }
        if patterns
            .iter()
            .any(|p| p != client_id::ANY && client_id::admits(p, role, client_id))
        {
            return ClientIdAccess::Granted;
        }
        if patterns.iter().any(|p| p == client_id::ANY) && !self.client_id_reserved(client_id) {
            return ClientIdAccess::AnyUnreserved;
        }
        ClientIdAccess::NotGranted
    }

    /// Whether a client-id grant reserves `client_id`
    /// ([`RoleStore::client_id_access`]): a literal one naming it, a `*`
    /// pattern admitting it, or a `%u` pattern admitting it for a role that
    /// holds that pattern. O(log L + (W + U) × len), plus an inheritance
    /// walk for each `%u` candidate that is a role.
    fn client_id_reserved(&self, client_id: &str) -> bool {
        self.client_literal.contains_key(client_id)
            || self.client_wild.iter().any(|(pattern, holders)| {
                if pattern.starts_with(client_id::USER) {
                    client_id::role_candidates(pattern, client_id)
                        .any(|n| self.holds_any(n, holders))
                } else {
                    client_id::admits(pattern, "", client_id)
                }
            })
    }

    /// `role` is one of `holders`, or inherits from one (cycle-guarded).
    fn holds_any(&self, role: &str, holders: &BTreeSet<String>) -> bool {
        if holders.contains(role) {
            return true;
        }
        if !self.roles.contains_key(role) {
            return false;
        }
        let mut visited = BTreeSet::new();
        self.holds_any_from(role, holders, &mut visited)
    }

    fn holds_any_from(
        &self,
        role: &str,
        holders: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if !visited.insert(role.to_string()) {
            return false;
        }
        if holders.contains(role) {
            return true;
        }
        self.roles.get(role).is_some_and(|r| {
            r.inherits
                .iter()
                .any(|parent| self.holds_any_from(parent, holders, visited))
        })
    }

    /// Everything the MQTT broker decides a connection of `role` by — the
    /// role's existence, its topic grants of each kind and, for
    /// `client_id`, its verdict ([`RoleStore::client_id_access`]) — from
    /// this store at once. `generation` 0: the store keeps none (its
    /// owner's is filled in by `Database::mqtt_acl_facts`).
    pub fn mqtt_acl_facts(&self, role: &str, client_id: Option<&str>) -> MqttAclFacts {
        let topics = |privilege| {
            (!self.has_privilege(role, privilege, &Object::Global))
                .then(|| self.mqtt_filters(role, privilege))
        };
        MqttAclFacts {
            role_exists: self.role_exists(role),
            publish: topics(Privilege::Publish),
            subscribe: topics(Privilege::Subscribe),
            client: client_id.map(|id| self.client_id_access(role, id)),
            generation: 0,
        }
    }

    /// Every column of `table` on which `role` holds `privilege` through
    /// a column-level grant, directly or inherited. Empty when it holds
    /// none — a table- or database-level grant is a different question
    /// ([`RoleStore::has_privilege`]), asked first by the enforcement
    /// layer.
    pub fn columns(&self, role: &str, privilege: Privilege, table: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut visited = BTreeSet::new();
        self.collect_columns(role, privilege, table, &mut visited, &mut out);
        out
    }

    fn collect_columns(
        &self,
        role: &str,
        privilege: Privilege,
        table: &str,
        visited: &mut BTreeSet<String>,
        out: &mut BTreeSet<String>,
    ) {
        if !visited.insert(role.to_string()) {
            return;
        }
        let Some(r) = self.roles.get(role) else {
            return;
        };
        for (obj, privs) in &r.grants {
            if let Object::Column { table: t, column } = obj {
                if t == table && privs.contains(&privilege) {
                    out.insert(column.clone());
                }
            }
        }
        for parent in r.inherits.clone() {
            self.collect_columns(&parent, privilege, table, visited, out);
        }
    }

    fn collect_client_patterns(
        &self,
        role: &str,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if !visited.insert(role.to_string()) {
            return;
        }
        let Some(r) = self.roles.get(role) else {
            return;
        };
        for (obj, privs) in &r.grants {
            if let Object::MqttClient(p) = obj {
                if privs.contains(&Privilege::Connect) {
                    out.push(p.clone());
                }
            }
        }
        for parent in &r.inherits {
            self.collect_client_patterns(parent, visited, out);
        }
    }

    fn collect_mqtt_filters(
        &self,
        role: &str,
        privilege: Privilege,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if !visited.insert(role.to_string()) {
            return;
        }
        let Some(r) = self.roles.get(role) else {
            return;
        };
        for (obj, privs) in &r.grants {
            if let Object::MqttTopic(f) = obj {
                if privs.contains(&privilege) {
                    out.push(f.clone());
                }
            }
        }
        for parent in r.inherits.clone() {
            self.collect_mqtt_filters(&parent, privilege, visited, out);
        }
    }

    fn check(
        &self,
        role: &str,
        privilege: Privilege,
        object: &Object,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if !visited.insert(role.to_string()) {
            return false; // cycle guard
        }
        let Some(r) = self.roles.get(role) else {
            return false;
        };

        // Superuser: Admin on the global object grants everything.
        if grants_contains(&r.grants, &Object::Global, Privilege::Admin) {
            return true;
        }
        // Direct privilege on the object, or the same privilege granted globally.
        if grants_contains(&r.grants, object, privilege)
            || grants_contains(&r.grants, &Object::Global, privilege)
        {
            return true;
        }
        // Admin on the specific object also implies the privilege.
        if grants_contains(&r.grants, object, Privilege::Admin) {
            return true;
        }
        // Inherited roles.
        r.inherits
            .iter()
            .any(|parent| self.check(parent, privilege, object, visited))
    }
}

fn grants_contains(
    grants: &BTreeMap<Object, BTreeSet<Privilege>>,
    object: &Object,
    privilege: Privilege,
) -> bool {
    grants
        .get(object)
        .is_some_and(|set| set.contains(&privilege))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(name: &str) -> Object {
        Object::Table(name.to_string())
    }

    #[test]
    fn direct_grant() {
        let mut s = RoleStore::new();
        s.create_role("reader").unwrap();
        s.grant("reader", Privilege::Select, table("users"))
            .unwrap();
        assert!(s.has_privilege("reader", Privilege::Select, &table("users")));
        assert!(!s.has_privilege("reader", Privilege::Insert, &table("users")));
        assert!(!s.has_privilege("reader", Privilege::Select, &table("orders")));
    }

    #[test]
    fn superuser_can_do_anything() {
        let mut s = RoleStore::new();
        s.create_superuser("admin");
        assert!(s.has_privilege("admin", Privilege::Drop, &table("anything")));
        assert!(s.has_privilege("admin", Privilege::Select, &Object::Global));
    }

    #[test]
    fn global_grant_covers_all_tables() {
        let mut s = RoleStore::new();
        s.create_role("auditor").unwrap();
        s.grant("auditor", Privilege::Select, Object::Global)
            .unwrap();
        assert!(s.has_privilege("auditor", Privilege::Select, &table("a")));
        assert!(s.has_privilege("auditor", Privilege::Select, &table("b")));
        assert!(!s.has_privilege("auditor", Privilege::Insert, &table("a")));
    }

    #[test]
    fn inheritance_chains() {
        let mut s = RoleStore::new();
        s.create_role("base").unwrap();
        s.create_role("mid").unwrap();
        s.create_role("user").unwrap();
        s.grant("base", Privilege::Select, table("t")).unwrap();
        s.grant_role("mid", "base").unwrap();
        s.grant_role("user", "mid").unwrap();
        assert!(s.has_privilege("user", Privilege::Select, &table("t")));
    }

    #[test]
    fn inheritance_cycle_is_safe() {
        let mut s = RoleStore::new();
        s.create_role("a").unwrap();
        s.create_role("b").unwrap();
        s.grant_role("a", "b").unwrap();
        s.grant_role("b", "a").unwrap();
        // No privilege granted anywhere → false, and no infinite loop.
        assert!(!s.has_privilege("a", Privilege::Select, &table("t")));
    }

    #[test]
    fn database_grants_are_exact_objects() {
        let mut s = RoleStore::new();
        s.create_role("analyst").unwrap();
        s.grant("analyst", Privilege::Select, Object::Database("sales".into()))
            .unwrap();
        assert!(s.has_privilege(
            "analyst",
            Privilege::Select,
            &Object::Database("sales".into())
        ));
        assert!(!s.has_privilege(
            "analyst",
            Privilege::Select,
            &Object::Database("hr".into())
        ));
        // The store matches objects exactly; widening a table check to its
        // database happens at the enforcement layer.
        assert!(!s.has_privilege("analyst", Privilege::Select, &table("orders")));
        // A global grant still covers database objects.
        s.grant("analyst", Privilege::Insert, Object::Global).unwrap();
        assert!(s.has_privilege(
            "analyst",
            Privilege::Insert,
            &Object::Database("hr".into())
        ));
    }

    #[test]
    fn revoke_removes_privilege() {
        let mut s = RoleStore::new();
        s.create_role("r").unwrap();
        s.grant("r", Privilege::Insert, table("t")).unwrap();
        assert!(s.has_privilege("r", Privilege::Insert, &table("t")));
        s.revoke("r", Privilege::Insert, &table("t")).unwrap();
        assert!(!s.has_privilege("r", Privilege::Insert, &table("t")));
    }

    #[test]
    fn errors_on_missing_roles() {
        let mut s = RoleStore::new();
        assert_eq!(
            s.grant("ghost", Privilege::Select, Object::Global),
            Err(RbacError::NoSuchRole("ghost".into()))
        );
        s.create_role("dup").unwrap();
        assert_eq!(
            s.create_role("dup"),
            Err(RbacError::RoleExists("dup".into()))
        );
    }

    /// Column grants accumulate per (role, privilege, table) across
    /// inheritance, never satisfy a table check, and revoke one column at a
    /// time.
    #[test]
    fn column_grants_collect_without_widening_to_the_table() {
        let mut s = RoleStore::new();
        s.create_role("base").unwrap();
        s.create_role("analyst").unwrap();
        let col = |c: &str| Object::Column {
            table: "t".into(),
            column: c.into(),
        };
        s.grant("base", Privilege::Select, col("a")).unwrap();
        s.grant("analyst", Privilege::Select, col("b")).unwrap();
        s.grant("analyst", Privilege::Update, col("b")).unwrap();
        s.grant_role("analyst", "base").unwrap();
        let names = |set: BTreeSet<String>| set.into_iter().collect::<Vec<_>>();
        assert_eq!(names(s.columns("analyst", Privilege::Select, "t")), ["a", "b"]);
        assert_eq!(names(s.columns("analyst", Privilege::Update, "t")), ["b"]);
        assert!(s.columns("analyst", Privilege::Select, "other").is_empty());
        assert!(!s.has_privilege("analyst", Privilege::Select, &table("t")));
        s.revoke("analyst", Privilege::Select, &col("b")).unwrap();
        assert_eq!(names(s.columns("analyst", Privilege::Select, "t")), ["a"]);
        assert!(s
            .grants(Some("base"))
            .iter()
            .any(|(_, p, o)| p == "select" && o == "col:t\u{1e}a"));
    }

    fn client(pattern: &str) -> Object {
        Object::MqttClient(pattern.to_string())
    }

    fn roles(names: &[&str]) -> RoleStore {
        let mut s = RoleStore::new();
        for name in names {
            s.create_role(name).unwrap();
        }
        s
    }

    use ClientIdAccess::{AnyUnreserved, Granted, NoGrants, NotGranted, Unrestricted};

    #[test]
    fn client_id_grants_confine_their_holders() {
        let mut s = roles(&["sensors", "ann", "ops", "root", "nobody"]);
        s.grant("sensors", Privilege::Connect, client("sensor-*")).unwrap();
        s.grant_role("ann", "sensors").unwrap();
        s.grant("ops", Privilege::Connect, Object::Global).unwrap();
        s.grant("root", Privilege::Admin, Object::Global).unwrap();
        for role in ["sensors", "ann"] {
            assert_eq!(s.client_id_access(role, "sensor-1"), Granted, "{role}");
            assert_eq!(s.client_id_access(role, "x"), NotGranted, "{role}");
            assert_eq!(s.mqtt_client_patterns(role), ["sensor-*"], "{role}");
        }
        for role in ["ops", "root"] {
            assert_eq!(s.client_id_access(role, "sensor-1"), Unrestricted, "{role}");
            assert_eq!(s.client_id_access(role, "x"), Unrestricted, "{role}");
        }
        assert!(Granted.allows() && Unrestricted.allows() && AnyUnreserved.allows() && !NotGranted.allows());
        assert!(NoGrants { reserved: false }.allows() && !NoGrants { reserved: true }.allows());
        // A grant gives the id; the rule for a role holding none admits an
        // unreserved one, but by no grant — and so does a bare `'*'`, which
        // admits exactly the same ids.
        assert!(Granted.by_grant() && Unrestricted.by_grant());
        assert!(!NotGranted.by_grant() && !AnyUnreserved.by_grant());
        assert!(!NoGrants { reserved: false }.by_grant() && !NoGrants { reserved: true }.by_grant());
        // A role with none, and one the store does not know (a configured
        // user's), are decided by reservation alone.
        assert_eq!(s.client_id_access("nobody", "x"), NoGrants { reserved: false });
        assert_eq!(s.client_id_access("ghost", "x"), NoGrants { reserved: false });
        assert!(s.mqtt_client_patterns("nobody").is_empty());
        assert!(s
            .grants(Some("sensors"))
            .iter()
            .any(|(_, p, o)| p == "connect" && o == "client:sensor-*"));
    }

    #[test]
    fn a_client_id_grant_reserves_what_it_admits() {
        let mut s = roles(&["sensors", "lone", "nobody"]);
        s.grant("sensors", Privilege::Connect, client("sensor-*")).unwrap();
        // Held by a role nobody inherits: it reserves all the same.
        s.grant("lone", Privilege::Connect, client("pump-7")).unwrap();
        for id in ["sensor-1", "sensor-", "pump-7"] {
            assert_eq!(s.client_id_access("nobody", id), NoGrants { reserved: true }, "{id}");
            assert_eq!(s.client_id_access("ghost", id), NoGrants { reserved: true }, "{id}");
        }
        for id in ["x", "pump-70", "sensor"] {
            assert_eq!(s.client_id_access("nobody", id), NoGrants { reserved: false }, "{id}");
        }
        // CONNECT on `*` reserves nothing.
        s.grant("nobody", Privilege::Connect, Object::Global).unwrap();
        s.create_role("other").unwrap();
        assert_eq!(s.client_id_access("other", "x"), NoGrants { reserved: false });
    }

    /// `%u` reserves, for every role `N` holding the pattern (directly or
    /// through a role), the ids it admits with `N` for `%u` — a user's role
    /// and any other alike.
    #[test]
    fn a_role_placeholder_reserves_for_its_holders_only() {
        let mut s = roles(&["fleet", "ann", "bob", "carol", "team", "dave"]);
        s.grant("fleet", Privilege::Connect, client("%u/*")).unwrap();
        s.grant_role("ann", "fleet").unwrap();
        s.grant_role("team", "fleet").unwrap();
        s.grant_role("dave", "team").unwrap();
        for id in ["ann/1", "fleet/1", "team/x", "dave/x"] {
            assert_eq!(s.client_id_access("carol", id), NoGrants { reserved: true }, "{id}");
        }
        for id in ["bob/1", "carol/1", "ghost/1", "ann", "ann-1"] {
            assert_eq!(s.client_id_access("carol", id), NoGrants { reserved: false }, "{id}");
        }
        assert_eq!(s.client_id_access("ann", "ann/1"), Granted);
        assert_eq!(s.client_id_access("ann", "bob/1"), NotGranted);
        assert_eq!(s.client_id_access("ann", "dave/1"), NotGranted);
        assert_eq!(s.client_id_access("dave", "dave/1"), Granted);
        assert_eq!(s.client_id_access("fleet", "fleet/1"), Granted);
        // The reservation expands `%u` with each holder, not with the role
        // asking: bob holds nothing, so `bob/1` stays free while `ann/1` is
        // ann's.
        assert_eq!(s.client_id_access("bob", "ann/1"), NoGrants { reserved: true });
        assert_eq!(s.client_id_access("bob", "bob/1"), NoGrants { reserved: false });
    }

    #[test]
    fn the_bare_star_admits_only_what_no_grant_reserves() {
        let mut s = roles(&["ha", "sensors", "nobody"]);
        s.grant("ha", Privilege::Connect, client("*")).unwrap();
        s.grant("sensors", Privilege::Connect, client("sensor-*")).unwrap();
        assert_eq!(s.client_id_access("ha", "x"), AnyUnreserved);
        assert_eq!(s.client_id_access("ha", "sensor-1"), NotGranted);
        // `'*'` reserves nothing.
        assert_eq!(s.client_id_access("nobody", "x"), NoGrants { reserved: false });
        assert_eq!(s.mqtt_client_patterns("ha"), ["*"]);
        // With a pattern of its own beside it, that pattern admits what it
        // names, reserved or not by others — a grant of that id; `'*'`
        // still only what nothing reserves.
        s.grant("ha", Privilege::Connect, client("sensor-9")).unwrap();
        assert_eq!(s.client_id_access("ha", "sensor-9"), Granted);
        assert_eq!(s.client_id_access("ha", "sensor-1"), NotGranted);
        assert_eq!(s.client_id_access("ha", "x"), AnyUnreserved);
    }

    #[test]
    fn revoking_or_dropping_releases_the_reservation() {
        for drop in [false, true] {
            let mut s = roles(&["sensors", "fleet", "ann", "nobody"]);
            s.grant("sensors", Privilege::Connect, client("sensor-*")).unwrap();
            s.grant("sensors", Privilege::Connect, client("pump-7")).unwrap();
            s.grant("fleet", Privilege::Connect, client("%u/*")).unwrap();
            s.grant_role("ann", "fleet").unwrap();
            // A second holder of one pattern keeps it reserved when the
            // first lets go.
            s.grant("nobody", Privilege::Connect, client("pump-7")).unwrap();
            s.revoke("nobody", Privilege::Connect, &client("pump-7")).unwrap();
            s.create_role("spare").unwrap();
            s.grant("spare", Privilege::Connect, client("pump-7")).unwrap();
            for id in ["sensor-1", "pump-7", "ann/1"] {
                assert_eq!(s.client_id_access("nobody", id), NoGrants { reserved: true }, "{id}");
            }
            if drop {
                s.drop_role("sensors").unwrap();
                s.drop_role("fleet").unwrap();
            } else {
                s.revoke("sensors", Privilege::Connect, &client("sensor-*")).unwrap();
                s.revoke("sensors", Privilege::Connect, &client("pump-7")).unwrap();
                s.revoke("fleet", Privilege::Connect, &client("%u/*")).unwrap();
            }
            let reserved = |s: &RoleStore, id| s.client_id_access("nobody", id);
            for id in ["sensor-1", "ann/1"] {
                assert_eq!(reserved(&s, id), NoGrants { reserved: false }, "drop={drop} {id}");
            }
            assert_eq!(reserved(&s, "pump-7"), NoGrants { reserved: true }, "drop={drop}");
            s.revoke("spare", Privilege::Connect, &client("pump-7")).unwrap();
            assert_eq!(reserved(&s, "pump-7"), NoGrants { reserved: false }, "drop={drop}");
        }
    }

    /// Only a CONNECT grant on a client-id pattern admits or reserves ids:
    /// ADMIN or any other privilege on the same object is not one, and
    /// revoking one of those leaves the CONNECT grant's reservation.
    #[test]
    fn only_connect_on_a_client_pattern_admits_or_reserves() {
        let mut s = roles(&["r", "nobody"]);
        s.grant("r", Privilege::Admin, client("dev-*")).unwrap();
        s.grant("r", Privilege::Select, client("dev-*")).unwrap();
        assert!(s.mqtt_client_patterns("r").is_empty());
        assert_eq!(s.client_id_access("r", "dev-1"), NoGrants { reserved: false });
        assert_eq!(s.client_id_access("nobody", "dev-1"), NoGrants { reserved: false });
        s.grant("r", Privilege::Connect, client("dev-*")).unwrap();
        s.revoke("r", Privilege::Admin, &client("dev-*")).unwrap();
        assert_eq!(s.client_id_access("r", "dev-1"), Granted);
        assert_eq!(s.client_id_access("nobody", "dev-1"), NoGrants { reserved: true });
        s.revoke("r", Privilege::Connect, &client("dev-*")).unwrap();
        assert_eq!(s.client_id_access("nobody", "dev-1"), NoGrants { reserved: false });
    }

    /// The broker's facts for a role: existence, its topic grants of each
    /// kind (`None` when it holds the kind's privilege or ADMIN on `*`) and
    /// its verdict for the id asked about.
    #[test]
    fn the_mqtt_acl_facts_are_the_stores_answers() {
        let mut s = roles(&["dev", "all", "nobody"]);
        s.grant("dev", Privilege::Publish, Object::MqttTopic("tele/#".into())).unwrap();
        s.grant("dev", Privilege::Connect, client("dev-*")).unwrap();
        s.grant("all", Privilege::Subscribe, Object::Global).unwrap();
        s.grant("all", Privilege::Publish, Object::MqttTopic("a/#".into())).unwrap();
        assert_eq!(
            s.mqtt_acl_facts("dev", Some("dev-1")),
            MqttAclFacts {
                role_exists: true,
                publish: Some(vec!["tele/#".into()]),
                subscribe: Some(vec![]),
                client: Some(Granted),
                generation: 0,
            }
        );
        assert_eq!(s.mqtt_acl_facts("dev", Some("x")).client, Some(NotGranted));
        assert_eq!(s.mqtt_acl_facts("dev", None).client, None);
        assert_eq!(
            s.mqtt_acl_facts("all", Some("dev-1")),
            MqttAclFacts {
                role_exists: true,
                publish: Some(vec!["a/#".into()]),
                subscribe: None,
                client: Some(NoGrants { reserved: true }),
                generation: 0,
            }
        );
        s.grant("all", Privilege::Admin, Object::Global).unwrap();
        let admin = s.mqtt_acl_facts("all", Some("dev-1"));
        assert_eq!(
            (admin.publish, admin.subscribe, admin.client),
            (None, None, Some(Unrestricted))
        );
        assert_eq!(
            s.mqtt_acl_facts("ghost", Some("x")),
            MqttAclFacts {
                role_exists: false,
                publish: Some(vec![]),
                subscribe: Some(vec![]),
                client: Some(NoGrants { reserved: false }),
                generation: 0,
            }
        );
    }
}
