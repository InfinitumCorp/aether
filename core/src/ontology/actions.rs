//! Governed Action Types: declarative, typed, policy-checked writes that AI agents and
//! clients may request against the ontology.
//!
//! Every call runs the same pipeline: role check (RBAC), parameter validation, row rule
//! (ABAC), preconditions, then the effects are applied to a *copy* of the store. A dry run
//! returns that planned change and discards the copy; a real run swaps it in, so a failure
//! halfway never leaves a partial write. Each attempt (executed, dry run, denied or
//! rejected) appends one entry to a hash-chained audit log built on [`crate::audit`]. The
//! log has no mutating API besides append and is verified on load.
//!
//! Audit details carry action, object type, outcome, changed property *names* and a short
//! reason. Parameter values are never logged, and the ontology holds no message content or
//! key material to begin with.

use std::collections::{BTreeMap, BTreeSet};

use super::json::Json;
use super::query::matches;
use super::registry::{FilterOp, MetricFilter, PropertyType};
use super::store::OntologyStore;
use crate::audit::{audit_append, audit_verify, AuditEntry};
use crate::AetherError;

/// Role that may read sensitive (column-protected) properties unmasked.
pub const PII_READER_ROLE: &str = "pii_reader";
/// Placeholder shown instead of a masked column value.
pub const MASKED: &str = "***";

fn bad(reason: &str) -> AetherError {
    AetherError::malformed(reason)
}

fn denied(reason: &str) -> AetherError {
    AetherError::State { reason: format!("policy denied: {reason}") }
}

/// The caller: an id, roles (RBAC) and attributes (ABAC), e.g. `identity_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub id: String,
    pub roles: BTreeSet<String>,
    pub attrs: BTreeMap<String, String>,
}

impl Principal {
    pub fn new(id: &str, roles: &[&str], attrs: &[(&str, &str)]) -> Self {
        Self {
            id: id.to_owned(),
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            attrs: attrs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
        }
    }

    fn has_any(&self, roles: &[String]) -> bool {
        roles.iter().any(|r| self.roles.contains(r))
    }
}

/// Where an effect takes its value from.
#[derive(Debug, Clone, PartialEq)]
pub enum ValueSrc {
    /// A call parameter; the effect is skipped when an optional parameter is absent.
    Param(String),
    Literal(Json),
    /// The call time in ms.
    Now,
    /// An attribute of the calling principal.
    PrincipalAttr(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamDef {
    pub name: String,
    pub kind: PropertyType,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Effect {
    pub property: String,
    pub value: ValueSrc,
}

/// Links the target object to the object named by a `Reference`/`String` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkEffect {
    pub link_type: String,
    pub other_param: String,
    /// True when the parameter object is the link *source* (the target object is the link target).
    pub other_is_source: bool,
}

/// A condition that must hold before effects run, on the target or on a linked object.
#[derive(Debug, Clone, PartialEq)]
pub struct Precondition {
    /// `None` checks the target object; `Some(param)` checks the object that parameter names
    /// (which must be one end of a declared link effect).
    pub related_param: Option<String>,
    pub filter: MetricFilter,
}

/// Row-level (ABAC) rule on which objects the caller may act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowRule {
    None,
    /// The object's `property` must equal the principal attribute `attr`.
    PropertyEqualsAttr { property: String, attr: String },
    /// An object whose id equals the principal attribute `attr` must be linked to the target
    /// via `link_type` (source = that object, target = the acted-on object).
    LinkedFromAttr { link_type: String, attr: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionType {
    pub name: String,
    pub object_type: String,
    pub description: String,
    pub params: Vec<ParamDef>,
    /// True when the action creates the target object (it must not exist yet).
    pub create: bool,
    pub preconditions: Vec<Precondition>,
    pub effects: Vec<Effect>,
    pub link_effects: Vec<LinkEffect>,
    /// RBAC: the caller needs at least one of these roles.
    pub roles: Vec<String>,
    pub row_rule: RowRule,
    /// Roles exempt from the row rule (e.g. an administrator).
    pub row_bypass_roles: Vec<String>,
    pub version: u32,
    pub deprecated: bool,
}

impl ActionType {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("name", Json::str(&self.name)),
            ("object_type", Json::str(&self.object_type)),
            ("description", Json::str(&self.description)),
            ("create", Json::Bool(self.create)),
            (
                "params",
                Json::Arr(
                    self.params
                        .iter()
                        .map(|p| {
                            Json::obj([
                                ("name", Json::str(&p.name)),
                                ("type", Json::str(p.kind.as_str())),
                                ("required", Json::Bool(p.required)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("preconditions", Json::Arr(self.preconditions.iter().map(|p| p.filter.to_json()).collect())),
            ("effects", Json::Arr(self.effects.iter().map(|e| Json::str(&e.property)).collect())),
            ("links", Json::Arr(self.link_effects.iter().map(|l| Json::str(&l.link_type)).collect())),
            ("roles", Json::Arr(self.roles.iter().map(Json::str).collect())),
            ("version", Json::int(i64::from(self.version))),
            ("deprecated", Json::Bool(self.deprecated)),
        ])
    }
}

/// One planned or committed change.
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedChange {
    /// `create`, `update` or `link`.
    pub kind: &'static str,
    pub type_name: String,
    pub id: Json,
    pub before: Option<BTreeMap<String, Json>>,
    pub after: BTreeMap<String, Json>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionOutcome {
    pub action: String,
    pub dry_run: bool,
    pub changes: Vec<PlannedChange>,
    /// Sequence number of the audit entry this call produced.
    pub audit_seq: u64,
}

impl ActionOutcome {
    pub fn to_json(&self) -> Json {
        let changes = self
            .changes
            .iter()
            .map(|c| {
                Json::obj([
                    ("kind", Json::str(c.kind)),
                    ("type", Json::str(&c.type_name)),
                    ("id", c.id.clone()),
                    ("before", c.before.clone().map_or(Json::Null, Json::Obj)),
                    ("after", Json::Obj(c.after.clone())),
                ])
            })
            .collect();
        Json::obj([
            ("action", Json::str(&self.action)),
            ("dry_run", Json::Bool(self.dry_run)),
            ("committed", Json::Bool(!self.dry_run)),
            ("changes", Json::Arr(changes)),
            ("audit_seq", Json::int(self.audit_seq as i64)),
        ])
    }
}

/// Masks sensitive properties unless the caller holds [`PII_READER_ROLE`].
pub fn mask_properties(
    store: &OntologyStore,
    principal: &Principal,
    type_name: &str,
    props: &BTreeMap<String, Json>,
) -> BTreeMap<String, Json> {
    let cleared = principal.roles.contains(PII_READER_ROLE);
    let Some(def) = store.registry().object_type(type_name) else {
        return BTreeMap::new();
    };
    props
        .iter()
        .map(|(k, v)| {
            let sensitive = def.property(k).is_some_and(|p| p.sensitive);
            if sensitive && !cleared {
                (k.clone(), Json::str(MASKED))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

/// The action registry plus its hash-chained audit log.
#[derive(Debug, Clone, Default)]
pub struct ActionEngine {
    actions: BTreeMap<String, ActionType>,
    audit: Vec<AuditEntry>,
}

fn id_text(id: &Json) -> String {
    id.as_str().map_or_else(|| id.to_text(), str::to_owned)
}

impl ActionEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// An engine preloaded with the ÆTHER domain actions.
    pub fn with_domain(store: &OntologyStore) -> Result<Self, AetherError> {
        let mut engine = Self::new();
        for a in domain_actions() {
            engine.register(store, a)?;
        }
        Ok(engine)
    }

    pub fn action(&self, name: &str) -> Option<&ActionType> {
        self.actions.get(name)
    }

    pub fn actions(&self) -> impl Iterator<Item = &ActionType> {
        self.actions.values()
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Verifies the whole chain; returns the head hash (hex).
    pub fn verify_audit(&self) -> Result<String, AetherError> {
        if self.audit.is_empty() {
            return Ok(String::new());
        }
        audit_verify(self.audit.clone())
    }

    /// Registers an action after checking it against the store's registry.
    pub fn register(&mut self, store: &OntologyStore, action: ActionType) -> Result<(), AetherError> {
        let reg = store.registry();
        if action.name.is_empty() || !action.name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(bad("action names are lowercase snake_case"));
        }
        if self.actions.contains_key(&action.name) {
            return Err(AetherError::state("action is already registered"));
        }
        let object = reg.object_type(&action.object_type).ok_or_else(|| bad("action object type is not registered"))?;
        if action.roles.is_empty() {
            return Err(bad("an action needs at least one allowed role"));
        }
        let mut seen = BTreeSet::new();
        for p in &action.params {
            if !seen.insert(p.name.as_str()) {
                return Err(bad("duplicate action parameter"));
            }
        }
        let param = |n: &str| action.params.iter().find(|p| p.name == n);
        for e in &action.effects {
            let def = object.property(&e.property).ok_or_else(|| bad("effect names an undeclared property"))?;
            if e.property == object.primary_key {
                return Err(bad("effects may not write the primary key"));
            }
            match &e.value {
                ValueSrc::Param(n) => {
                    let p = param(n).ok_or_else(|| bad("effect references an undeclared parameter"))?;
                    if p.kind != def.kind && !(def.kind == PropertyType::Reference && p.kind == PropertyType::String) {
                        return Err(bad("effect parameter type does not match the property"));
                    }
                }
                ValueSrc::Literal(v) => {
                    if !def.kind.accepts(v) {
                        return Err(bad("effect literal does not match the property type"));
                    }
                }
                ValueSrc::Now => {
                    if !matches!(def.kind, PropertyType::Timestamp | PropertyType::Integer) {
                        return Err(bad("now can only fill a timestamp or integer property"));
                    }
                }
                ValueSrc::PrincipalAttr(_) => {
                    if !matches!(def.kind, PropertyType::String | PropertyType::Reference) {
                        return Err(bad("principal attributes can only fill string properties"));
                    }
                }
            }
        }
        for l in &action.link_effects {
            let def = reg.link_type(&l.link_type).ok_or_else(|| bad("link effect names an unregistered link type"))?;
            let own_end = if l.other_is_source { &def.target } else { &def.source };
            if *own_end != action.object_type {
                return Err(bad("link effect does not touch the action's object type"));
            }
            if param(&l.other_param).is_none_or(|p| !p.required) {
                return Err(bad("link effect parameter must be a declared required parameter"));
            }
        }
        for pre in &action.preconditions {
            let type_name = match &pre.related_param {
                None => action.object_type.clone(),
                Some(n) => {
                    let l = action
                        .link_effects
                        .iter()
                        .find(|l| &l.other_param == n)
                        .ok_or_else(|| bad("related precondition needs a matching link effect"))?;
                    let def = reg.link_type(&l.link_type).ok_or_else(|| bad("link type is not registered"))?;
                    (if l.other_is_source { &def.source } else { &def.target }).clone()
                }
            };
            let t = reg.object_type(&type_name).ok_or_else(|| bad("precondition type is not registered"))?;
            if t.property(&pre.filter.property).is_none() {
                return Err(bad("precondition names an undeclared property"));
            }
        }
        match &action.row_rule {
            RowRule::None => {}
            RowRule::PropertyEqualsAttr { property, .. } => {
                if object.property(property).is_none() {
                    return Err(bad("row rule names an undeclared property"));
                }
            }
            RowRule::LinkedFromAttr { link_type, .. } => {
                let def = reg.link_type(link_type).ok_or_else(|| bad("row rule names an unregistered link type"))?;
                if def.target != action.object_type {
                    return Err(bad("row rule link must end at the action's object type"));
                }
            }
        }
        self.actions.insert(action.name.clone(), action);
        Ok(())
    }

    fn record(
        &mut self,
        at_ms: i64,
        principal: &Principal,
        action: &ActionType,
        target: &Json,
        outcome: &str,
        note: &str,
    ) -> Result<u64, AetherError> {
        let mut note: String = note.chars().filter(|c| !c.is_control()).take(160).collect();
        if note.is_empty() {
            note.push('-');
        }
        let entry = audit_append(
            self.audit.last().cloned(),
            at_ms,
            principal.id.clone(),
            format!("ontology.action.{outcome}"),
            format!("{}:{}:{}", action.name, action.object_type, id_text(target)),
            format!("version={}; {}", action.version, note),
        )?;
        let seq = entry.seq;
        self.audit.push(entry);
        Ok(seq)
    }

    /// Runs `action_name` against `target_id`. With `dry_run` the planned change is returned
    /// and nothing is written to the store (the attempt is still audited).
    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &mut self,
        store: &mut OntologyStore,
        principal: &Principal,
        action_name: &str,
        target_id: &Json,
        params: &BTreeMap<String, Json>,
        at_ms: i64,
        dry_run: bool,
    ) -> Result<ActionOutcome, AetherError> {
        let action = self.actions.get(action_name).ok_or_else(|| bad("unknown action"))?.clone();
        if let Some(last) = self.audit.last() {
            if at_ms < last.at_ms {
                return Err(AetherError::state("action time went backwards"));
            }
        }
        match self.run(store, principal, &action, target_id, params, at_ms) {
            Ok((next, changes)) => {
                let names: Vec<&str> = changes.iter().map(|c| c.kind).collect();
                let note = format!("changes={}", names.join(","));
                if dry_run {
                    let audit_seq = self.record(at_ms, principal, &action, target_id, "dry_run", &note)?;
                    Ok(ActionOutcome { action: action.name, dry_run: true, changes, audit_seq })
                } else {
                    let audit_seq = self.record(at_ms, principal, &action, target_id, "executed", &note)?;
                    *store = next;
                    Ok(ActionOutcome { action: action.name, dry_run: false, changes, audit_seq })
                }
            }
            Err(e) => {
                let reason = match &e {
                    AetherError::State { reason } | AetherError::Malformed { reason } => reason.clone(),
                    other => other.to_string(),
                };
                let outcome = if reason.starts_with("policy denied") { "denied" } else { "rejected" };
                self.record(at_ms, principal, &action, target_id, outcome, &reason)?;
                Err(e)
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn run(
        &self,
        store: &OntologyStore,
        principal: &Principal,
        action: &ActionType,
        target_id: &Json,
        params: &BTreeMap<String, Json>,
        at_ms: i64,
    ) -> Result<(OntologyStore, Vec<PlannedChange>), AetherError> {
        if action.deprecated {
            return Err(AetherError::state("action is deprecated"));
        }
        if !principal.has_any(&action.roles) {
            return Err(denied("caller lacks a required role"));
        }
        for k in params.keys() {
            if !action.params.iter().any(|p| &p.name == k) {
                return Err(bad("unknown action parameter"));
            }
        }
        for p in &action.params {
            match params.get(&p.name) {
                None | Some(Json::Null) if p.required => return Err(bad("required action parameter is missing")),
                None | Some(Json::Null) => {}
                Some(v) if !p.kind.accepts(v) => return Err(bad("action parameter has the wrong type")),
                Some(_) => {}
            }
        }
        let object = store.registry().object_type(&action.object_type).ok_or_else(|| bad("object type is not registered"))?;
        let before = store.get_object(&action.object_type, target_id).map(|o| o.properties.clone());
        if action.create == before.is_some() {
            return Err(AetherError::state(if action.create {
                "target object already exists"
            } else {
                "target object does not exist"
            }));
        }
        let bypass = principal.has_any(&action.row_bypass_roles);
        // Row rule on the existing object (non-create actions).
        if !action.create && !bypass {
            self.check_row(store, principal, action, target_id, before.as_ref())?;
        }
        for pre in &action.preconditions {
            let obj = match &pre.related_param {
                None => store.get_object(&action.object_type, target_id),
                Some(n) => {
                    let l = action.link_effects.iter().find(|l| &l.other_param == n).ok_or_else(|| bad("missing link effect"))?;
                    let def = store.registry().link_type(&l.link_type).ok_or_else(|| bad("link type is not registered"))?;
                    let ty = if l.other_is_source { &def.source } else { &def.target };
                    params.get(n).and_then(|id| store.get_object(ty, id))
                }
            };
            let Some(obj) = obj else {
                return Err(AetherError::state("precondition object does not exist"));
            };
            if !matches(obj, &pre.filter) {
                return Err(AetherError::state(&format!(
                    "precondition failed: {} {} on {}",
                    pre.filter.property,
                    pre.filter.op.as_str(),
                    obj.type_name
                )));
            }
        }
        let mut props = before.clone().unwrap_or_default();
        if action.create {
            props.insert(object.primary_key.clone(), target_id.clone());
        }
        for e in &action.effects {
            let value = match &e.value {
                ValueSrc::Param(n) => match params.get(n) {
                    None | Some(Json::Null) => continue,
                    Some(v) => v.clone(),
                },
                ValueSrc::Literal(v) => v.clone(),
                ValueSrc::Now => Json::int(at_ms),
                ValueSrc::PrincipalAttr(a) => {
                    Json::str(principal.attrs.get(a).ok_or_else(|| denied("caller lacks a required attribute"))?.clone())
                }
            };
            props.insert(e.property.clone(), value);
        }
        if action.create && !bypass {
            self.check_row(store, principal, action, target_id, Some(&props))?;
        }
        let mut next = store.clone();
        let stored = next.put_object(&action.object_type, props.clone(), at_ms)?;
        let mut changes = vec![PlannedChange {
            kind: if action.create { "create" } else { "update" },
            type_name: action.object_type.clone(),
            id: stored.id.clone(),
            before,
            after: props,
        }];
        for l in &action.link_effects {
            let other = params.get(&l.other_param).ok_or_else(|| bad("link parameter is missing"))?;
            let (src, dst) = if l.other_is_source { (other, target_id) } else { (target_id, other) };
            next.link(&l.link_type, src, dst, at_ms)?;
            changes.push(PlannedChange {
                kind: "link",
                type_name: l.link_type.clone(),
                id: Json::Arr(vec![src.clone(), dst.clone()]),
                before: None,
                after: BTreeMap::new(),
            });
        }
        Ok((next, changes))
    }

    fn check_row(
        &self,
        store: &OntologyStore,
        principal: &Principal,
        action: &ActionType,
        target_id: &Json,
        props: Option<&BTreeMap<String, Json>>,
    ) -> Result<(), AetherError> {
        match &action.row_rule {
            RowRule::None => Ok(()),
            RowRule::PropertyEqualsAttr { property, attr } => {
                let want = principal.attrs.get(attr).ok_or_else(|| denied("caller lacks a required attribute"))?;
                match props.and_then(|p| p.get(property)).and_then(Json::as_str) {
                    Some(v) if v == want => Ok(()),
                    _ => Err(denied("row rule: object is not yours")),
                }
            }
            RowRule::LinkedFromAttr { link_type, attr } => {
                let owner = principal.attrs.get(attr).ok_or_else(|| denied("caller lacks a required attribute"))?;
                let linked = store
                    .links_to(link_type, target_id)
                    .iter()
                    .any(|l| l.source_id.as_str() == Some(owner.as_str()));
                if linked {
                    Ok(())
                } else {
                    Err(denied("row rule: object is not linked to the caller"))
                }
            }
        }
    }

    /// Persists the audit log (hashes as hex).
    pub fn audit_to_json(&self) -> Json {
        Json::Arr(
            self.audit
                .iter()
                .map(|e| {
                    Json::obj([
                        ("seq", Json::int(e.seq as i64)),
                        ("at_ms", Json::int(e.at_ms)),
                        ("actor", Json::str(&e.actor)),
                        ("action", Json::str(&e.action)),
                        ("subject", Json::str(&e.subject)),
                        ("detail", Json::str(&e.detail)),
                        ("prev_hash", Json::str(hex(&e.prev_hash))),
                        ("hash", Json::str(hex(&e.hash))),
                    ])
                })
                .collect(),
        )
    }

    /// Restores a log and verifies its chain; any edit, reorder or removal is refused.
    pub fn restore_audit(&mut self, v: &Json) -> Result<(), AetherError> {
        if !self.audit.is_empty() {
            return Err(AetherError::state("audit log is not empty"));
        }
        let arr = v.as_arr().ok_or_else(|| bad("audit log must be an array"))?;
        let mut entries = Vec::new();
        for e in arr {
            let s = |k: &str| e.get(k).and_then(Json::as_str).map(str::to_owned).ok_or_else(|| bad("audit entry field missing"));
            let i = |k: &str| e.get(k).and_then(Json::as_i64).ok_or_else(|| bad("audit entry field missing"));
            entries.push(AuditEntry {
                seq: u64::try_from(i("seq")?).map_err(|_| bad("bad audit seq"))?,
                at_ms: i("at_ms")?,
                actor: s("actor")?,
                action: s("action")?,
                subject: s("subject")?,
                detail: s("detail")?,
                prev_hash: unhex(&s("prev_hash")?)?,
                hash: unhex(&s("hash")?)?,
            });
        }
        if !entries.is_empty() {
            audit_verify(entries.clone())?;
        }
        self.audit = entries;
        Ok(())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, AetherError> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(bad("bad hex"));
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad("bad hex"))).collect()
}

fn pre(related: Option<&str>, property: &str, op: FilterOp, value: Json) -> Precondition {
    Precondition {
        related_param: related.map(str::to_owned),
        filter: MetricFilter { property: property.to_owned(), op, value },
    }
}

/// The ÆTHER domain actions: `send_message`, `mark_read`, `revoke_device`.
pub fn domain_actions() -> Vec<ActionType> {
    vec![
        ActionType {
            name: "send_message".to_owned(),
            object_type: "Message".to_owned(),
            description: "Record a message envelope in a conversation. Envelope metadata only; never content.".to_owned(),
            params: vec![
                ParamDef { name: "conversation_id".to_owned(), kind: PropertyType::Reference, required: true },
                ParamDef { name: "size_bytes".to_owned(), kind: PropertyType::Integer, required: false },
            ],
            create: true,
            preconditions: vec![pre(Some("conversation_id"), "active", FilterOp::Eq, Json::Bool(true))],
            effects: vec![
                Effect { property: "sender_id".to_owned(), value: ValueSrc::PrincipalAttr("identity_id".to_owned()) },
                Effect { property: "sent_at".to_owned(), value: ValueSrc::Now },
                Effect { property: "status".to_owned(), value: ValueSrc::Literal(Json::str("sent")) },
                Effect { property: "size_bytes".to_owned(), value: ValueSrc::Param("size_bytes".to_owned()) },
            ],
            link_effects: vec![LinkEffect {
                link_type: "has_message".to_owned(),
                other_param: "conversation_id".to_owned(),
                other_is_source: true,
            }],
            roles: vec!["member".to_owned()],
            row_rule: RowRule::PropertyEqualsAttr { property: "sender_id".to_owned(), attr: "identity_id".to_owned() },
            row_bypass_roles: vec![],
            version: 1,
            deprecated: false,
        },
        ActionType {
            name: "mark_read".to_owned(),
            object_type: "Message".to_owned(),
            description: "Mark a delivered message as read.".to_owned(),
            params: vec![],
            create: false,
            preconditions: vec![pre(None, "status", FilterOp::Eq, Json::str("delivered"))],
            effects: vec![Effect { property: "status".to_owned(), value: ValueSrc::Literal(Json::str("read")) }],
            link_effects: vec![],
            roles: vec!["member".to_owned()],
            row_rule: RowRule::None,
            row_bypass_roles: vec![],
            version: 1,
            deprecated: false,
        },
        ActionType {
            name: "revoke_device".to_owned(),
            object_type: "Device".to_owned(),
            description: "Revoke a device. Only its owning identity or an admin may do this.".to_owned(),
            params: vec![],
            create: false,
            preconditions: vec![pre(None, "revoked", FilterOp::Eq, Json::Bool(false))],
            effects: vec![Effect { property: "revoked".to_owned(), value: ValueSrc::Literal(Json::Bool(true)) }],
            link_effects: vec![],
            roles: vec!["member".to_owned(), "admin".to_owned()],
            row_rule: RowRule::LinkedFromAttr { link_type: "owns".to_owned(), attr: "identity_id".to_owned() },
            row_bypass_roles: vec!["admin".to_owned()],
            version: 1,
            deprecated: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::seed::{domain_store, SEED_AT_MS};

    fn props(pairs: &[(&str, Json)]) -> BTreeMap<String, Json> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
    }

    fn world() -> (OntologyStore, ActionEngine, i64) {
        let t = SEED_AT_MS + 1000;
        let mut s = domain_store(SEED_AT_MS).unwrap();
        s.put_object(
            "Identity",
            props(&[("id", Json::str("alice")), ("created_at", Json::int(t)), ("status", Json::str("active"))]),
            t,
        )
        .unwrap();
        s.put_object(
            "Device",
            props(&[
                ("device_id", Json::str("d1")),
                ("platform", Json::str("android")),
                ("revoked", Json::Bool(false)),
                ("registered_at", Json::int(t)),
            ]),
            t,
        )
        .unwrap();
        s.link("owns", &Json::str("alice"), &Json::str("d1"), t).unwrap();
        s.put_object(
            "Conversation",
            props(&[
                ("conversation_id", Json::str("c1")),
                ("kind", Json::str("direct")),
                ("active", Json::Bool(true)),
                ("created_at", Json::int(t)),
            ]),
            t,
        )
        .unwrap();
        let e = ActionEngine::with_domain(&s).unwrap();
        (s, e, t)
    }

    fn alice() -> Principal {
        Principal::new("alice", &["member"], &[("identity_id", "alice")])
    }

    fn send(e: &mut ActionEngine, s: &mut OntologyStore, who: &Principal, id: &str, at: i64, dry: bool) -> Result<ActionOutcome, AetherError> {
        e.execute(s, who, "send_message", &Json::str(id), &props(&[("conversation_id", Json::str("c1")), ("size_bytes", Json::int(120))]), at, dry)
    }

    #[test]
    fn send_message_creates_object_and_link() {
        let (mut s, mut e, t) = world();
        let out = send(&mut e, &mut s, &alice(), "m1", t + 10, false).unwrap();
        assert_eq!(out.changes.len(), 2);
        let m = s.get_object("Message", &Json::str("m1")).unwrap();
        assert_eq!(m.get("status"), Some(&Json::str("sent")));
        assert_eq!(m.get("sender_id"), Some(&Json::str("alice")));
        assert_eq!(s.links_from("has_message", &Json::str("c1")).len(), 1);
    }

    #[test]
    fn dry_run_returns_plan_without_committing() {
        let (mut s, mut e, t) = world();
        let out = send(&mut e, &mut s, &alice(), "m1", t + 10, true).unwrap();
        assert!(out.dry_run);
        assert_eq!(out.changes[0].kind, "create");
        assert!(s.get_object("Message", &Json::str("m1")).is_none());
        assert_eq!(s.link_count(), 1);
        assert_eq!(e.audit_log()[0].action, "ontology.action.dry_run");
        // The same call then really runs.
        send(&mut e, &mut s, &alice(), "m1", t + 11, false).unwrap();
        assert!(s.get_object("Message", &Json::str("m1")).is_some());
    }

    #[test]
    fn parameter_validation() {
        let (mut s, mut e, t) = world();
        let a = alice();
        let run = |e: &mut ActionEngine, s: &mut OntologyStore, p: BTreeMap<String, Json>| e.execute(s, &a, "send_message", &Json::str("m1"), &p, t + 5, false);
        assert!(run(&mut e, &mut s, props(&[])).is_err());
        assert!(run(&mut e, &mut s, props(&[("conversation_id", Json::int(3))])).is_err());
        assert!(run(&mut e, &mut s, props(&[("conversation_id", Json::str("c1")), ("extra", Json::Null)])).is_err());
        assert!(run(&mut e, &mut s, props(&[("conversation_id", Json::str("c1")), ("size_bytes", Json::str("x"))])).is_err());
        assert!(s.get_object("Message", &Json::str("m1")).is_none());
        assert!(e.execute(&mut s, &a, "nope", &Json::str("m1"), &props(&[]), t, false).is_err());
    }

    #[test]
    fn rbac_and_abac_denials() {
        let (mut s, mut e, t) = world();
        let nobody = Principal::new("eve", &[], &[("identity_id", "eve")]);
        let err = send(&mut e, &mut s, &nobody, "m1", t + 1, false).unwrap_err();
        assert!(err.to_string().contains("policy denied"));
        let no_attr = Principal::new("bob", &["member"], &[]);
        assert!(send(&mut e, &mut s, &no_attr, "m1", t + 2, false).unwrap_err().to_string().contains("policy denied"));

        // Row rule: a non-owner member cannot revoke alice's device; the owner and admin can.
        let eve = Principal::new("eve", &["member"], &[("identity_id", "eve")]);
        let none = BTreeMap::new();
        let err = e.execute(&mut s, &eve, "revoke_device", &Json::str("d1"), &none, t + 3, false).unwrap_err();
        assert!(err.to_string().contains("not linked"));
        assert_eq!(s.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));
        let admin = Principal::new("root", &["admin"], &[]);
        let out = e.execute(&mut s, &admin, "revoke_device", &Json::str("d1"), &none, t + 4, true).unwrap();
        assert_eq!(out.changes[0].after.get("revoked"), Some(&Json::Bool(true)));
        e.execute(&mut s, &alice(), "revoke_device", &Json::str("d1"), &none, t + 5, false).unwrap();
        assert_eq!(s.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(true)));
        // Preconditions: it is already revoked.
        let err = e.execute(&mut s, &alice(), "revoke_device", &Json::str("d1"), &none, t + 6, false).unwrap_err();
        assert!(err.to_string().contains("precondition failed"));
        let outcomes: Vec<&str> = e.audit_log().iter().map(|a| a.action.as_str()).collect();
        assert!(outcomes.contains(&"ontology.action.denied"));
        assert!(outcomes.contains(&"ontology.action.rejected"));
        assert!(outcomes.contains(&"ontology.action.executed"));
    }

    #[test]
    fn mark_read_needs_delivered_and_linked_preconditions() {
        let (mut s, mut e, t) = world();
        let none = BTreeMap::new();
        send(&mut e, &mut s, &alice(), "m1", t + 1, false).unwrap();
        assert!(e.execute(&mut s, &alice(), "mark_read", &Json::str("m1"), &none, t + 2, false).is_err());
        let mut p = s.get_object("Message", &Json::str("m1")).unwrap().properties.clone();
        p.insert("status".to_owned(), Json::str("delivered"));
        s.put_object("Message", p, t + 3).unwrap();
        e.execute(&mut s, &alice(), "mark_read", &Json::str("m1"), &none, t + 4, false).unwrap();
        let m = s.get_object("Message", &Json::str("m1")).unwrap();
        assert_eq!(m.get("status"), Some(&Json::str("read")));
        assert_eq!(m.revision, 3);
        // Conversation precondition: inactive conversation refuses new messages.
        let mut c = s.get_object("Conversation", &Json::str("c1")).unwrap().properties.clone();
        c.insert("active".to_owned(), Json::Bool(false));
        s.put_object("Conversation", c, t + 5).unwrap();
        assert!(send(&mut e, &mut s, &alice(), "m2", t + 6, false).is_err());
        assert!(s.get_object("Message", &Json::str("m2")).is_none());
        // Creating an existing id is refused.
        assert!(send(&mut e, &mut s, &alice(), "m1", t + 7, false).is_err());
    }

    #[test]
    fn failed_run_leaves_no_partial_write() {
        let (mut s, mut e, t) = world();
        // Unknown conversation: the link fails after the message would have been created.
        let p = props(&[("conversation_id", Json::str("ghost"))]);
        assert!(e.execute(&mut s, &alice(), "send_message", &Json::str("m9"), &p, t + 1, false).is_err());
        assert!(s.get_object("Message", &Json::str("m9")).is_none());
    }

    #[test]
    fn restore_audit_rejects_non_empty_engine_and_malformed_entries() {
        let (mut s, mut e, t) = world();
        send(&mut e, &mut s, &alice(), "m1", t + 1, false).unwrap();
        let doc = e.audit_to_json();
        // Restoring over an existing log is refused and leaves it untouched.
        let before = e.audit_to_json().to_text();
        assert!(e.restore_audit(&doc).is_err());
        assert_eq!(e.audit_to_json().to_text(), before);
        // Non-array, bad hex and missing fields are refused.
        assert!(ActionEngine::new().restore_audit(&Json::str("x")).is_err());
        let text = doc.to_text();
        let bad_hex = text.replacen("\"hash\":\"", "\"hash\":\"zz", 1);
        assert!(ActionEngine::new().restore_audit(&Json::parse(&bad_hex).unwrap()).is_err());
        let missing = text.replacen("\"actor\"", "\"actr\"", 1);
        assert!(ActionEngine::new().restore_audit(&Json::parse(&missing).unwrap()).is_err());
        // An empty log restores to an empty log.
        let mut empty = ActionEngine::new();
        empty.restore_audit(&Json::Arr(vec![])).unwrap();
        assert!(empty.audit_log().is_empty());
    }

    #[test]
    fn audit_log_is_hash_chained_and_tamper_evident() {
        let (mut s, mut e, t) = world();
        send(&mut e, &mut s, &alice(), "m1", t + 1, false).unwrap();
        send(&mut e, &mut s, &alice(), "m2", t + 2, true).unwrap();
        let _ = send(&mut e, &mut s, &Principal::new("eve", &[], &[]), "m3", t + 3, false);
        assert_eq!(e.audit_log().len(), 3);
        assert!(!e.verify_audit().unwrap().is_empty());
        for w in e.audit_log().windows(2) {
            assert_eq!(w[1].prev_hash, w[0].hash);
        }
        // Round trip verifies; edited, removed or reordered logs are refused.
        let doc = e.audit_to_json();
        let mut again = ActionEngine::new();
        again.restore_audit(&doc).unwrap();
        assert_eq!(again.audit_to_json().to_text(), doc.to_text());
        let text = doc.to_text();
        let mut edited = ActionEngine::new();
        assert!(edited.restore_audit(&Json::parse(&text.replacen("\"alice\"", "\"mallory\"", 1)).unwrap()).is_err());
        let mut arr = doc.as_arr().unwrap().to_vec();
        arr.remove(1);
        assert!(ActionEngine::new().restore_audit(&Json::Arr(arr.clone())).is_err());
        arr = doc.as_arr().unwrap().to_vec();
        arr.swap(0, 1);
        assert!(ActionEngine::new().restore_audit(&Json::Arr(arr)).is_err());
        // Time cannot go backwards.
        assert!(send(&mut e, &mut s, &alice(), "m4", t, false).is_err());
        // No parameter values or content reach the log.
        assert!(!e.audit_to_json().to_text().contains("120"));
    }

    #[test]
    fn registration_rules() {
        let (s, mut e, _) = world();
        let mut a = domain_actions().remove(1);
        assert!(e.register(&s, a.clone()).is_err()); // duplicate
        a.name = "Bad Name".to_owned();
        assert!(e.register(&s, a.clone()).is_err());
        a.name = "mark_x".to_owned();
        a.effects[0].property = "message_id".to_owned(); // primary key
        assert!(e.register(&s, a.clone()).is_err());
        a.effects[0].property = "nonexistent".to_owned();
        assert!(e.register(&s, a.clone()).is_err());
        a.effects[0] = Effect { property: "status".to_owned(), value: ValueSrc::Literal(Json::Bool(true)) };
        assert!(e.register(&s, a.clone()).is_err());
        a.effects[0] = Effect { property: "status".to_owned(), value: ValueSrc::Param("p".to_owned()) };
        assert!(e.register(&s, a.clone()).is_err());
        a.effects[0] = Effect { property: "status".to_owned(), value: ValueSrc::Literal(Json::str("read")) };
        a.roles.clear();
        assert!(e.register(&s, a.clone()).is_err());
        a.roles = vec!["member".to_owned()];
        a.object_type = "Nope".to_owned();
        assert!(e.register(&s, a.clone()).is_err());
        a.object_type = "Message".to_owned();
        e.register(&s, a).unwrap();
        assert!(e.action("mark_x").is_some());
        assert_eq!(e.actions().count(), 4);
        assert!(e.action("send_message").unwrap().to_json().get("roles").is_some());
    }

    #[test]
    fn sensitive_columns_are_masked_without_clearance() {
        let (s, _, _) = world();
        let mut reg = s.registry().clone();
        let mut t = reg.object_type("Contact").unwrap().clone();
        t.version += 1;
        t.properties.iter_mut().find(|p| p.name == "label").unwrap().sensitive = true;
        reg.register_object_type(t, SEED_AT_MS + 5, "mark label sensitive").unwrap();
        let s = OntologyStore::new(reg);
        let row = props(&[("contact_id", Json::str("k1")), ("label", Json::str("Mum"))]);
        let masked = mask_properties(&s, &alice(), "Contact", &row);
        assert_eq!(masked.get("label"), Some(&Json::str(MASKED)));
        assert_eq!(masked.get("contact_id"), Some(&Json::str("k1")));
        let cleared = Principal::new("dpo", &[PII_READER_ROLE], &[]);
        assert_eq!(mask_properties(&s, &cleared, "Contact", &row).get("label"), Some(&Json::str("Mum")));
    }

    #[test]
    fn store_with_updates_survives_persistence_round_trip() {
        let (mut s, mut e, t) = world();
        send(&mut e, &mut s, &alice(), "m1", t + 1, false).unwrap();
        let mut p = s.get_object("Message", &Json::str("m1")).unwrap().properties.clone();
        p.insert("status".to_owned(), Json::str("delivered"));
        s.put_object("Message", p, t + 2).unwrap();
        e.execute(&mut s, &alice(), "mark_read", &Json::str("m1"), &BTreeMap::new(), t + 3, false).unwrap();
        let restored = OntologyStore::from_json(&s.to_json()).unwrap();
        assert_eq!(restored.to_json().to_text(), s.to_json().to_text());
        assert_eq!(restored.get_object("Message", &Json::str("m1")).unwrap().revision, 3);
    }

    #[test]
    fn unknown_action_is_rejected_without_side_effects() {
        let (mut s, mut e, t) = world();
        let links = s.link_count();
        let r = e.execute(&mut s, &alice(), "no_such_action", &Json::str("m1"), &BTreeMap::new(), t + 1, false);
        assert!(r.is_err());
        assert_eq!(s.link_count(), links);
        assert!(s.get_object("Message", &Json::str("m1")).is_none());
        assert!(e.verify_audit().is_ok());
    }

    #[test]
    fn mark_read_on_missing_target_is_rejected_without_side_effects() {
        let (mut s, mut e, t) = world();
        let r = e.execute(&mut s, &alice(), "mark_read", &Json::str("ghost"), &BTreeMap::new(), t + 1, false);
        assert!(r.is_err());
        assert!(s.get_object("Message", &Json::str("ghost")).is_none());
        assert!(e.verify_audit().is_ok());
    }

    #[test]
    fn dry_run_mark_read_does_not_change_revision() {
        let (mut s, mut e, t) = world();
        send(&mut e, &mut s, &alice(), "m1", t + 1, false).unwrap();
        let mut p = s.get_object("Message", &Json::str("m1")).unwrap().properties.clone();
        p.insert("status".to_owned(), Json::str("delivered"));
        s.put_object("Message", p, t + 2).unwrap();
        let before = s.get_object("Message", &Json::str("m1")).unwrap().revision;
        let r = e.execute(&mut s, &alice(), "mark_read", &Json::str("m1"), &BTreeMap::new(), t + 3, true);
        assert!(r.is_ok());
        assert_eq!(s.get_object("Message", &Json::str("m1")).unwrap().revision, before);
        assert!(e.verify_audit().is_ok());
    }

    #[test]
    fn dry_run_revoke_device_leaves_device_and_allows_real_run() {
        let (mut s, mut e, t) = world();
        let before = s.get_object("Device", &Json::str("d1")).unwrap().revision;
        let none = BTreeMap::new();
        e.execute(&mut s, &alice(), "revoke_device", &Json::str("d1"), &none, t + 1, true).unwrap();
        let d = s.get_object("Device", &Json::str("d1")).unwrap();
        assert_eq!(d.revision, before);
        assert_eq!(d.get("revoked"), Some(&Json::Bool(false)));
        assert!(e.execute(&mut s, &alice(), "revoke_device", &Json::str("d1"), &none, t + 2, false).is_ok());
        assert!(e.verify_audit().is_ok());
    }

    #[test]
    fn restore_audit_round_trips_and_rejects_tampering_and_non_empty_log() {
        let (mut s, mut e, t) = world();
        send(&mut e, &mut s, &alice(), "m1", t + 1, false).unwrap();
        let exported = e.audit_to_json();
        let head = e.verify_audit().unwrap();

        let mut fresh = ActionEngine::with_domain(&s).unwrap();
        fresh.restore_audit(&exported).unwrap();
        assert_eq!(fresh.verify_audit().unwrap(), head);
        assert_eq!(fresh.audit_log().len(), e.audit_log().len());

        // restoring into a non-empty log is refused
        assert!(fresh.restore_audit(&exported).is_err());

        // a tampered entry fails hash-chain verification
        let tampered = exported.to_text().replacen("alice", "mallory", 1);
        let tampered = Json::parse(&tampered).unwrap();
        let mut other = ActionEngine::with_domain(&s).unwrap();
        assert!(other.restore_audit(&tampered).is_err());
        assert!(other.audit_log().is_empty());
    }
}
