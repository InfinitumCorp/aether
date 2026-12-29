//! Unity-Catalog-style ontology registry: typed object types, link types and governed
//! metric definitions with schema validation on registration and on writes, plus an
//! append-only record of every version bump.
//!
//! The registry never stores object instances; it is the schema every write is checked
//! against and the single source of truth for how metrics are computed.

use std::collections::BTreeMap;

use super::json::Json;
use crate::AetherError;

/// Oldest ontology schema understood by this module.
pub const ONTOLOGY_SCHEMA: u32 = 1;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_DESCRIPTION_LEN: usize = 512;
pub const MAX_PROPERTIES: usize = 128;
pub const MAX_TAGS: usize = 16;
pub const MAX_ALLOWED_VALUES: usize = 64;

fn bad(reason: &str) -> AetherError {
    AetherError::malformed(reason)
}

fn valid_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    s.len() <= MAX_NAME_LEN && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn check_name(s: &str, what: &str) -> Result<(), AetherError> {
    if valid_name(s) {
        Ok(())
    } else {
        Err(bad(&format!("ontology {what} name must match [A-Za-z_][A-Za-z0-9_]{{0,63}}")))
    }
}

fn check_text(s: &str, max: usize, what: &str) -> Result<(), AetherError> {
    if s.chars().count() > max || s.chars().any(|c| c.is_control()) {
        return Err(bad(&format!("ontology {what} must be at most {max} characters on one line")));
    }
    Ok(())
}

/// Property names that would carry plaintext message content or key material.
/// The ontology describes data; it never holds bodies, ciphertexts or secrets.
const FORBIDDEN_PROPERTY_NAMES: &[&str] = &[
    "body", "content", "plaintext", "ciphertext", "key", "keys", "secret", "secrets", "private_key", "passphrase",
    "password", "token", "message_body", "key_material",
];

fn forbidden_property_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    FORBIDDEN_PROPERTY_NAMES.contains(&lower.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyType {
    String,
    Integer,
    Number,
    Boolean,
    Timestamp,
    Reference,
}

impl PropertyType {
    pub fn as_str(&self) -> &'static str {
        match self {
            PropertyType::String => "string",
            PropertyType::Integer => "integer",
            PropertyType::Number => "number",
            PropertyType::Boolean => "boolean",
            PropertyType::Timestamp => "timestamp",
            PropertyType::Reference => "reference",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "string" => PropertyType::String,
            "integer" => PropertyType::Integer,
            "number" => PropertyType::Number,
            "boolean" => PropertyType::Boolean,
            "timestamp" => PropertyType::Timestamp,
            "reference" => PropertyType::Reference,
            _ => return None,
        })
    }

    fn numeric(&self) -> bool {
        matches!(self, PropertyType::Integer | PropertyType::Number | PropertyType::Timestamp)
    }

    /// Checks that `v` is a valid value for this property type.
    pub fn accepts(&self, v: &Json) -> bool {
        match self {
            PropertyType::String | PropertyType::Reference => v.as_str().is_some(),
            PropertyType::Integer | PropertyType::Timestamp => v.as_i64().is_some(),
            PropertyType::Number => v.as_f64().is_some(),
            PropertyType::Boolean => v.as_bool().is_some(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyDef {
    pub name: String,
    pub kind: PropertyType,
    pub required: bool,
    /// Column-level protection: the policy engine masks or refuses this property
    /// unless the caller is cleared for it.
    pub sensitive: bool,
    /// Optional closed set of allowed string values.
    pub allowed: Vec<String>,
    pub description: String,
}

impl PropertyDef {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("name", Json::str(&self.name)),
            ("type", Json::str(self.kind.as_str())),
            ("required", Json::Bool(self.required)),
            ("sensitive", Json::Bool(self.sensitive)),
            ("allowed", Json::Arr(self.allowed.iter().map(Json::str).collect())),
            ("description", Json::str(&self.description)),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let name = req_str(v, "name")?;
        let kind = PropertyType::parse(&req_str(v, "type")?).ok_or_else(|| bad("unknown property type"))?;
        Ok(Self {
            name,
            kind,
            required: opt_bool(v, "required"),
            sensitive: opt_bool(v, "sensitive"),
            allowed: opt_str_arr(v, "allowed"),
            description: opt_str(v, "description"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectType {
    pub name: String,
    pub primary_key: String,
    pub properties: Vec<PropertyDef>,
    pub version: u32,
    pub tags: Vec<String>,
    pub deprecated: bool,
    pub description: String,
}

impl ObjectType {
    pub fn property(&self, name: &str) -> Option<&PropertyDef> {
        self.properties.iter().find(|p| p.name == name)
    }

    fn check_shape(&self) -> Result<(), AetherError> {
        check_name(&self.name, "object type")?;
        check_text(&self.description, MAX_DESCRIPTION_LEN, "description")?;
        if self.version == 0 {
            return Err(bad("object type version starts at 1"));
        }
        if self.properties.is_empty() || self.properties.len() > MAX_PROPERTIES {
            return Err(bad("object type must declare between 1 and 128 properties"));
        }
        if self.tags.len() > MAX_TAGS {
            return Err(bad("object type carries at most 16 tags"));
        }
        for t in &self.tags {
            check_name(t, "tag")?;
        }
        let mut seen: Vec<&str> = Vec::with_capacity(self.properties.len());
        for p in &self.properties {
            check_name(&p.name, "property")?;
            if forbidden_property_name(&p.name) {
                return Err(bad("property name looks like message content or key material; the ontology never stores those"));
            }
            if seen.contains(&p.name.as_str()) {
                return Err(bad("duplicate property name"));
            }
            seen.push(&p.name);
            check_text(&p.description, MAX_DESCRIPTION_LEN, "property description")?;
            if p.allowed.len() > MAX_ALLOWED_VALUES {
                return Err(bad("property declares at most 64 allowed values"));
            }
            if !p.allowed.is_empty() && p.kind != PropertyType::String {
                return Err(bad("only string properties may declare allowed values"));
            }
        }
        let pk = self.property(&self.primary_key).ok_or_else(|| bad("primary key must name a declared property"))?;
        if !matches!(pk.kind, PropertyType::String | PropertyType::Integer) {
            return Err(bad("primary key must be a string or integer property"));
        }
        if !pk.required {
            return Err(bad("primary key property must be required"));
        }
        Ok(())
    }

    pub fn to_json(&self) -> Json {
        Json::obj([
            ("name", Json::str(&self.name)),
            ("primary_key", Json::str(&self.primary_key)),
            ("properties", Json::Arr(self.properties.iter().map(PropertyDef::to_json).collect())),
            ("version", Json::int(self.version as i64)),
            ("tags", Json::Arr(self.tags.iter().map(Json::str).collect())),
            ("deprecated", Json::Bool(self.deprecated)),
            ("description", Json::str(&self.description)),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let props = v.get("properties").and_then(Json::as_arr).ok_or_else(|| bad("object type needs a properties array"))?;
        let version = v.get("version").and_then(Json::as_i64).ok_or_else(|| bad("object type needs a version"))?;
        let version = u32::try_from(version).map_err(|_| bad("invalid object type version"))?;
        Ok(Self {
            name: req_str(v, "name")?,
            primary_key: req_str(v, "primary_key")?,
            properties: props.iter().map(PropertyDef::from_json).collect::<Result<_, _>>()?,
            version,
            tags: opt_str_arr(v, "tags"),
            deprecated: opt_bool(v, "deprecated"),
            description: opt_str(v, "description"),
        })
    }
}

/// Cardinality is read from the source object type towards the target object type:
/// `OneToMany` means one source object may link to many target objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cardinality {
    OneToOne,
    OneToMany,
    ManyToOne,
    ManyToMany,
}

impl Cardinality {
    pub fn as_str(&self) -> &'static str {
        match self {
            Cardinality::OneToOne => "one_to_one",
            Cardinality::OneToMany => "one_to_many",
            Cardinality::ManyToOne => "many_to_one",
            Cardinality::ManyToMany => "many_to_many",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "one_to_one" => Cardinality::OneToOne,
            "one_to_many" => Cardinality::OneToMany,
            "many_to_one" => Cardinality::ManyToOne,
            "many_to_many" => Cardinality::ManyToMany,
            _ => return None,
        })
    }

    /// True when a source object may have at most one link of this type.
    pub fn source_unique(&self) -> bool {
        matches!(self, Cardinality::OneToOne | Cardinality::ManyToOne)
    }

    /// True when a target object may be linked from at most one source object.
    pub fn target_unique(&self) -> bool {
        matches!(self, Cardinality::OneToOne | Cardinality::OneToMany)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkType {
    pub name: String,
    pub source: String,
    pub target: String,
    pub cardinality: Cardinality,
    /// When false the link may also be traversed from target to source.
    pub directional: bool,
    pub version: u32,
    pub deprecated: bool,
    pub description: String,
}

impl LinkType {
    fn check_shape(&self) -> Result<(), AetherError> {
        check_name(&self.name, "link type")?;
        check_name(&self.source, "link source")?;
        check_name(&self.target, "link target")?;
        check_text(&self.description, MAX_DESCRIPTION_LEN, "description")?;
        if self.version == 0 {
            return Err(bad("link type version starts at 1"));
        }
        Ok(())
    }

    pub fn to_json(&self) -> Json {
        Json::obj([
            ("name", Json::str(&self.name)),
            ("source", Json::str(&self.source)),
            ("target", Json::str(&self.target)),
            ("cardinality", Json::str(self.cardinality.as_str())),
            ("directional", Json::Bool(self.directional)),
            ("version", Json::int(self.version as i64)),
            ("deprecated", Json::Bool(self.deprecated)),
            ("description", Json::str(&self.description)),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let version = v.get("version").and_then(Json::as_i64).ok_or_else(|| bad("link type needs a version"))?;
        let version = u32::try_from(version).map_err(|_| bad("invalid link type version"))?;
        Ok(Self {
            name: req_str(v, "name")?,
            source: req_str(v, "source")?,
            target: req_str(v, "target")?,
            cardinality: Cardinality::parse(&req_str(v, "cardinality")?).ok_or_else(|| bad("unknown link cardinality"))?,
            directional: v.get("directional").and_then(Json::as_bool).unwrap_or(true),
            version,
            deprecated: opt_bool(v, "deprecated"),
            description: opt_str(v, "description"),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    DistinctCount,
    /// A governed ratio of two other metrics on the same object type.
    Ratio,
}

impl MetricKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MetricKind::Count => "count",
            MetricKind::Sum => "sum",
            MetricKind::Avg => "avg",
            MetricKind::Min => "min",
            MetricKind::Max => "max",
            MetricKind::DistinctCount => "distinct_count",
            MetricKind::Ratio => "ratio",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "count" => MetricKind::Count,
            "sum" => MetricKind::Sum,
            "avg" => MetricKind::Avg,
            "min" => MetricKind::Min,
            "max" => MetricKind::Max,
            "distinct_count" => MetricKind::DistinctCount,
            "ratio" => MetricKind::Ratio,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    /// True when the property is absent or null.
    IsNull,
    /// True when the property is present and not null.
    IsNotNull,
}

impl FilterOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            FilterOp::Eq => "eq",
            FilterOp::Ne => "ne",
            FilterOp::Lt => "lt",
            FilterOp::Lte => "lte",
            FilterOp::Gt => "gt",
            FilterOp::Gte => "gte",
            FilterOp::IsNull => "is_null",
            FilterOp::IsNotNull => "is_not_null",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "eq" => FilterOp::Eq,
            "ne" => FilterOp::Ne,
            "lt" => FilterOp::Lt,
            "lte" => FilterOp::Lte,
            "gt" => FilterOp::Gt,
            "gte" => FilterOp::Gte,
            "is_null" => FilterOp::IsNull,
            "is_not_null" => FilterOp::IsNotNull,
            _ => return None,
        })
    }
}

/// One canonical condition every instance counted by a metric must satisfy.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricFilter {
    pub property: String,
    pub op: FilterOp,
    pub value: Json,
}

impl MetricFilter {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("property", Json::str(&self.property)),
            ("op", Json::str(self.op.as_str())),
            ("value", self.value.clone()),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let value = v.get("value").cloned().ok_or_else(|| bad("metric filter needs a value"))?;
        Ok(Self {
            property: req_str(v, "property")?,
            op: FilterOp::parse(&req_str(v, "op")?).ok_or_else(|| bad("unknown metric filter operator"))?,
            value,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricDef {
    pub name: String,
    pub object_type: String,
    pub kind: MetricKind,
    /// The property aggregated; unused by `Count` and `Ratio`, required by every other kind.
    pub property: Option<String>,
    /// Ratio metrics only: the governed numerator metric (same object type).
    pub numerator: Option<String>,
    /// Ratio metrics only: the governed denominator metric (same object type).
    pub denominator: Option<String>,
    /// Optional governed filter; the metric has exactly one computation.
    pub filter: Option<MetricFilter>,
    pub unit: String,
    pub description: String,
    pub version: u32,
    pub deprecated: bool,
}

impl MetricDef {
    fn check_shape(&self) -> Result<(), AetherError> {
        check_name(&self.name, "metric")?;
        check_name(&self.object_type, "metric object type")?;
        check_text(&self.description, MAX_DESCRIPTION_LEN, "description")?;
        check_text(&self.unit, 32, "unit")?;
        if self.version == 0 {
            return Err(bad("metric version starts at 1"));
        }
        if self.kind == MetricKind::Ratio {
            if self.property.is_some() {
                return Err(bad("ratio metrics do not name a property"));
            }
            if self.numerator.is_none() || self.denominator.is_none() {
                return Err(bad("ratio metrics name a numerator and a denominator metric"));
            }
            if self.filter.is_some() {
                return Err(bad("ratio metrics inherit the filters of their part metrics"));
            }
        } else {
            if self.numerator.is_some() || self.denominator.is_some() {
                return Err(bad("only ratio metrics name numerator and denominator metrics"));
            }
            if self.kind == MetricKind::Count && self.property.is_some() {
                return Err(bad("count metrics do not name a property"));
            }
            if self.kind != MetricKind::Count && self.property.is_none() {
                return Err(bad("metric kind needs a property to aggregate"));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Json {
        Json::obj([
            ("name", Json::str(&self.name)),
            ("object_type", Json::str(&self.object_type)),
            ("kind", Json::str(self.kind.as_str())),
            ("property", self.property.as_ref().map_or(Json::Null, Json::str)),
            ("numerator", self.numerator.as_ref().map_or(Json::Null, Json::str)),
            ("denominator", self.denominator.as_ref().map_or(Json::Null, Json::str)),
            ("filter", self.filter.as_ref().map_or(Json::Null, MetricFilter::to_json)),
            ("unit", Json::str(&self.unit)),
            ("description", Json::str(&self.description)),
            ("version", Json::int(self.version as i64)),
            ("deprecated", Json::Bool(self.deprecated)),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let version = v.get("version").and_then(Json::as_i64).ok_or_else(|| bad("metric needs a version"))?;
        let version = u32::try_from(version).map_err(|_| bad("invalid metric version"))?;
        let property = match v.get("property") {
            None | Some(Json::Null) => None,
            Some(p) => Some(p.as_str().ok_or_else(|| bad("metric property must be a string"))?.to_owned()),
        };
        let opt_name = |key: &str| -> Result<Option<String>, AetherError> {
            match v.get(key) {
                None | Some(Json::Null) => Ok(None),
                Some(p) => Ok(Some(p.as_str().ok_or_else(|| bad(&format!("metric {key} must be a string")))?.to_owned())),
            }
        };
        let filter = match v.get("filter") {
            None | Some(Json::Null) => None,
            Some(f) => Some(MetricFilter::from_json(f)?),
        };
        Ok(Self {
            name: req_str(v, "name")?,
            object_type: req_str(v, "object_type")?,
            kind: MetricKind::parse(&req_str(v, "kind")?).ok_or_else(|| bad("unknown metric kind"))?,
            property,
            numerator: opt_name("numerator")?,
            denominator: opt_name("denominator")?,
            filter,
            unit: opt_str(v, "unit"),
            description: opt_str(v, "description"),
            version,
            deprecated: opt_bool(v, "deprecated"),
        })
    }
}

/// One recorded schema version bump (append-only history).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaChange {
    /// `object`, `link` or `metric`.
    pub kind: String,
    pub name: String,
    pub version: u32,
    pub at_ms: i64,
    pub note: String,
}

impl SchemaChange {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("kind", Json::str(&self.kind)),
            ("name", Json::str(&self.name)),
            ("version", Json::int(self.version as i64)),
            ("at_ms", Json::int(self.at_ms)),
            ("note", Json::str(&self.note)),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let version = v.get("version").and_then(Json::as_i64).ok_or_else(|| bad("schema change needs a version"))?;
        Ok(Self {
            kind: req_str(v, "kind")?,
            name: req_str(v, "name")?,
            version: u32::try_from(version).map_err(|_| bad("invalid schema change version"))?,
            at_ms: v.get("at_ms").and_then(Json::as_i64).ok_or_else(|| bad("schema change needs at_ms"))?,
            note: opt_str(v, "note"),
        })
    }
}

fn req_str(v: &Json, key: &str) -> Result<String, AetherError> {
    v.get(key).and_then(Json::as_str).map(str::to_owned).ok_or_else(|| bad(&format!("missing or invalid field `{key}`")))
}

fn opt_str(v: &Json, key: &str) -> String {
    v.get(key).and_then(Json::as_str).unwrap_or_default().to_owned()
}

fn opt_bool(v: &Json, key: &str) -> bool {
    v.get(key).and_then(Json::as_bool).unwrap_or(false)
}

fn opt_str_arr(v: &Json, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Json::as_arr)
        .map(|a| a.iter().filter_map(Json::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The ontology registry. Deterministic ordering (`BTreeMap`) keeps serialized output
/// stable across runs and platforms.
#[derive(Debug, Clone, Default)]
pub struct OntologyRegistry {
    objects: BTreeMap<String, ObjectType>,
    links: BTreeMap<String, LinkType>,
    metrics: BTreeMap<String, MetricDef>,
    history: Vec<SchemaChange>,
}

impl OntologyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn object_type(&self, name: &str) -> Option<&ObjectType> {
        self.objects.get(name)
    }

    pub fn link_type(&self, name: &str) -> Option<&LinkType> {
        self.links.get(name)
    }

    pub fn metric(&self, name: &str) -> Option<&MetricDef> {
        self.metrics.get(name)
    }

    pub fn object_types(&self) -> impl Iterator<Item = &ObjectType> {
        self.objects.values()
    }

    pub fn link_types(&self) -> impl Iterator<Item = &LinkType> {
        self.links.values()
    }

    pub fn metrics(&self) -> impl Iterator<Item = &MetricDef> {
        self.metrics.values()
    }

    /// Every link type whose source or target is `object_type`.
    pub fn links_for(&self, object_type: &str) -> Vec<&LinkType> {
        self.links.values().filter(|l| l.source == object_type || l.target == object_type).collect()
    }

    /// Every metric defined on `object_type`.
    pub fn metrics_for(&self, object_type: &str) -> Vec<&MetricDef> {
        self.metrics.values().filter(|m| m.object_type == object_type).collect()
    }

    /// Append-only schema history, oldest first.
    pub fn history(&self) -> &[SchemaChange] {
        &self.history
    }

    fn record(&mut self, kind: &str, name: &str, version: u32, at_ms: i64, note: &str) -> Result<(), AetherError> {
        check_text(note, MAX_DESCRIPTION_LEN, "change note")?;
        self.history.push(SchemaChange {
            kind: kind.to_owned(),
            name: name.to_owned(),
            version,
            at_ms,
            note: note.trim().to_owned(),
        });
        Ok(())
    }

    /// Registers a new object type (version 1) or a new version of an existing one.
    /// Returns the registered version.
    pub fn register_object_type(&mut self, def: ObjectType, at_ms: i64, note: &str) -> Result<u32, AetherError> {
        def.check_shape()?;
        if let Some(prev) = self.objects.get(&def.name) {
            if def.version != prev.version + 1 {
                return Err(bad("new object type version must be exactly previous version + 1"));
            }
            if def.primary_key != prev.primary_key {
                return Err(bad("an object type's primary key cannot change across versions"));
            }
            for old in &prev.properties {
                if def.property(&old.name).is_none() {
                    if self.metrics_for(&def.name).iter().any(|m| m.property.as_deref() == Some(old.name.as_str())) {
                        return Err(bad("cannot drop a property that a governed metric aggregates"));
                    }
                    if self.metrics_for(&def.name).iter().any(|m| m.filter.as_ref().is_some_and(|f| f.property == old.name)) {
                        return Err(bad("cannot drop a property that a governed metric filters on"));
                    }
                }
            }
        } else if def.version != 1 {
            return Err(bad("a new object type must start at version 1"));
        }
        let version = def.version;
        self.record("object", &def.name, version, at_ms, note)?;
        self.objects.insert(def.name.clone(), def);
        Ok(version)
    }

    /// Registers a new link type (version 1) or a new version of an existing one.
    /// Source and target object types must already be registered and not deprecated.
    pub fn register_link_type(&mut self, def: LinkType, at_ms: i64, note: &str) -> Result<u32, AetherError> {
        def.check_shape()?;
        for end in [&def.source, &def.target] {
            let t = self.objects.get(end).ok_or_else(|| bad("link endpoint object type is not registered"))?;
            if t.deprecated {
                return Err(bad("link endpoint object type is deprecated"));
            }
        }
        if let Some(prev) = self.links.get(&def.name) {
            if def.version != prev.version + 1 {
                return Err(bad("new link type version must be exactly previous version + 1"));
            }
            if def.source != prev.source || def.target != prev.target {
                return Err(bad("a link type's source and target types cannot change across versions"));
            }
        } else if def.version != 1 {
            return Err(bad("a new link type must start at version 1"));
        }
        let version = def.version;
        self.record("link", &def.name, version, at_ms, note)?;
        self.links.insert(def.name.clone(), def);
        Ok(version)
    }

    /// Registers a new governed metric (version 1) or a new version of an existing one.
    /// The aggregated and filtered properties must exist and have compatible types.
    pub fn register_metric(&mut self, def: MetricDef, at_ms: i64, note: &str) -> Result<u32, AetherError> {
        def.check_shape()?;
        let object = self.objects.get(&def.object_type).ok_or_else(|| bad("metric object type is not registered"))?;
        if let Some(p) = &def.property {
            let prop = object.property(p).ok_or_else(|| bad("metric aggregates an undeclared property"))?;
            let ok = match def.kind {
                MetricKind::Count | MetricKind::DistinctCount | MetricKind::Ratio => true,
                MetricKind::Sum | MetricKind::Avg => prop.kind.numeric(),
                MetricKind::Min | MetricKind::Max => prop.kind.numeric() || prop.kind == PropertyType::String,
            };
            if !ok {
                return Err(bad("metric kind is not valid for the property type"));
            }
        }
        if let Some(f) = &def.filter {
            let prop = object.property(&f.property).ok_or_else(|| bad("metric filter names an undeclared property"))?;
            let null_check = matches!(f.op, FilterOp::IsNull | FilterOp::IsNotNull);
            if null_check {
                if f.value != Json::Null {
                    return Err(bad("null checks take a null filter value"));
                }
            } else {
                if !prop.kind.accepts(&f.value) {
                    return Err(bad("metric filter value does not match the property type"));
                }
                if matches!(f.op, FilterOp::Lt | FilterOp::Lte | FilterOp::Gt | FilterOp::Gte) && !prop.kind.numeric() {
                    return Err(bad("ordered metric filters need a numeric property"));
                }
            }
        }
        if def.kind == MetricKind::Ratio {
            let numerator = def.numerator.as_deref().unwrap_or_default();
            let denominator = def.denominator.as_deref().unwrap_or_default();
            if numerator == denominator {
                return Err(bad("ratio metric numerator and denominator must differ"));
            }
            for part in [numerator, denominator] {
                if part == def.name {
                    return Err(bad("a ratio metric cannot reference itself"));
                }
                let dep = self.metrics.get(part).ok_or_else(|| bad("ratio metric references an unregistered metric"))?;
                if dep.object_type != def.object_type {
                    return Err(bad("ratio metric parts must share the object type"));
                }
                if dep.kind == MetricKind::Ratio {
                    return Err(bad("ratio metric parts must be non-ratio metrics"));
                }
            }
        }
        if let Some(prev) = self.metrics.get(&def.name) {
            if def.version != prev.version + 1 {
                return Err(bad("new metric version must be exactly previous version + 1"));
            }
        } else if def.version != 1 {
            return Err(bad("a new metric must start at version 1"));
        }
        let version = def.version;
        self.record("metric", &def.name, version, at_ms, note)?;
        self.metrics.insert(def.name.clone(), def);
        Ok(version)
    }

    /// Validates one object instance against its registered object type: every required
    /// property present, no unknown property, every value of the declared type, enum
    /// membership and the primary key set.
    pub fn validate_object(&self, type_name: &str, props: &BTreeMap<String, Json>) -> Result<(), AetherError> {
        let t = self.objects.get(type_name).ok_or_else(|| bad("object type is not registered"))?;
        if t.deprecated {
            return Err(AetherError::state("object type is deprecated; writes are refused"));
        }
        for key in props.keys() {
            if t.property(key).is_none() {
                return Err(bad("object carries an undeclared property"));
            }
        }
        for p in &t.properties {
            match props.get(&p.name) {
                Some(v) if v == &Json::Null => {
                    if p.required {
                        return Err(bad(&format!("required property `{}` is missing", p.name)));
                    }
                }
                Some(v) => {
                    if !p.kind.accepts(v) {
                        return Err(bad(&format!("property `{}` has the wrong type", p.name)));
                    }
                    if !p.allowed.is_empty() && !v.as_str().is_some_and(|s| p.allowed.iter().any(|a| a == s)) {
                        return Err(bad(&format!("property `{}` is outside its allowed values", p.name)));
                    }
                }
                None => {
                    if p.required {
                        return Err(bad(&format!("required property `{}` is missing", p.name)));
                    }
                }
            }
        }
        if props.get(&t.primary_key).is_none_or(|v| v == &Json::Null) {
            return Err(bad("primary key property is missing"));
        }
        Ok(())
    }

    /// Serializes the whole registry (schema + history) for persistence.
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("schema", Json::int(ONTOLOGY_SCHEMA as i64)),
            ("objects", Json::Arr(self.objects.values().map(ObjectType::to_json).collect())),
            ("links", Json::Arr(self.links.values().map(LinkType::to_json).collect())),
            ("metrics", Json::Arr(self.metrics.values().map(MetricDef::to_json).collect())),
            ("history", Json::Arr(self.history.iter().map(SchemaChange::to_json).collect())),
        ])
    }

    /// Restores a registry from [`OntologyRegistry::to_json`] output, re-validating every
    /// definition so a corrupted or hand-edited file cannot inject an invalid schema.
    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let schema = v.get("schema").and_then(Json::as_i64).ok_or_else(|| bad("ontology registry needs a schema version"))?;
        if schema != ONTOLOGY_SCHEMA as i64 {
            return Err(bad("unsupported ontology registry schema version"));
        }
        let arr = |key: &str| -> Result<&[Json], AetherError> {
            v.get(key).and_then(Json::as_arr).ok_or_else(|| bad(&format!("ontology registry needs a `{key}` array")))
        };
        let mut reg = OntologyRegistry::new();
        for o in arr("objects")? {
            let def = ObjectType::from_json(o)?;
            def.check_shape()?;
            reg.objects.insert(def.name.clone(), def);
        }
        for l in arr("links")? {
            let def = LinkType::from_json(l)?;
            def.check_shape()?;
            if !reg.objects.contains_key(&def.source) || !reg.objects.contains_key(&def.target) {
                return Err(bad("link endpoint object type is not registered"));
            }
            reg.links.insert(def.name.clone(), def);
        }
        for m in arr("metrics")? {
            let def = MetricDef::from_json(m)?;
            def.check_shape()?;
            if !reg.objects.contains_key(&def.object_type) {
                return Err(bad("metric object type is not registered"));
            }
            reg.metrics.insert(def.name.clone(), def);
        }
        for h in arr("history")? {
            reg.history.push(SchemaChange::from_json(h)?);
        }
        Ok(reg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop(name: &str, kind: PropertyType, required: bool) -> PropertyDef {
        PropertyDef {
            name: name.to_owned(),
            kind,
            required,
            sensitive: false,
            allowed: Vec::new(),
            description: String::new(),
        }
    }

    fn device_type(version: u32) -> ObjectType {
        ObjectType {
            name: "Device".to_owned(),
            primary_key: "id".to_owned(),
            properties: vec![
                prop("id", PropertyType::String, true),
                prop("label", PropertyType::String, false),
                prop("revoked", PropertyType::Boolean, false),
            ],
            version,
            tags: vec!["mesh".to_owned()],
            deprecated: false,
            description: "A paired device".to_owned(),
        }
    }

    fn identity_type() -> ObjectType {
        ObjectType {
            name: "Identity".to_owned(),
            primary_key: "id".to_owned(),
            properties: vec![prop("id", PropertyType::String, true), prop("fingerprint", PropertyType::String, true)],
            version: 1,
            tags: Vec::new(),
            deprecated: false,
            description: String::new(),
        }
    }

    fn owns_link(version: u32) -> LinkType {
        LinkType {
            name: "Identity_owns_Device".to_owned(),
            source: "Identity".to_owned(),
            target: "Device".to_owned(),
            cardinality: Cardinality::OneToMany,
            directional: true,
            version,
            deprecated: false,
            description: String::new(),
        }
    }

    #[test]
    fn registers_and_looks_up_types() {
        let mut reg = OntologyRegistry::new();
        assert_eq!(reg.register_object_type(identity_type(), 1_000, "initial").unwrap(), 1);
        assert_eq!(reg.register_object_type(device_type(1), 1_001, "initial").unwrap(), 1);
        assert_eq!(reg.register_link_type(owns_link(1), 1_002, "initial").unwrap(), 1);
        assert_eq!(reg.object_types().count(), 2);
        assert_eq!(reg.links_for("Device").len(), 1);
        assert_eq!(reg.history().len(), 3);
        assert_eq!(reg.object_type("Device").unwrap().property("label").unwrap().kind, PropertyType::String);
    }

    #[test]
    fn links_for_and_metrics_for_cover_both_endpoints_and_unknown_types() {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(identity_type(), 0, "").unwrap();
        reg.register_object_type(device_type(1), 0, "").unwrap();
        reg.register_link_type(owns_link(1), 0, "").unwrap();
        assert_eq!(reg.links_for("Identity").len(), 1, "source end");
        assert_eq!(reg.links_for("Device").len(), 1, "target end");
        assert!(reg.links_for("Nope").is_empty());
        assert!(reg.metrics_for("Device").is_empty());
        assert!(reg.metrics_for("Nope").is_empty());
    }

    #[test]
    fn rejects_invalid_object_definitions() {
        let mut reg = OntologyRegistry::new();
        let mut no_pk = device_type(1);
        no_pk.primary_key = "missing".to_owned();
        assert!(reg.register_object_type(no_pk, 0, "").is_err());

        let mut optional_pk = device_type(1);
        optional_pk.properties[0].required = false;
        assert!(reg.register_object_type(optional_pk, 0, "").is_err());

        let mut dup = device_type(1);
        dup.properties.push(prop("label", PropertyType::String, false));
        assert!(reg.register_object_type(dup, 0, "").is_err());

        let mut bad_name = device_type(1);
        bad_name.name = "De vice!".to_owned();
        assert!(reg.register_object_type(bad_name, 0, "").is_err());

        let mut forbidden = device_type(1);
        forbidden.properties.push(prop("plaintext", PropertyType::String, false));
        assert!(reg.register_object_type(forbidden, 0, "").is_err());

        let mut enum_on_int = device_type(1);
        enum_on_int.properties[2].allowed = vec!["yes".to_owned()];
        assert!(reg.register_object_type(enum_on_int, 0, "").is_err());

        assert!(reg.register_object_type(device_type(2), 0, "").is_err(), "new types start at v1");
    }

    #[test]
    fn version_bumps_are_enforced_and_recorded() {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(device_type(1), 10, "initial").unwrap();
        // Skipping a version is refused.
        assert!(reg.register_object_type(device_type(3), 20, "skip").is_err());
        // Re-registering the same version is refused.
        assert!(reg.register_object_type(device_type(1), 20, "again").is_err());
        // A proper bump adds a property.
        let mut v2 = device_type(2);
        v2.properties.push(prop("last_seen_ms", PropertyType::Timestamp, false));
        assert_eq!(reg.register_object_type(v2, 30, "add last_seen_ms").unwrap(), 2);
        let hist = reg.history();
        assert_eq!(hist.last().unwrap().version, 2);
        assert_eq!(hist.last().unwrap().note, "add last_seen_ms");
        assert_eq!(hist.last().unwrap().at_ms, 30);
    }

    #[test]
    fn primary_key_and_metric_referenced_properties_are_protected() {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(device_type(1), 0, "").unwrap();
        let mut pk_changed = device_type(2);
        pk_changed.primary_key = "label".to_owned();
        pk_changed.properties[1].required = true;
        assert!(reg.register_object_type(pk_changed, 1, "").is_err());

        reg.register_metric(
            MetricDef {
                name: "revoked_devices".to_owned(),
                object_type: "Device".to_owned(),
                kind: MetricKind::Sum,
                property: Some("label".to_owned()),
                numerator: None,
                denominator: None,
                filter: None,
                unit: String::new(),
                description: String::new(),
                version: 1,
                deprecated: false,
            },
            2,
            "metric",
        )
        .unwrap_err();
        reg.register_metric(
            MetricDef {
                name: "device_count".to_owned(),
                object_type: "Device".to_owned(),
                kind: MetricKind::Count,
                property: None,
                numerator: None,
                denominator: None,
                filter: Some(MetricFilter {
                    property: "revoked".to_owned(),
                    op: FilterOp::Eq,
                    value: Json::Bool(false),
                }),
                unit: String::new(),
                description: String::new(),
                version: 1,
                deprecated: false,
            },
            3,
            "metric",
        )
        .unwrap();
        // Dropping the filtered property while the metric depends on it is refused.
        let mut v2 = device_type(2);
        v2.properties.retain(|p| p.name != "revoked");
        assert!(reg.register_object_type(v2, 4, "drop revoked").is_err());
    }

    #[test]
    fn link_registration_checks_endpoints() {
        let mut reg = OntologyRegistry::new();
        assert!(reg.register_link_type(owns_link(1), 0, "").is_err(), "endpoints missing");
        reg.register_object_type(identity_type(), 0, "").unwrap();
        reg.register_object_type(device_type(1), 0, "").unwrap();
        reg.register_link_type(owns_link(1), 0, "").unwrap();
        assert!(reg.register_link_type(owns_link(3), 0, "").is_err(), "version skip");
        let mut renamed = owns_link(2);
        renamed.target = "Identity".to_owned();
        assert!(reg.register_link_type(renamed, 0, "").is_err(), "endpoints are fixed");
    }

    #[test]
    fn metric_registration_checks_types_and_filters() {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(device_type(1), 0, "").unwrap();
        let metric = |name: &str, kind: MetricKind, property: Option<&str>| MetricDef {
            name: name.to_owned(),
            object_type: "Device".to_owned(),
            kind,
            property: property.map(str::to_owned),
            numerator: None,
            denominator: None,
            filter: None,
            unit: String::new(),
            description: String::new(),
            version: 1,
            deprecated: false,
        };
        assert!(reg.register_metric(metric("m", MetricKind::Sum, Some("label")), 0, "").is_err());
        assert!(reg.register_metric(metric("m", MetricKind::Count, Some("label")), 0, "").is_err());
        assert!(reg.register_metric(metric("m", MetricKind::Avg, None), 0, "").is_err());
        assert!(reg.register_metric(metric("m", MetricKind::Sum, Some("nope")), 0, "").is_err());
        assert_eq!(reg.register_metric(metric("device_count", MetricKind::Count, None), 0, "").unwrap(), 1);

        let mut filtered = metric("unrevoked", MetricKind::Count, None);
        filtered.filter = Some(MetricFilter { property: "revoked".to_owned(), op: FilterOp::Gt, value: Json::Bool(true) });
        assert!(reg.register_metric(filtered, 0, "").is_err(), "ordered filter on boolean");
        let mut wrong_value = metric("unrevoked", MetricKind::Count, None);
        wrong_value.filter = Some(MetricFilter { property: "revoked".to_owned(), op: FilterOp::Eq, value: Json::str("no") });
        assert!(reg.register_metric(wrong_value, 0, "").is_err());
    }

    #[test]
    fn validates_object_writes() {
        let mut reg = OntologyRegistry::new();
        let mut device = device_type(1);
        device.properties[1].allowed = vec!["phone".to_owned(), "tablet".to_owned()];
        reg.register_object_type(device, 0, "").unwrap();
        let mut ok = BTreeMap::new();
        ok.insert("id".to_owned(), Json::str("dev-1"));
        ok.insert("label".to_owned(), Json::str("phone"));
        ok.insert("revoked".to_owned(), Json::Bool(false));
        assert!(reg.validate_object("Device", &ok).is_ok());

        let mut missing_pk = ok.clone();
        missing_pk.remove("id");
        assert!(reg.validate_object("Device", &missing_pk).is_err());

        let mut unknown = ok.clone();
        unknown.insert("colour".to_owned(), Json::str("blue"));
        assert!(reg.validate_object("Device", &unknown).is_err());

        let mut wrong_type = ok.clone();
        wrong_type.insert("revoked".to_owned(), Json::str("no"));
        assert!(reg.validate_object("Device", &wrong_type).is_err());

        let mut outside_enum = ok.clone();
        outside_enum.insert("label".to_owned(), Json::str("laptop"));
        assert!(reg.validate_object("Device", &outside_enum).is_err());

        assert!(reg.validate_object("Nope", &ok).is_err());

        let mut v2 = device_type(2);
        v2.deprecated = true;
        reg.register_object_type(v2, 1, "deprecate").unwrap();
        let err = reg.validate_object("Device", &ok).unwrap_err();
        assert!(matches!(err, AetherError::State { .. }));
    }

    #[test]
    fn json_round_trip_preserves_schema_and_history() {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(identity_type(), 10, "initial").unwrap();
        reg.register_object_type(device_type(1), 11, "initial").unwrap();
        reg.register_link_type(owns_link(1), 12, "initial").unwrap();
        reg.register_metric(
            MetricDef {
                name: "delivered_ratio".to_owned(),
                object_type: "Device".to_owned(),
                kind: MetricKind::DistinctCount,
                property: Some("label".to_owned()),
                numerator: None,
                denominator: None,
                filter: Some(MetricFilter { property: "revoked".to_owned(), op: FilterOp::Eq, value: Json::Bool(false) }),
                unit: "ratio".to_owned(),
                description: "share of devices that are not revoked".to_owned(),
                version: 1,
                deprecated: false,
            },
            13,
            "initial",
        )
        .unwrap();
        let text = reg.to_json().to_text();
        let restored = OntologyRegistry::from_json(&Json::parse(&text).unwrap()).unwrap();
        assert_eq!(restored.to_json().to_text(), text);
        assert_eq!(restored.history(), reg.history());
        assert_eq!(restored.metric("delivered_ratio").unwrap().kind, MetricKind::DistinctCount);
    }

    #[test]
    fn corrupted_registry_json_is_refused() {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(device_type(1), 0, "").unwrap();
        let mut doc = reg.to_json();
        if let Json::Obj(map) = &mut doc {
            map.insert("schema".to_owned(), Json::int(99));
        }
        assert!(OntologyRegistry::from_json(&doc).is_err());

        let mut doc = reg.to_json();
        if let Json::Obj(map) = &mut doc {
            map.insert(
                "links".to_owned(),
                Json::Arr(vec![owns_link(1).to_json()]),
            );
        }
        assert!(OntologyRegistry::from_json(&doc).is_err(), "dangling link endpoint");
    }
}
