//! The ontology object store: typed object instances and typed links, validated against the
//! [`OntologyRegistry`] on every write, with link cardinality enforced and a JSON
//! persistence round-trip that re-validates everything it loads.
//!
//! Only identifiers, timestamps, statuses and counts belong here. The registry refuses
//! properties named like message bodies or key material, so neither can reach the store.

use std::collections::BTreeMap;

use super::json::Json;
use super::registry::{Cardinality, OntologyRegistry};
use crate::AetherError;

fn bad(reason: &str) -> AetherError {
    AetherError::malformed(reason)
}

/// Canonical map key for an object id (a string or integer property value).
fn id_key(id: &Json) -> String {
    id.to_text()
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredObject {
    pub type_name: String,
    pub id: Json,
    pub properties: BTreeMap<String, Json>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    /// 1 on insert, +1 on every accepted update.
    pub revision: u64,
}

impl StoredObject {
    pub fn get(&self, property: &str) -> Option<&Json> {
        self.properties.get(property)
    }

    pub fn to_json(&self) -> Json {
        Json::obj([
            ("type", Json::str(&self.type_name)),
            ("id", self.id.clone()),
            ("properties", Json::Obj(self.properties.clone())),
            ("created_at_ms", Json::int(self.created_at_ms)),
            ("updated_at_ms", Json::int(self.updated_at_ms)),
            ("revision", Json::int(self.revision as i64)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredLink {
    pub link_type: String,
    pub source_id: Json,
    pub target_id: Json,
    pub created_at_ms: i64,
}

impl StoredLink {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("link_type", Json::str(&self.link_type)),
            ("source_id", self.source_id.clone()),
            ("target_id", self.target_id.clone()),
            ("created_at_ms", Json::int(self.created_at_ms)),
        ])
    }
}

/// In-memory ontology store backed by deterministic maps; [`OntologyStore::to_json`] is the
/// persistence format.
#[derive(Debug, Clone, Default)]
pub struct OntologyStore {
    registry: OntologyRegistry,
    objects: BTreeMap<(String, String), StoredObject>,
    links: BTreeMap<(String, String, String), StoredLink>,
}

impl OntologyStore {
    pub fn new(registry: OntologyRegistry) -> Self {
        Self { registry, objects: BTreeMap::new(), links: BTreeMap::new() }
    }

    pub fn registry(&self) -> &OntologyRegistry {
        &self.registry
    }

    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Inserts or updates one object of `type_name`. The properties are validated against
    /// the registered object type first; the primary key is taken from them.
    pub fn put_object(
        &mut self,
        type_name: &str,
        properties: BTreeMap<String, Json>,
        at_ms: i64,
    ) -> Result<StoredObject, AetherError> {
        self.registry.validate_object(type_name, &properties)?;
        let object_type = self.registry.object_type(type_name).ok_or_else(|| bad("object type is not registered"))?;
        let id = properties.get(&object_type.primary_key).cloned().ok_or_else(|| bad("primary key property is missing"))?;
        let key = (type_name.to_owned(), id_key(&id));
        let (created_at_ms, revision) = match self.objects.get(&key) {
            Some(prev) => {
                if at_ms <= prev.updated_at_ms {
                    return Err(AetherError::state("object update time must be later than the previous write"));
                }
                (prev.created_at_ms, prev.revision + 1)
            }
            None => (at_ms, 1),
        };
        let stored = StoredObject {
            type_name: type_name.to_owned(),
            id,
            properties,
            created_at_ms,
            updated_at_ms: at_ms,
            revision,
        };
        self.objects.insert(key, stored.clone());
        Ok(stored)
    }

    pub fn get_object(&self, type_name: &str, id: &Json) -> Option<&StoredObject> {
        self.objects.get(&(type_name.to_owned(), id_key(id)))
    }

    /// Every object of `type_name`, ordered by id.
    pub fn objects_of(&self, type_name: &str) -> Vec<&StoredObject> {
        self.objects.values().filter(|o| o.type_name == type_name).collect()
    }

    /// Deletes an object and every link that touches it. Returns false when it did not exist.
    pub fn delete_object(&mut self, type_name: &str, id: &Json) -> bool {
        let key = (type_name.to_owned(), id_key(id));
        if self.objects.remove(&key).is_none() {
            return false;
        }
        let idk = id_key(id);
        let touching: Vec<(String, String, String)> = self
            .links
            .iter()
            .filter(|(_, l)| {
                let source_type = self.link_source_type(&l.link_type);
                let target_type = self.link_target_type(&l.link_type);
                (id_key(&l.source_id) == idk && source_type == Some(type_name))
                    || (id_key(&l.target_id) == idk && target_type == Some(type_name))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in touching {
            self.links.remove(&k);
        }
        true
    }

    fn link_source_type(&self, link_type: &str) -> Option<&str> {
        self.registry.link_type(link_type).map(|l| l.source.as_str())
    }

    fn link_target_type(&self, link_type: &str) -> Option<&str> {
        self.registry.link_type(link_type).map(|l| l.target.as_str())
    }

    /// Creates a link between two existing objects. Cardinality is enforced from the link
    /// type definition: `one_to_one`/`many_to_one` allow one link per source,
    /// `one_to_one`/`one_to_many` allow one link per target. Re-creating the exact same link
    /// is idempotent and returns the existing link.
    pub fn link(
        &mut self,
        link_type: &str,
        source_id: &Json,
        target_id: &Json,
        at_ms: i64,
    ) -> Result<StoredLink, AetherError> {
        let def = self.registry.link_type(link_type).ok_or_else(|| bad("link type is not registered"))?.clone();
        if def.deprecated {
            return Err(AetherError::state("link type is deprecated; writes are refused"));
        }
        let source = self
            .get_object(&def.source, source_id)
            .ok_or_else(|| bad("link source object does not exist"))?;
        let target = self
            .get_object(&def.target, target_id)
            .ok_or_else(|| bad("link target object does not exist"))?;
        let source_key = id_key(source_id);
        let target_key = id_key(target_id);
        let key = (link_type.to_owned(), source_key.clone(), target_key.clone());
        if let Some(existing) = self.links.get(&key) {
            return Ok(existing.clone());
        }
        let source_id_key = id_key(&source.id);
        let target_id_key = id_key(&target.id);
        for l in self.links.values().filter(|l| l.link_type == link_type) {
            if def.cardinality.source_unique() && id_key(&l.source_id) == source_id_key {
                return Err(AetherError::state("link cardinality violation: source already linked"));
            }
            if def.cardinality.target_unique() && id_key(&l.target_id) == target_id_key {
                return Err(AetherError::state("link cardinality violation: target already linked"));
            }
        }
        let stored = StoredLink {
            link_type: link_type.to_owned(),
            source_id: source_id.clone(),
            target_id: target_id.clone(),
            created_at_ms: at_ms,
        };
        self.links.insert(key, stored.clone());
        Ok(stored)
    }

    /// Removes one link. Returns false when it did not exist.
    pub fn unlink(&mut self, link_type: &str, source_id: &Json, target_id: &Json) -> bool {
        self.links.remove(&(link_type.to_owned(), id_key(source_id), id_key(target_id))).is_some()
    }

    /// Links of `link_type` whose source is `source_id`, ordered by target id.
    pub fn links_from(&self, link_type: &str, source_id: &Json) -> Vec<&StoredLink> {
        let s = id_key(source_id);
        self.links.values().filter(|l| l.link_type == link_type && id_key(&l.source_id) == s).collect()
    }

    /// Links of `link_type` whose target is `target_id`, ordered by source id.
    pub fn links_to(&self, link_type: &str, target_id: &Json) -> Vec<&StoredLink> {
        let t = id_key(target_id);
        self.links.values().filter(|l| l.link_type == link_type && id_key(&l.target_id) == t).collect()
    }

    /// Every link that touches an object, in either role.
    pub fn links_touching(&self, type_name: &str, id: &Json) -> Vec<&StoredLink> {
        let key = id_key(id);
        self.links
            .values()
            .filter(|l| {
                (id_key(&l.source_id) == key && self.link_source_type(&l.link_type) == Some(type_name))
                    || (id_key(&l.target_id) == key && self.link_target_type(&l.link_type) == Some(type_name))
            })
            .collect()
    }

    /// Serializes registry, objects and links for persistence.
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("schema", Json::int(super::registry::ONTOLOGY_SCHEMA as i64)),
            ("registry", self.registry.to_json()),
            ("objects", Json::Arr(self.objects.values().map(StoredObject::to_json).collect())),
            ("links", Json::Arr(self.links.values().map(StoredLink::to_json).collect())),
        ])
    }

    /// Restores a store from [`OntologyStore::to_json`] output. Every object is re-validated
    /// against its type, every link endpoint must exist and the cardinality rules are
    /// re-checked, so a hand-edited file cannot smuggle in an invalid store.
    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let schema = v.get("schema").and_then(Json::as_i64).ok_or_else(|| bad("ontology store needs a schema version"))?;
        if schema != super::registry::ONTOLOGY_SCHEMA as i64 {
            return Err(bad("unsupported ontology store schema version"));
        }
        let registry_json = v.get("registry").ok_or_else(|| bad("ontology store needs a registry"))?;
        let registry = OntologyRegistry::from_json(registry_json)?;
        let mut store = OntologyStore::new(registry);
        let objects = v.get("objects").and_then(Json::as_arr).ok_or_else(|| bad("ontology store needs an objects array"))?;
        for o in objects {
            let type_name = o
                .get("type")
                .and_then(Json::as_str)
                .ok_or_else(|| bad("stored object needs a type"))?;
            let props = o
                .get("properties")
                .and_then(Json::as_obj)
                .ok_or_else(|| bad("stored object needs properties"))?
                .clone();
            let created = o.get("created_at_ms").and_then(Json::as_i64).ok_or_else(|| bad("stored object needs created_at_ms"))?;
            let updated = o.get("updated_at_ms").and_then(Json::as_i64).ok_or_else(|| bad("stored object needs updated_at_ms"))?;
            let revision = o.get("revision").and_then(Json::as_i64).ok_or_else(|| bad("stored object needs a revision"))?;
            if revision < 1 || created > updated || (revision == 1) != (created == updated) || revision - 1 > updated - created {
                return Err(bad("stored object history does not match its contents"));
            }
            let mut stored = store.put_object(type_name, props, created)?;
            // Updates are strictly later than the previous write, so a restored object with
            // `revision` writes spans `created..=updated`; restore its recorded history.
            stored.updated_at_ms = updated;
            stored.revision = revision as u64;
            let key = (stored.type_name.clone(), id_key(&stored.id));
            store.objects.insert(key, stored);
        }
        let links = v.get("links").and_then(Json::as_arr).ok_or_else(|| bad("ontology store needs a links array"))?;
        for l in links {
            let link_type = l
                .get("link_type")
                .and_then(Json::as_str)
                .ok_or_else(|| bad("stored link needs a link_type"))?;
            let source_id = l.get("source_id").cloned().ok_or_else(|| bad("stored link needs a source_id"))?;
            let target_id = l.get("target_id").cloned().ok_or_else(|| bad("stored link needs a target_id"))?;
            let at_ms = l.get("created_at_ms").and_then(Json::as_i64).ok_or_else(|| bad("stored link needs created_at_ms"))?;
            store.link(link_type, &source_id, &target_id, at_ms)?;
        }
        Ok(store)
    }
}

/// Cardinality helper used by the query engine and tests.
pub fn cardinality_of(registry: &OntologyRegistry, link_type: &str) -> Option<Cardinality> {
    registry.link_type(link_type).map(|l| l.cardinality)
}

/// File persistence: the store is written as canonical JSON through a temporary file and
/// an atomic rename, so a crash mid-write never leaves a truncated store behind.
#[cfg(not(target_arch = "wasm32"))]
impl OntologyStore {
    pub fn save_file(&self, path: &str) -> Result<(), AetherError> {
        let text = self.to_json().to_text();
        let tmp = format!("{path}.tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp).map_err(AetherError::vault)?;
            f.write_all(text.as_bytes()).map_err(AetherError::vault)?;
            // Flush to disk before the rename so a power loss cannot publish an empty file.
            f.sync_all().map_err(AetherError::vault)?;
        }
        std::fs::rename(&tmp, path).map_err(AetherError::vault)?;
        Ok(())
    }

    pub fn load_file(path: &str) -> Result<Self, AetherError> {
        let raw = std::fs::read_to_string(path).map_err(AetherError::vault)?;
        Self::from_json(&Json::parse(&raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::registry::{LinkType, ObjectType, PropertyDef, PropertyType};

    fn p(name: &str, kind: PropertyType, required: bool) -> PropertyDef {
        PropertyDef { name: name.to_owned(), kind, required, sensitive: false, allowed: Vec::new(), description: String::new() }
    }

    fn object(name: &str, props: Vec<PropertyDef>) -> ObjectType {
        ObjectType {
            name: name.to_owned(),
            primary_key: "id".to_owned(),
            properties: props,
            version: 1,
            tags: Vec::new(),
            deprecated: false,
            description: String::new(),
        }
    }

    fn link(name: &str, source: &str, target: &str, cardinality: Cardinality) -> LinkType {
        LinkType {
            name: name.to_owned(),
            source: source.to_owned(),
            target: target.to_owned(),
            cardinality,
            directional: true,
            version: 1,
            deprecated: false,
            description: String::new(),
        }
    }

    fn fixture() -> OntologyStore {
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(
            object("Identity", vec![p("id", PropertyType::String, true), p("fingerprint", PropertyType::String, true)]),
            0,
            "",
        )
        .unwrap();
        reg.register_object_type(
            object("Device", vec![p("id", PropertyType::String, true), p("revoked", PropertyType::Boolean, false)]),
            0,
            "",
        )
        .unwrap();
        reg.register_object_type(
            object("Conversation", vec![p("id", PropertyType::String, true), p("active", PropertyType::Boolean, false)]),
            0,
            "",
        )
        .unwrap();
        reg.register_object_type(
            object("Message", vec![p("id", PropertyType::String, true), p("sent_at_ms", PropertyType::Timestamp, false)]),
            0,
            "",
        )
        .unwrap();
        reg.register_link_type(link("Identity_owns_Device", "Identity", "Device", Cardinality::OneToMany), 0, "").unwrap();
        reg.register_link_type(link("Conversation_has_Message", "Conversation", "Message", Cardinality::OneToMany), 0, "").unwrap();
        reg.register_link_type(link("Device_primary_Identity", "Device", "Identity", Cardinality::OneToOne), 0, "").unwrap();
        OntologyStore::new(reg)
    }

    fn props(pairs: &[(&str, Json)]) -> BTreeMap<String, Json> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
    }

    #[test]
    fn put_get_update_and_delete_objects() {
        let mut s = fixture();
        let o = s.put_object("Device", props(&[("id", Json::str("d1")), ("revoked", Json::Bool(false))]), 100).unwrap();
        assert_eq!(o.revision, 1);
        assert_eq!(s.object_count(), 1);
        assert_eq!(s.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));

        let updated = s.put_object("Device", props(&[("id", Json::str("d1")), ("revoked", Json::Bool(true))]), 200).unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(updated.created_at_ms, 100);
        assert_eq!(updated.updated_at_ms, 200);
        assert_eq!(s.object_count(), 1);

        assert!(s.put_object("Device", props(&[("id", Json::str("d1"))]), 150).is_err(), "time went backwards");
        assert!(s.put_object("Device", props(&[("id", Json::str("d2")), ("bogus", Json::int(1))]), 300).is_err());
        assert!(s.put_object("Nope", props(&[("id", Json::str("x"))]), 300).is_err());

        assert!(s.delete_object("Device", &Json::str("d1")));
        assert!(!s.delete_object("Device", &Json::str("d1")));
        assert_eq!(s.object_count(), 0);
    }

    #[test]
    fn links_require_existing_endpoints_of_the_right_type() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp"))]), 1).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d1"))]), 1).unwrap();
        assert!(s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("missing"), 2).is_err());
        assert!(s.link("Identity_owns_Device", &Json::str("d1"), &Json::str("i1"), 2).is_err(), "wrong endpoint types");
        assert!(s.link("No_such_link", &Json::str("i1"), &Json::str("d1"), 2).is_err());
        let l = s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 2).unwrap();
        assert_eq!(l.link_type, "Identity_owns_Device");
        assert_eq!(s.link_count(), 1);
        // Idempotent re-link.
        let again = s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 3).unwrap();
        assert_eq!(again.created_at_ms, 2);
        assert_eq!(s.link_count(), 1);
        assert_eq!(s.links_from("Identity_owns_Device", &Json::str("i1")).len(), 1);
        assert_eq!(s.links_to("Identity_owns_Device", &Json::str("d1")).len(), 1);
        assert!(s.unlink("Identity_owns_Device", &Json::str("i1"), &Json::str("d1")));
        assert!(!s.unlink("Identity_owns_Device", &Json::str("i1"), &Json::str("d1")));
    }

    #[test]
    fn cardinality_is_enforced() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp1"))]), 1).unwrap();
        s.put_object("Identity", props(&[("id", Json::str("i2")), ("fingerprint", Json::str("fp2"))]), 1).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d1"))]), 1).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d2"))]), 1).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d3"))]), 1).unwrap();

        // One identity owns many devices.
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 2).unwrap();
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d2"), 2).unwrap();
        // A device can only be owned once (target unique).
        assert!(s.link("Identity_owns_Device", &Json::str("i2"), &Json::str("d1"), 2).is_err());

        // One-to-one: one primary identity per device and one device per identity.
        s.link("Device_primary_Identity", &Json::str("d1"), &Json::str("i1"), 3).unwrap();
        assert!(s.link("Device_primary_Identity", &Json::str("d2"), &Json::str("i1"), 3).is_err());
        assert!(s.link("Device_primary_Identity", &Json::str("d1"), &Json::str("i2"), 3).is_err());
        s.link("Device_primary_Identity", &Json::str("d3"), &Json::str("i2"), 3).unwrap();
    }

    #[test]
    fn deleting_an_object_removes_its_links() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp"))]), 1).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d1"))]), 1).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d2"))]), 1).unwrap();
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 2).unwrap();
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d2"), 2).unwrap();
        assert_eq!(s.link_count(), 2);
        assert!(s.delete_object("Device", &Json::str("d1")));
        assert_eq!(s.link_count(), 1);
        assert_eq!(s.links_touching("Identity", &Json::str("i1")).len(), 1);
        assert!(s.delete_object("Identity", &Json::str("i1")));
        assert_eq!(s.link_count(), 0);
    }

    #[test]
    fn json_round_trip_preserves_store() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp"))]), 10).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d1")), ("revoked", Json::Bool(false))]), 11).unwrap();
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 12).unwrap();
        let text = s.to_json().to_text();
        let restored = OntologyStore::from_json(&Json::parse(&text).unwrap()).unwrap();
        assert_eq!(restored.to_json().to_text(), text);
        assert_eq!(restored.object_count(), 2);
        assert_eq!(restored.link_count(), 1);
        assert_eq!(restored.registry().object_type("Device").unwrap().primary_key, "id");
    }

    #[test]
    fn tampered_store_json_is_refused() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp"))]), 10).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d1"))]), 11).unwrap();
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 12).unwrap();

        // Dangling link target.
        let mut doc = s.to_json();
        if let Json::Obj(map) = &mut doc {
            map.insert(
                "links".to_owned(),
                Json::Arr(vec![Json::obj([
                    ("link_type", Json::str("Identity_owns_Device")),
                    ("source_id", Json::str("i1")),
                    ("target_id", Json::str("ghost")),
                    ("created_at_ms", Json::int(12)),
                ])]),
            );
        }
        assert!(OntologyStore::from_json(&doc).is_err());

        // Object with an undeclared property.
        let mut doc = s.to_json();
        if let Json::Obj(map) = &mut doc {
            map.insert(
                "objects".to_owned(),
                Json::Arr(vec![Json::obj([
                    ("type", Json::str("Device")),
                    ("id", Json::str("d1")),
                    ("properties", Json::obj([("id", Json::str("d1")), ("plaintext", Json::str("hi"))])),
                    ("created_at_ms", Json::int(1)),
                    ("updated_at_ms", Json::int(1)),
                    ("revision", Json::int(1)),
                ])]),
            );
        }
        assert!(OntologyStore::from_json(&doc).is_err());

        // Revision that does not match a single insert.
        let mut doc = s.to_json();
        if let Json::Obj(map) = &mut doc {
            if let Some(Json::Arr(objs)) = map.get_mut("objects") {
                for o in objs.iter_mut() {
                    if let Json::Obj(m) = o {
                        m.insert("revision".to_owned(), Json::int(7));
                    }
                }
            }
        }
        assert!(OntologyStore::from_json(&doc).is_err());
    }

    #[test]
    fn cardinality_helper_reads_registry() {
        let s = fixture();
        assert_eq!(cardinality_of(s.registry(), "Identity_owns_Device"), Some(Cardinality::OneToMany));
        assert_eq!(cardinality_of(s.registry(), "Device_primary_Identity"), Some(Cardinality::OneToOne));
        assert_eq!(cardinality_of(s.registry(), "missing"), None);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn file_persistence_round_trip() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp"))]), 10).unwrap();
        s.put_object("Device", props(&[("id", Json::str("d1")), ("revoked", Json::Bool(false))]), 11).unwrap();
        s.link("Identity_owns_Device", &Json::str("i1"), &Json::str("d1"), 12).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ontology.json");
        let path = path.to_str().unwrap();
        s.save_file(path).unwrap();
        let restored = OntologyStore::load_file(path).unwrap();
        assert_eq!(restored.to_json().to_text(), s.to_json().to_text());
        assert_eq!(restored.links_from("Identity_owns_Device", &Json::str("i1")).len(), 1);
        assert!(OntologyStore::load_file(&format!("{path}.missing")).is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn save_overwrites_atomically_and_corrupt_file_is_refused() {
        let mut s = fixture();
        s.put_object("Identity", props(&[("id", Json::str("i1")), ("fingerprint", Json::str("fp"))]), 10).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ontology.json");
        let path = path.to_str().unwrap();
        s.save_file(path).unwrap();
        s.put_object("Identity", props(&[("id", Json::str("i2")), ("fingerprint", Json::str("fp2"))]), 11).unwrap();
        s.save_file(path).unwrap();
        assert!(!std::path::Path::new(&format!("{path}.tmp")).exists());
        assert_eq!(OntologyStore::load_file(path).unwrap().object_count(), 2);
        std::fs::write(path, b"{\"truncated\":").unwrap();
        assert!(OntologyStore::load_file(path).is_err());
    }
}
