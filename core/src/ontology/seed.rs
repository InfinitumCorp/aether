//! The ÆTHER domain seeded into the ontology: Identity, Device, Contact, Conversation,
//! Message, Receipt and Relay object types, their link types, and the governed metrics
//! (delivery latency, delivered ratio, active conversations).
//!
//! Only identifiers, timestamps, statuses and counts are modelled. Plaintext message
//! content and key material are never properties of any seeded type (the registry also
//! refuses property names that look like them).

use super::registry::{
    Cardinality, FilterOp, LinkType, MetricDef, MetricFilter, MetricKind, ObjectType, OntologyRegistry, PropertyDef,
    PropertyType,
};
use super::store::OntologyStore;
use super::json::Json;
use crate::AetherError;

/// Timestamp used for the seed registration history when the caller does not care.
pub const SEED_AT_MS: i64 = 1_767_000_000_000;

fn p(name: &str, kind: PropertyType, required: bool, description: &str) -> PropertyDef {
    PropertyDef {
        name: name.to_owned(),
        kind,
        required,
        sensitive: false,
        allowed: Vec::new(),
        description: description.to_owned(),
    }
}

fn p_enum(name: &str, required: bool, allowed: &[&str], description: &str) -> PropertyDef {
    PropertyDef {
        name: name.to_owned(),
        kind: PropertyType::String,
        required,
        sensitive: false,
        allowed: allowed.iter().map(|s| (*s).to_owned()).collect(),
        description: description.to_owned(),
    }
}

fn object(name: &str, primary_key: &str, tags: &[&str], description: &str, properties: Vec<PropertyDef>) -> ObjectType {
    ObjectType {
        name: name.to_owned(),
        primary_key: primary_key.to_owned(),
        properties,
        version: 1,
        tags: tags.iter().map(|s| (*s).to_owned()).collect(),
        deprecated: false,
        description: description.to_owned(),
    }
}

fn link(name: &str, source: &str, target: &str, cardinality: Cardinality, directional: bool, description: &str) -> LinkType {
    LinkType {
        name: name.to_owned(),
        source: source.to_owned(),
        target: target.to_owned(),
        cardinality,
        directional,
        version: 1,
        deprecated: false,
        description: description.to_owned(),
    }
}

fn metric(
    name: &str,
    object_type: &str,
    kind: MetricKind,
    property: Option<&str>,
    filter: Option<MetricFilter>,
    unit: &str,
    description: &str,
) -> MetricDef {
    MetricDef {
        name: name.to_owned(),
        object_type: object_type.to_owned(),
        kind,
        property: property.map(str::to_owned),
        numerator: None,
        denominator: None,
        filter,
        unit: unit.to_owned(),
        description: description.to_owned(),
        version: 1,
        deprecated: false,
    }
}

fn ratio(name: &str, object_type: &str, numerator: &str, denominator: &str, description: &str) -> MetricDef {
    MetricDef {
        name: name.to_owned(),
        object_type: object_type.to_owned(),
        kind: MetricKind::Ratio,
        property: None,
        numerator: Some(numerator.to_owned()),
        denominator: Some(denominator.to_owned()),
        filter: None,
        unit: "ratio".to_owned(),
        description: description.to_owned(),
        version: 1,
        deprecated: false,
    }
}

/// Object types of the ÆTHER domain.
pub fn object_types() -> Vec<ObjectType> {
    vec![
        object(
            "Identity",
            "id",
            &["domain", "identity"],
            "A person or principal that owns devices and conversations.",
            vec![
                p("id", PropertyType::String, true, "opaque identity id"),
                p("created_at", PropertyType::Timestamp, true, "when the identity was created (ms)"),
                p_enum("status", true, &["active", "suspended", "retired"], "lifecycle status"),
                p("verified", PropertyType::Boolean, false, "whether the identity completed verification"),
            ],
        ),
        object(
            "Device",
            "device_id",
            &["domain", "device"],
            "A registered client device owned by an identity.",
            vec![
                p("device_id", PropertyType::String, true, "opaque device id"),
                p_enum("platform", true, &["android", "ios", "web", "desktop", "headless"], "client platform"),
                p("revoked", PropertyType::Boolean, true, "whether the device is revoked"),
                p("registered_at", PropertyType::Timestamp, true, "when the device registered (ms)"),
                p("last_seen_at", PropertyType::Timestamp, false, "last heartbeat (ms)"),
            ],
        ),
        object(
            "Contact",
            "contact_id",
            &["domain", "contact"],
            "A contact entry in an identity's address book. Labels are user-chosen, never message content.",
            vec![
                p("contact_id", PropertyType::String, true, "opaque contact id"),
                p("owner_id", PropertyType::Reference, true, "identity that owns this contact entry"),
                p("label", PropertyType::String, false, "user-chosen label"),
                p("blocked", PropertyType::Boolean, true, "whether the contact is blocked"),
                p("added_at", PropertyType::Timestamp, true, "when the contact was added (ms)"),
            ],
        ),
        object(
            "Conversation",
            "conversation_id",
            &["domain", "conversation"],
            "A conversation thread between identities.",
            vec![
                p("conversation_id", PropertyType::String, true, "opaque conversation id"),
                p_enum("kind", true, &["direct", "group"], "conversation kind"),
                p("active", PropertyType::Boolean, true, "whether the conversation is active"),
                p("created_at", PropertyType::Timestamp, true, "when the conversation started (ms)"),
                p("last_activity_at", PropertyType::Timestamp, false, "last message activity (ms)"),
            ],
        ),
        object(
            "Message",
            "message_id",
            &["domain", "message"],
            "A message envelope: identifiers, timestamps, status and size. Never the content.",
            vec![
                p("message_id", PropertyType::String, true, "opaque message id"),
                p("sender_id", PropertyType::Reference, true, "identity that sent the message"),
                p("sent_at", PropertyType::Timestamp, true, "when the message was accepted (ms)"),
                p("delivered_at", PropertyType::Timestamp, false, "when delivery was acknowledged (ms)"),
                p(
                    "delivery_latency_ms",
                    PropertyType::Integer,
                    false,
                    "derived attribute: delivered_at - sent_at in ms; null until delivered",
                ),
                p_enum(
                    "status",
                    true,
                    &["queued", "sent", "delivered", "read", "failed"],
                    "delivery status",
                ),
                p("size_bytes", PropertyType::Integer, false, "envelope size in bytes"),
            ],
        ),
        object(
            "Receipt",
            "receipt_id",
            &["domain", "receipt"],
            "A delivery or read receipt recorded for a message.",
            vec![
                p("receipt_id", PropertyType::String, true, "opaque receipt id"),
                p_enum("kind", true, &["delivered", "read"], "receipt kind"),
                p("recorded_at", PropertyType::Timestamp, true, "when the receipt was recorded (ms)"),
            ],
        ),
        object(
            "Relay",
            "relay_id",
            &["domain", "relay"],
            "A relay node that routes messages.",
            vec![
                p("relay_id", PropertyType::String, true, "opaque relay id"),
                p("region", PropertyType::String, true, "relay region label"),
                p("healthy", PropertyType::Boolean, true, "whether the relay is healthy"),
                p("last_heartbeat_at", PropertyType::Timestamp, false, "last heartbeat (ms)"),
            ],
        ),
    ]
}

/// Link types of the ÆTHER domain.
pub fn link_types() -> Vec<LinkType> {
    vec![
        link(
            "owns",
            "Identity",
            "Device",
            Cardinality::OneToMany,
            true,
            "Identity owns Device (one identity, many devices; each device has one owner).",
        ),
        link(
            "has_message",
            "Conversation",
            "Message",
            Cardinality::OneToMany,
            false,
            "Conversation has Message (one conversation, many messages; each message in one conversation).",
        ),
        link(
            "has_receipt",
            "Message",
            "Receipt",
            Cardinality::OneToMany,
            false,
            "Message has Receipt (one message, many receipts; each receipt belongs to one message).",
        ),
        link(
            "routed_via",
            "Message",
            "Relay",
            Cardinality::ManyToOne,
            false,
            "Message routed via Relay (many messages per relay; each message via one relay).",
        ),
    ]
}

/// Governed metrics of the ÆTHER domain.
pub fn metrics() -> Vec<MetricDef> {
    vec![
        metric(
            "delivery_latency_ms",
            "Message",
            MetricKind::Avg,
            Some("delivery_latency_ms"),
            None,
            "ms",
            "Average delivery latency over messages that carry a delivery_latency_ms value.",
        ),
        metric(
            "delivered_messages",
            "Message",
            MetricKind::Count,
            None,
            Some(MetricFilter { property: "delivered_at".to_owned(), op: FilterOp::IsNotNull, value: Json::Null }),
            "messages",
            "Messages with a recorded delivery acknowledgement.",
        ),
        metric(
            "messages_total",
            "Message",
            MetricKind::Count,
            None,
            None,
            "messages",
            "All message envelopes known to the ontology.",
        ),
        ratio(
            "delivered_ratio",
            "Message",
            "delivered_messages",
            "messages_total",
            "Share of messages that have been delivered (delivered_messages / messages_total).",
        ),
        metric(
            "active_conversations",
            "Conversation",
            MetricKind::Count,
            None,
            Some(MetricFilter { property: "active".to_owned(), op: FilterOp::Eq, value: Json::Bool(true) }),
            "conversations",
            "Conversations flagged active.",
        ),
    ]
}

/// Registers the whole ÆTHER domain into `registry`, recording every registration in the
/// schema history at `at_ms`.
pub fn register_domain(registry: &mut OntologyRegistry, at_ms: i64) -> Result<(), AetherError> {
    for t in object_types() {
        registry.register_object_type(t, at_ms, "aether domain seed")?;
    }
    for l in link_types() {
        registry.register_link_type(l, at_ms, "aether domain seed")?;
    }
    for m in metrics() {
        registry.register_metric(m, at_ms, "aether domain seed")?;
    }
    Ok(())
}

/// A fresh registry containing only the ÆTHER domain.
pub fn domain_registry(at_ms: i64) -> Result<OntologyRegistry, AetherError> {
    let mut registry = OntologyRegistry::new();
    register_domain(&mut registry, at_ms)?;
    Ok(registry)
}

/// A fresh, empty store backed by the ÆTHER domain registry.
pub fn domain_store(at_ms: i64) -> Result<OntologyStore, AetherError> {
    Ok(OntologyStore::new(domain_registry(at_ms)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_registers_cleanly_and_round_trips() {
        let registry = domain_registry(SEED_AT_MS).unwrap();
        assert_eq!(registry.object_types().count(), 7);
        assert_eq!(registry.link_types().count(), 4);
        assert_eq!(registry.metrics().count(), 5);
        for name in ["Identity", "Device", "Contact", "Conversation", "Message", "Receipt", "Relay"] {
            assert!(registry.object_type(name).is_some(), "missing object type {name}");
        }
        for name in ["owns", "has_message", "has_receipt", "routed_via"] {
            assert!(registry.link_type(name).is_some(), "missing link type {name}");
        }
        for name in ["delivery_latency_ms", "delivered_ratio", "active_conversations"] {
            assert!(registry.metric(name).is_some(), "missing metric {name}");
        }
        let text = registry.to_json().to_text();
        let restored = OntologyRegistry::from_json(&Json::parse(&text).unwrap()).unwrap();
        assert_eq!(restored.to_json().to_text(), text);
        assert_eq!(restored.history().len(), 16);
    }

    #[test]
    fn domain_refuses_content_and_key_properties() {
        let mut registry = domain_registry(SEED_AT_MS).unwrap();
        let mut message = registry.object_type("Message").unwrap().clone();
        message.version = 2;
        let mut leaked = p("body", PropertyType::String, false, "must be refused");
        leaked.sensitive = true;
        message.properties.push(leaked);
        assert!(registry.register_object_type(message, SEED_AT_MS + 1, "leak").is_err());
    }

    #[test]
    fn domain_metrics_are_validated_against_the_domain() {
        let registry = domain_registry(SEED_AT_MS).unwrap();
        let ratio = registry.metric("delivered_ratio").unwrap();
        assert_eq!(ratio.kind, MetricKind::Ratio);
        assert_eq!(ratio.numerator.as_deref(), Some("delivered_messages"));
        assert_eq!(ratio.denominator.as_deref(), Some("messages_total"));
        let latency = registry.metric("delivery_latency_ms").unwrap();
        assert_eq!(latency.kind, MetricKind::Avg);
        assert_eq!(latency.unit, "ms");
    }
}
