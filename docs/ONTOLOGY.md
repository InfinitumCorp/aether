# ÆTHER Ontology

A Databricks Unity-Catalog-style semantic layer built into `aether-core` (`core/src/ontology/`).
It defines once how ÆTHER's business data connects and how metrics are calculated, so AI agents
and product surfaces stop guessing where to look and how to compute an answer.

The ontology describes data — identifiers, timestamps, statuses, counts. It **never** stores
plaintext message content or key material; property names that look like bodies, ciphertexts or
secrets are refused at registration.

## Status

| Piece | Where | State |
| --- | --- | --- |
| Registry: object types, link types, metric definitions, validation, versioning | `ontology/registry.rs` | done |
| Deterministic JSON (persistence + agent surface) | `ontology/json.rs` | done |
| Object store, links/cardinality enforcement, JSON + file persistence | `ontology/store.rs` | done |
| Metric query engine (group-by, filters) | `ontology/query.rs` | next |
| Lineage and impact analysis | `ontology/lineage.rs` | planned |
| Action types, policies, dry-run, audit | `ontology/actions.rs` | planned |
| Seed domain (Identity, Device, Contact, Conversation, Message, Receipt, Relay) | `ontology/seed.rs` | planned |
| Agent surface (tool descriptors / JSON commands) | `ontology/api.rs` | planned |

## Object types

An **Object Type** is a typed entity schema: a name, a primary key (a required `string` or
`integer` property), a list of properties, a schema version, tags, a description and a
`deprecated` flag.

```rust
ObjectType {
    name: "Device",
    primary_key: "id",
    properties: [
        PropertyDef { name: "id", kind: String, required: true, .. },
        PropertyDef { name: "revoked", kind: Boolean, required: false, .. },
    ],
    version: 1,
    tags: ["mesh"],
    deprecated: false,
}
```

Property types: `string`, `integer`, `number`, `boolean`, `timestamp` (Unix milliseconds),
`reference` (the primary key of another object). A property may be `required`, `sensitive`
(column-level protection for the policy layer) and, for strings, restricted to an `allowed`
set of values.

### Validation

* On registration: name grammar `[A-Za-z_][A-Za-z0-9_]{0,63}`, no duplicate or forbidden
  properties, primary key must exist and be required, at most 128 properties and 16 tags,
  allowed values only on string properties.
* On every write: `OntologyRegistry::validate_object` refuses unknown properties, missing
  required properties, wrong value types, values outside `allowed`, a missing primary key and
  writes to a deprecated type.

### Versioning

A new definition starts at version 1. Changing an existing type requires a definition whose
version is exactly the previous version + 1; skipping or repeating a version is refused. An
object type's primary key cannot change across versions. A property that a governed metric
aggregates or filters on cannot be dropped. Every accepted registration appends a
`SchemaChange { kind, name, version, at_ms, note }` to the registry's append-only history.

## Link types

A **Link Type** is a typed, named relationship between two object types:

* `source` and `target` must be registered, non-deprecated object types and cannot change
  across versions;
* `cardinality` is read from source towards target: `one_to_one`, `one_to_many`,
  `many_to_one`, `many_to_many`;
* `directional: false` marks a link that may also be traversed from target to source.

The link store enforces cardinality on insert: `one_to_one`/`many_to_one` allow at most one
link per source, `one_to_one`/`one_to_many` at most one link per target. Linking requires both
endpoints to exist with the link type's declared object types; re-creating the exact same link
is idempotent; deleting an object removes every link that touches it.

## Store and persistence

`OntologyStore` holds the registry plus typed object instances and links in deterministic maps.
`put_object` validates through `OntologyRegistry::validate_object` and keeps `created_at_ms`,
`updated_at_ms` and a `revision` (1 on insert, +1 per update; time cannot go backwards).

`to_json` / `from_json` is the canonical persistence format (schema version + registry +
objects + links); loading re-validates every object, every link endpoint and every cardinality
rule, and refuses objects whose revision history does not match their contents. On native
targets `save_file` / `load_file` write that JSON through a temporary file and an atomic
rename.

## Metrics

A **Metric Definition** is one governed KPI with exactly one canonical computation:

```rust
MetricDef {
    name: "delivered_ratio",
    object_type: "Message",
    kind: MetricKind::Avg,            // count, sum, avg, min, max, distinct_count
    property: Some("delivered"),      // required except for count
    filter: Some(MetricFilter { property: "expired", op: FilterOp::Eq, value: Json::Bool(false) }),
    unit: "ratio",
    version: 1,
}
```

Registration checks that the object type exists, that the aggregated property exists and that
the kind fits the property type (`sum`/`avg` need numeric properties, ordered filters need
numeric properties, filter values must match the property type). `count` takes no property.
Metrics are versioned and recorded in the schema history like object and link types.

## JSON

`ontology::json::Json` is a small dependency-free JSON value (sorted object keys, integers
printed without a fraction, depth limit on parse, leading zeros and duplicate keys refused).
It is used for the registry's persistence format, for canonical hashing and for the agent
surface. `OntologyRegistry::to_json` / `from_json` round-trip the full schema and history and
re-validate every definition on load, so a corrupted file cannot inject an invalid schema.

## Domain seed (planned)

| Kind | Names |
| --- | --- |
| Object types | `Identity`, `Device`, `Contact`, `Conversation`, `Message`, `Receipt`, `Relay` |
| Link types | `Identity_owns_Device`, `Conversation_has_Message`, `Message_has_Receipt`, `Message_routed_via_Relay` |
| Metrics | delivery latency, delivered ratio, active conversations |
| Actions | `send_message`, `mark_read`, `revoke_device` (dry-run supported) |

No message bodies, ciphertexts or key material are ever ontology properties.

## Extending

1. Add a new definition file under `core/src/ontology/` and declare it in `ontology/mod.rs`.
2. Keep `OntologyRegistry` the single source of truth for schema; never bypass
   `validate_object` on writes.
3. Add unit tests in the module's `#[cfg(test)] mod tests` block; `cargo test --manifest-path
   core/Cargo.toml` picks them up automatically.
4. Record any new schema rule in this document.
