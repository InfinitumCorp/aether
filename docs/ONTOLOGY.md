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
| Query engine: filtered search, link traversal, governed metric aggregation with group-by | `ontology/query.rs` | done |
| Lineage and impact analysis | `ontology/lineage.rs` | done |
| Action types, policies, dry-run, audit | `ontology/actions.rs` | done |
| Seed domain (Identity, Device, Contact, Conversation, Message, Receipt, Relay + links + metrics) | `ontology/seed.rs` | done |
| Agent surface (MCP-style tool descriptors, JSON dispatcher, HTTP route mapping) | `ontology/agent.rs` | done (Kotlin/web bindings planned) |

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
    name: "delivered_messages",
    object_type: "Message",
    kind: MetricKind::Count,          // count, sum, avg, min, max, distinct_count, ratio
    property: None,                   // required except for count and ratio
    numerator: None,                  // ratio only: governed numerator metric
    denominator: None,                // ratio only: governed denominator metric
    filter: Some(MetricFilter { property: "delivered_at", op: FilterOp::IsNotNull, value: Json::Null }),
    unit: "messages",
    version: 1,
}
```

Registration checks that the object type exists, that the aggregated property exists and that
the kind fits the property type (`sum`/`avg` need numeric properties, ordered filters need
numeric properties, filter values must match the property type). `count` takes no property.
Filter operators are `eq`, `ne`, `lt`, `lte`, `gt`, `gte` plus `is_null` / `is_not_null` (value
must be `null`). A `ratio` metric names two non-ratio metrics on the same object type as
`numerator`/`denominator`, takes no property and no own filter (it inherits the filters of its
parts). Metrics are versioned and recorded in the schema history like object and link types.

## JSON

`ontology::json::Json` is a small dependency-free JSON value (sorted object keys, integers
printed without a fraction, depth limit on parse, leading zeros and duplicate keys refused).
It is used for the registry's persistence format, for canonical hashing and for the agent
surface. `OntologyRegistry::to_json` / `from_json` round-trip the full schema and history and
re-validate every definition on load, so a corrupted file cannot inject an invalid schema.

## Query engine (`ontology/query.rs`)

Every query validates type, property and filter names against the registry, so a caller
(including an AI agent) can only ask questions the ontology defines. Filters are
`MetricFilter` values (`property`, `op`, `value`) and are evaluated with the same semantics as
governed metric filters; sensitive properties are refused as filters and as group-by keys.

* `search(store, type_name, filters, limit, offset) -> Vec<&StoredObject>` — filtered object
  search, ordered by id, default page size 100, hard cap 1000.
* `neighbors(store, type_name, id, link_type, direction) -> Vec<Neighbor>` — one-hop
  neighbours. `Direction::Outgoing` follows source -> target, `Direction::Incoming` follows
  target -> source (refused for directional link types), `Direction::Both` does outgoing plus
  incoming for non-directional link types only.
* `traverse(store, type_name, id, max_depth, link_types) -> Vec<TraversalPath>` — breadth-first
  shortest paths to every reachable object, depth limit 8, visit budget 10 000, each node
  visited once (cycles are not re-entered), optional link-type allow-list.
* `aggregate(store, metric_name, group_by, filters) -> MetricResult` — evaluates a governed
  metric from the registry, always applying the metric's own filter first, optionally grouped
  by one declared property (missing values fall into a `null` group key) and optionally
  narrowed by extra filters. Results are ordered by group key; a group the numerator did not
  match counts as zero and a zero denominator yields a `null` ratio. `MetricResult::to_json`
  serializes the result deterministically for the agent surface.

## Domain seed (`ontology/seed.rs`)

`seed::register_domain(&mut registry, at_ms)` / `seed::domain_registry(at_ms)` /
`seed::domain_store(at_ms)` register the ÆTHER domain:

| Kind | Names |
| --- | --- |
| Object types | `Identity`, `Device`, `Contact`, `Conversation`, `Message`, `Receipt`, `Relay` |
| Link types | `owns` (Identity -> Device, one_to_many, directional), `has_message` (Conversation -> Message, one_to_many), `has_receipt` (Message -> Receipt, one_to_many), `routed_via` (Message -> Relay, many_to_one) |
| Metrics | `delivery_latency_ms` (avg `delivery_latency_ms` on Message), `delivered_messages` (count, `delivered_at is_not_null`), `messages_total` (count), `delivered_ratio` (ratio `delivered_messages / messages_total`), `active_conversations` (count, `active = true`) |
| Actions | `send_message`, `mark_read`, `revoke_device` (dry-run supported) in `ontology/actions.rs` |

`Message` carries only identifiers, timestamps, status, size and the derived
`delivery_latency_ms` attribute (`delivered_at - sent_at`). No message bodies, ciphertexts or
key material are ever ontology properties.

## Lineage (`ontology/lineage.rs`)

`LineageGraph` is a validated DAG of `source -> transform -> object_type / field -> consumer`
edges, each with a note and an audit timestamp. `ObjectType` nodes and `Type.property`
`Field` nodes must exist in the registry. Sources have no inputs, consumers no outputs;
self-loops and cycles are refused; adding an existing edge is a no-op.

* `impact(node)`: everything downstream, nearest first. An object type includes the impact of all its fields.
* `provenance(node)`: everything upstream.
* `affected_consumers(node)`: only the agents, dashboards and exports that a change would hit.
* `to_json` / `from_json`: persistence; loading re-validates every edge against the registry.
* `domain_lineage(registry, at_ms)`: the ÆTHER seed (relay logs -> metadata ingest -> Message/Receipt fields -> latency and delivered-ratio metrics -> agents). Only ids and timestamps flow through it.

## Actions, policies and audit (`ontology/actions.rs`)

An `ActionType` is declarative: target object type, typed parameters, preconditions, effects (set a property from a parameter, literal, the call time or a principal attribute), link effects, allowed roles and a row rule.

Pipeline for `ActionEngine::execute(store, principal, action, target_id, params, at_ms, dry_run)`:

1. RBAC: the `Principal` needs one of the action's roles (`policy denied` otherwise).
2. Parameters: unknown, missing or wrongly typed parameters are refused.
3. ABAC row rule: `PropertyEqualsAttr` (object property equals a principal attribute) or `LinkedFromAttr` (an object named by the principal attribute is linked to the target, e.g. identity `owns` device). `row_bypass_roles` (e.g. `admin`) skip it.
4. Preconditions on the target or on a linked object (e.g. conversation `active = true`, message `status = delivered`, device `revoked = false`).
5. Effects are applied to a copy of the store. A dry run returns the `PlannedChange` list (before/after) and drops the copy; a real run swaps it in, so a failure never leaves a partial write.

Every attempt appends one hash-chained entry (built on `audit.rs`): `ontology.action.executed|dry_run|denied|rejected`, subject `action:Type:id`, detail with version, changed kinds or the refusal reason. Parameter values are never logged. The log has no edit or delete API; `verify_audit` and `restore_audit` refuse edited, removed or reordered entries, and time cannot go backwards.

Column policy: properties marked `sensitive` are masked (`***`) by `mask_properties` unless the principal has the `pii_reader` role, and cannot be used as filters or group-by keys.

Domain actions: `send_message` (creates a Message envelope and its `has_message` link, requires an active conversation, role `member`, sender must be the caller's `identity_id`), `mark_read` (delivered -> read), `revoke_device` (owner or admin).

## Agent surface (`ontology/agent.rs`)

`OntologyService { store, engine, lineage }` (`OntologyService::domain(at_ms)` builds the seeded ÆTHER domain) exposes nine tools through `call(principal, tool, args, at_ms)`; `tool_descriptors()` returns MCP-style descriptors (`name`, `description`, JSON-schema `input_schema`):

`ontology_describe`, `ontology_search`, `ontology_neighbors`, `ontology_traverse`, `ontology_metric`, `ontology_impact`, `ontology_provenance`, `ontology_action` (`dry_run` supported), `ontology_audit`.

HTTP style via `handle_http(principal, method, path, body, at_ms)`: `GET /ontology/tools` lists descriptors, `POST /ontology/tools/<name>` runs a tool with a JSON body (64 KiB cap). Status codes: 200 ok, 400 bad input, 403 policy denied, 404 unknown route/tool, 405 wrong method, 413 body too large.

The `Principal` comes from the host's authentication, never from tool arguments. Reads mask `sensitive` properties unless the caller holds `pii_reader`. Agents should call `ontology_metric` for KPIs instead of computing them, and `ontology_action` with `dry_run: true` before committing. Every failure is `{"ok":false,"error":...}` with coarse messages.

## Extending

1. Add a new definition file under `core/src/ontology/` and declare it in `ontology/mod.rs`.
2. Keep `OntologyRegistry` the single source of truth for schema; never bypass
   `validate_object` on writes.
3. Add unit tests in the module's `#[cfg(test)] mod tests` block; `cargo test --manifest-path
   core/Cargo.toml` picks them up automatically.
4. Record any new schema rule in this document.

## Kotlin / UniFFI binding

`ontology::ffi::OntologyAgent` is a UniFFI object (`OntologyAgent(principalId, roles, atMs)`) exposing
`toolsJson()` and `call(tool, argsJson, atMs)`, both returning JSON text. The principal is fixed at
construction by the host after authentication; tool arguments can never change it. Malformed
arguments and unknown tools return `{"ok":false,...}` rather than throwing.

## Android (Kotlin)

`com.infinitum.aether.ontology.OntologyClient` wraps the UniFFI `OntologyAgent`: `create`/`open(path)`, `toolsJson()`, `call(tool, args)` and `save(path)`. Policy, validation and audit run in the Rust core; the wrapper only handles JSON.
