//! ÆTHER Ontology: a Databricks Unity-Catalog-style semantic layer for the product's own
//! domain. See `docs/ONTOLOGY.md` for the model and how to extend it.
//!
//! * [`registry`]: typed object types, link types and governed metric definitions with
//!   schema validation, versioning and an append-only schema history.
//! * [`json`]: deterministic dependency-free JSON used for persistence and the agent surface.
//! * [`seed`]: the ÆTHER domain (Identity, Device, Contact, Conversation, Message, Receipt,
//!   Relay, their links and governed metrics).
//! * [`lineage`]: source -> transform -> object/field -> consumer graph with impact analysis.
//! * [`actions`]: governed Action Types with RBAC/ABAC policies, dry-run and a hash-chained audit log.
//! * [`agent`]: MCP-style tool descriptors, JSON dispatcher and HTTP route mapping for AI agents.
//! * [`query`]: filtered search, link traversal and governed metric aggregation.

pub mod actions;
pub mod agent;
pub mod json;
pub mod lineage;
pub mod ffi;
pub mod query;
pub mod registry;
pub mod seed;
pub mod store;

pub use json::Json;
pub use registry::{
    Cardinality, FilterOp, LinkType, MetricDef, MetricFilter, MetricKind, ObjectType, OntologyRegistry, PropertyDef,
    PropertyType, SchemaChange, ONTOLOGY_SCHEMA,
};
pub use query::{
    aggregate, neighbors, search, traverse, Direction, MetricGroup, MetricResult, Neighbor, TraversalPath,
};
pub use seed::{domain_registry, domain_store, register_domain, SEED_AT_MS};
pub use store::{OntologyStore, StoredLink, StoredObject};
pub use lineage::{domain_lineage, Impacted, LineageEdge, LineageGraph, NodeKind, NodeRef};
pub use agent::{tool_descriptors, OntologyService, TOOLS};
pub use actions::{
    domain_actions, mask_properties, ActionEngine, ActionOutcome, ActionType, Principal, RowRule, ValueSrc,
};
pub use ffi::OntologyAgent;
