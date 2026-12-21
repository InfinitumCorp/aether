//! ÆTHER Ontology: a Databricks Unity-Catalog-style semantic layer for the product's own
//! domain. See `docs/ONTOLOGY.md` for the model and how to extend it.
//!
//! * [`registry`]: typed object types, link types and governed metric definitions with
//!   schema validation, versioning and an append-only schema history.
//! * [`json`]: deterministic dependency-free JSON used for persistence and the agent surface.

pub mod json;
pub mod registry;
pub mod store;

pub use json::Json;
pub use registry::{
    Cardinality, FilterOp, LinkType, MetricDef, MetricFilter, MetricKind, ObjectType, OntologyRegistry, PropertyDef,
    PropertyType, SchemaChange, ONTOLOGY_SCHEMA,
};
pub use store::{OntologyStore, StoredLink, StoredObject};
