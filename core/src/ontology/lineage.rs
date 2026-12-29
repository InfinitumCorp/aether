//! Lineage and provenance graph for the ontology: upstream sources -> transformations ->
//! ontology objects / fields -> downstream consumers (agents, dashboards, exports), with
//! audit timestamps and impact analysis ("what depends on this?").
//!
//! The graph is a validated DAG. `ObjectType` and `Field` nodes must exist in the
//! [`OntologyRegistry`]; a field is named `Type.property`. Impact of an object type also
//! includes the impact of all of its fields. Only names and timestamps are stored.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::json::Json;
use super::registry::OntologyRegistry;
use crate::AetherError;

pub const MAX_NODES: usize = 4096;
pub const MAX_EDGES: usize = 16384;
pub const MAX_NODE_NAME_LEN: usize = 128;
pub const MAX_NOTE_LEN: usize = 256;

fn bad(reason: &str) -> AetherError {
    AetherError::malformed(reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    Source,
    Transform,
    ObjectType,
    Field,
    Consumer,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeKind::Source => "source",
            NodeKind::Transform => "transform",
            NodeKind::ObjectType => "object_type",
            NodeKind::Field => "field",
            NodeKind::Consumer => "consumer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "source" => NodeKind::Source,
            "transform" => NodeKind::Transform,
            "object_type" => NodeKind::ObjectType,
            "field" => NodeKind::Field,
            "consumer" => NodeKind::Consumer,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeRef {
    pub kind: NodeKind,
    pub name: String,
}

impl NodeRef {
    pub fn new(kind: NodeKind, name: &str) -> Self {
        Self { kind, name: name.to_owned() }
    }
    pub fn source(name: &str) -> Self {
        Self::new(NodeKind::Source, name)
    }
    pub fn transform(name: &str) -> Self {
        Self::new(NodeKind::Transform, name)
    }
    pub fn object(name: &str) -> Self {
        Self::new(NodeKind::ObjectType, name)
    }
    pub fn field(object: &str, property: &str) -> Self {
        Self::new(NodeKind::Field, &format!("{object}.{property}"))
    }
    pub fn consumer(name: &str) -> Self {
        Self::new(NodeKind::Consumer, name)
    }

    pub fn to_json(&self) -> Json {
        Json::obj([("kind", Json::str(self.kind.as_str())), ("name", Json::str(&self.name))])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        let kind = v.get("kind").and_then(Json::as_str).and_then(NodeKind::parse).ok_or_else(|| bad("lineage node kind invalid"))?;
        let name = v.get("name").and_then(Json::as_str).ok_or_else(|| bad("lineage node name missing"))?;
        Ok(Self { kind, name: name.to_owned() })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageEdge {
    pub from: NodeRef,
    pub to: NodeRef,
    pub note: String,
    pub at_ms: i64,
}

impl LineageEdge {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("from", self.from.to_json()),
            ("to", self.to.to_json()),
            ("note", Json::str(&self.note)),
            ("at_ms", Json::int(self.at_ms)),
        ])
    }

    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        Ok(Self {
            from: NodeRef::from_json(v.get("from").ok_or_else(|| bad("lineage edge from missing"))?)?,
            to: NodeRef::from_json(v.get("to").ok_or_else(|| bad("lineage edge to missing"))?)?,
            note: v.get("note").and_then(Json::as_str).unwrap_or("").to_owned(),
            at_ms: v.get("at_ms").and_then(Json::as_i64).ok_or_else(|| bad("lineage edge at_ms missing"))?,
        })
    }
}

/// One affected node in an impact (or upstream) analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impacted {
    pub node: NodeRef,
    /// Hops from the analysed node (1 = direct).
    pub distance: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LineageGraph {
    edges: Vec<LineageEdge>,
}

fn valid_node_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NODE_NAME_LEN && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

fn allowed_edge(from: NodeKind, to: NodeKind) -> bool {
    use NodeKind::*;
    match from {
        Source => matches!(to, Transform | ObjectType | Field),
        Transform => matches!(to, Transform | ObjectType | Field | Consumer),
        ObjectType => matches!(to, Transform | ObjectType | Field | Consumer),
        Field => matches!(to, Transform | Field | Consumer),
        Consumer => false,
    }
}

impl LineageGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn edges(&self) -> &[LineageEdge] {
        &self.edges
    }

    fn check_node(registry: &OntologyRegistry, n: &NodeRef) -> Result<(), AetherError> {
        if !valid_node_name(&n.name) {
            return Err(bad("lineage node name must be 1-128 chars of [A-Za-z0-9_.:-]"));
        }
        match n.kind {
            NodeKind::ObjectType => {
                if registry.object_type(&n.name).is_none() {
                    return Err(bad("lineage references unknown object type"));
                }
            }
            NodeKind::Field => {
                let (ty, prop) = n.name.split_once('.').ok_or_else(|| bad("lineage field must be named Type.property"))?;
                let def = registry.object_type(ty).ok_or_else(|| bad("lineage field references unknown object type"))?;
                if def.property(prop).is_none() {
                    return Err(bad("lineage field references unknown property"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Adds an edge `from -> to`. Validates node names and registry references, the allowed
    /// kind pairs, refuses self-loops and cycles, and is idempotent on an existing edge.
    pub fn add_edge(&mut self, registry: &OntologyRegistry, from: NodeRef, to: NodeRef, note: &str, at_ms: i64) -> Result<(), AetherError> {
        Self::check_node(registry, &from)?;
        Self::check_node(registry, &to)?;
        if from == to {
            return Err(bad("lineage edge may not be a self-loop"));
        }
        if !allowed_edge(from.kind, to.kind) {
            return Err(bad("lineage edge kinds not allowed (sources have no inputs, consumers no outputs)"));
        }
        if note.len() > MAX_NOTE_LEN || note.chars().any(char::is_control) {
            return Err(bad("lineage note too long or has control characters"));
        }
        if at_ms < 0 {
            return Err(bad("lineage timestamp must not be negative"));
        }
        if self.edges.iter().any(|e| e.from == from && e.to == to) {
            return Ok(());
        }
        if self.edges.len() >= MAX_EDGES || self.node_count() >= MAX_NODES {
            return Err(bad("lineage graph size limit reached"));
        }
        // Cycle check: `to` must not already reach `from`.
        if self.reach(&to, true).contains_key(&from) {
            return Err(bad("lineage edge would create a cycle"));
        }
        self.edges.push(LineageEdge { from, to, note: note.to_owned(), at_ms });
        Ok(())
    }

    pub fn node_count(&self) -> usize {
        let mut s: BTreeSet<&NodeRef> = BTreeSet::new();
        for e in &self.edges {
            s.insert(&e.from);
            s.insert(&e.to);
        }
        s.len()
    }

    /// BFS in one direction; returns node -> distance (excluding the start).
    fn reach(&self, start: &NodeRef, downstream: bool) -> BTreeMap<NodeRef, u32> {
        let mut seen: BTreeMap<NodeRef, u32> = BTreeMap::new();
        let mut queue: VecDeque<(NodeRef, u32)> = VecDeque::new();
        queue.push_back((start.clone(), 0));
        while let Some((cur, d)) = queue.pop_front() {
            for e in &self.edges {
                let (a, b) = if downstream { (&e.from, &e.to) } else { (&e.to, &e.from) };
                if *a == cur && b != start && !seen.contains_key(b) {
                    seen.insert(b.clone(), d + 1);
                    queue.push_back((b.clone(), d + 1));
                }
            }
        }
        seen
    }

    fn analyse(&self, start: &NodeRef, downstream: bool) -> Vec<Impacted> {
        let mut starts = vec![start.clone()];
        if start.kind == NodeKind::ObjectType {
            // An object type carries all of its fields.
            let prefix = format!("{}.", start.name);
            for e in &self.edges {
                for n in [&e.from, &e.to] {
                    if n.kind == NodeKind::Field && n.name.starts_with(&prefix) && !starts.contains(n) {
                        starts.push(n.clone());
                    }
                }
            }
        }
        let mut best: BTreeMap<NodeRef, u32> = BTreeMap::new();
        for s in &starts {
            for (n, d) in self.reach(s, downstream) {
                if starts.contains(&n) {
                    continue;
                }
                let e = best.entry(n).or_insert(d);
                if d < *e {
                    *e = d;
                }
            }
        }
        let mut out: Vec<Impacted> = best.into_iter().map(|(node, distance)| Impacted { node, distance }).collect();
        out.sort_by(|a, b| a.distance.cmp(&b.distance).then_with(|| a.node.cmp(&b.node)));
        out
    }

    /// Everything downstream that depends on `node` (nearest first, then by name).
    pub fn impact(&self, node: &NodeRef) -> Vec<Impacted> {
        self.analyse(node, true)
    }

    /// Everything upstream that `node` is derived from (provenance).
    pub fn provenance(&self, node: &NodeRef) -> Vec<Impacted> {
        self.analyse(node, false)
    }

    /// Downstream consumers (agents, dashboards, exports) affected by a change to `node`.
    pub fn affected_consumers(&self, node: &NodeRef) -> Vec<NodeRef> {
        self.impact(node).into_iter().filter(|i| i.node.kind == NodeKind::Consumer).map(|i| i.node).collect()
    }

    pub fn to_json(&self) -> Json {
        Json::obj([
            ("schema", Json::str("aether.ontology.lineage/1")),
            ("edges", Json::Arr(self.edges.iter().map(LineageEdge::to_json).collect())),
        ])
    }

    /// Rebuilds the graph, re-validating every edge against the registry.
    pub fn from_json(registry: &OntologyRegistry, v: &Json) -> Result<Self, AetherError> {
        if v.get("schema").and_then(Json::as_str) != Some("aether.ontology.lineage/1") {
            return Err(bad("lineage schema marker missing or unsupported"));
        }
        let mut g = LineageGraph::new();
        for e in v.get("edges").and_then(Json::as_arr).ok_or_else(|| bad("lineage edges missing"))? {
            let e = LineageEdge::from_json(e)?;
            g.add_edge(registry, e.from, e.to, &e.note, e.at_ms)?;
        }
        Ok(g)
    }
}

/// Lineage of the ÆTHER domain: where each governed field comes from and who consumes it.
pub fn domain_lineage(registry: &OntologyRegistry, at_ms: i64) -> Result<LineageGraph, AetherError> {
    let mut g = LineageGraph::new();
    let mut e = |f: NodeRef, t: NodeRef, note: &str| g.add_edge(registry, f, t, note, at_ms);
    e(NodeRef::source("relay.accept_log"), NodeRef::transform("ingest_envelope_metadata"), "relay accept events (ids and timestamps only)")?;
    e(NodeRef::source("relay.ack_log"), NodeRef::transform("ingest_envelope_metadata"), "delivery acknowledgements")?;
    e(NodeRef::transform("ingest_envelope_metadata"), NodeRef::object("Message"), "message metadata")?;
    e(NodeRef::transform("ingest_envelope_metadata"), NodeRef::object("Receipt"), "receipt metadata")?;
    e(NodeRef::transform("ingest_envelope_metadata"), NodeRef::field("Message", "sent_at"), "accept time")?;
    e(NodeRef::transform("ingest_envelope_metadata"), NodeRef::field("Message", "delivered_at"), "ack time")?;
    e(NodeRef::field("Message", "sent_at"), NodeRef::transform("metric_delivery_latency_ms"), "latency start")?;
    e(NodeRef::field("Message", "delivered_at"), NodeRef::transform("metric_delivery_latency_ms"), "latency end")?;
    e(NodeRef::transform("metric_delivery_latency_ms"), NodeRef::consumer("agent:delivery_health"), "governed metric")?;
    e(NodeRef::field("Message", "delivered_at"), NodeRef::transform("metric_delivered_ratio"), "delivered numerator")?;
    e(NodeRef::transform("metric_delivered_ratio"), NodeRef::consumer("agent:delivery_health"), "governed metric")?;
    e(NodeRef::source("relay.heartbeat"), NodeRef::object("Relay"), "relay health")?;
    e(NodeRef::object("Relay"), NodeRef::consumer("agent:relay_routing"), "routing choice input")?;
    e(NodeRef::object("Device"), NodeRef::consumer("agent:device_admin"), "device state")?;
    e(NodeRef::object("Conversation"), NodeRef::consumer("agent:delivery_health"), "active conversation metric")?;
    Ok(g)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::seed::domain_registry;

    fn reg() -> OntologyRegistry {
        domain_registry(1).unwrap()
    }

    #[test]
    fn domain_lineage_builds_and_impact_reaches_consumers() {
        let r = reg();
        let g = domain_lineage(&r, 5).unwrap();
        let imp = g.impact(&NodeRef::field("Message", "delivered_at"));
        let names: Vec<&str> = imp.iter().map(|i| i.node.name.as_str()).collect();
        assert!(names.contains(&"metric_delivery_latency_ms"));
        assert!(names.contains(&"metric_delivered_ratio"));
        assert!(names.contains(&"agent:delivery_health"));
        assert_eq!(imp[0].distance, 1);
        assert!(imp.windows(2).all(|w| w[0].distance <= w[1].distance));
        assert_eq!(g.affected_consumers(&NodeRef::source("relay.ack_log")), vec![NodeRef::consumer("agent:delivery_health")]);
    }

    #[test]
    fn impact_and_provenance_exclude_start_and_leaf_has_no_impact() {
        let r = reg();
        let g = domain_lineage(&r, 5).unwrap();
        let src = NodeRef::source("relay.ack_log");
        assert!(g.impact(&src).iter().all(|i| i.node != src));
        let leaf = NodeRef::consumer("agent:delivery_health");
        assert!(g.impact(&leaf).is_empty());
        assert!(g.provenance(&leaf).iter().all(|i| i.node != leaf));
        assert!(!g.provenance(&leaf).is_empty());
    }

    #[test]
    fn object_impact_includes_field_impact() {
        let r = reg();
        let g = domain_lineage(&r, 5).unwrap();
        let imp = g.impact(&NodeRef::object("Message"));
        assert!(imp.iter().any(|i| i.node == NodeRef::consumer("agent:delivery_health")));
        // Relay has its own direct consumer.
        assert_eq!(g.affected_consumers(&NodeRef::object("Relay")), vec![NodeRef::consumer("agent:relay_routing")]);
    }

    #[test]
    fn provenance_walks_upstream() {
        let r = reg();
        let g = domain_lineage(&r, 5).unwrap();
        let up = g.provenance(&NodeRef::consumer("agent:delivery_health"));
        assert!(up.iter().any(|i| i.node == NodeRef::source("relay.accept_log")));
        assert!(up.iter().any(|i| i.node == NodeRef::source("relay.ack_log")));
        assert!(g.provenance(&NodeRef::source("relay.ack_log")).is_empty());
    }

    #[test]
    fn invalid_edges_are_refused() {
        let r = reg();
        let mut g = LineageGraph::new();
        // Unknown object / field / property.
        assert!(g.add_edge(&r, NodeRef::source("s"), NodeRef::object("Nope"), "", 1).is_err());
        assert!(g.add_edge(&r, NodeRef::source("s"), NodeRef::field("Message", "nope"), "", 1).is_err());
        assert!(g.add_edge(&r, NodeRef::source("s"), NodeRef::new(NodeKind::Field, "Message"), "", 1).is_err());
        // Kind rules and self loop.
        assert!(g.add_edge(&r, NodeRef::consumer("c"), NodeRef::transform("t"), "", 1).is_err());
        assert!(g.add_edge(&r, NodeRef::transform("t"), NodeRef::source("s"), "", 1).is_err());
        assert!(g.add_edge(&r, NodeRef::transform("t"), NodeRef::transform("t"), "", 1).is_err());
        // Bad names, notes, timestamps.
        assert!(g.add_edge(&r, NodeRef::source("bad name"), NodeRef::transform("t"), "", 1).is_err());
        assert!(g.add_edge(&r, NodeRef::source("s"), NodeRef::transform("t"), "a\nb", 1).is_err());
        assert!(g.add_edge(&r, NodeRef::source("s"), NodeRef::transform("t"), "", -1).is_err());
        assert!(g.edges().is_empty());
    }

    #[test]
    fn cycles_are_refused_and_edges_idempotent() {
        let r = reg();
        let mut g = LineageGraph::new();
        g.add_edge(&r, NodeRef::source("s"), NodeRef::transform("a"), "", 1).unwrap();
        g.add_edge(&r, NodeRef::transform("a"), NodeRef::transform("b"), "", 1).unwrap();
        g.add_edge(&r, NodeRef::transform("a"), NodeRef::transform("b"), "dup", 2).unwrap();
        assert_eq!(g.edges().len(), 2);
        assert!(g.add_edge(&r, NodeRef::transform("b"), NodeRef::transform("a"), "", 1).is_err());
    }

    #[test]
    fn lineage_json_round_trips_and_revalidates() {
        let r = reg();
        let g = domain_lineage(&r, 5).unwrap();
        let text = g.to_json().to_text();
        let back = LineageGraph::from_json(&r, &Json::parse(&text).unwrap()).unwrap();
        assert_eq!(back, g);
        assert_eq!(back.to_json().to_text(), text);
        // Tampered: a reference to a property that does not exist.
        let tampered = text.replace("Message.sent_at", "Message.ghost");
        assert!(LineageGraph::from_json(&r, &Json::parse(&tampered).unwrap()).is_err());
        let wrong = text.replace("aether.ontology.lineage/1", "x/1");
        assert!(LineageGraph::from_json(&r, &Json::parse(&wrong).unwrap()).is_err());
    }

    #[test]
    fn impact_and_provenance_survive_round_trip() {
        let r = reg();
        let g = domain_lineage(&r, 5).unwrap();
        let back = LineageGraph::from_json(&r, &Json::parse(&g.to_json().to_text()).unwrap()).unwrap();
        let n = NodeRef::field("Message", "delivered_at");
        assert_eq!(back.impact(&n), g.impact(&n));
        assert_eq!(back.provenance(&n), g.provenance(&n));
        assert_eq!(back.node_count(), g.node_count());
    }

    #[test]
    fn unknown_object_field_and_malformed_names_are_refused() {
        let r = reg();
        let mut g = LineageGraph::new();
        let src = NodeRef::source("db");
        assert!(g.add_edge(&r, src.clone(), NodeRef::object("Nope"), "", 1).is_err());
        assert!(g.add_edge(&r, src.clone(), NodeRef::field("Message", "no_such_prop"), "", 1).is_err());
        assert!(g.add_edge(&r, src.clone(), NodeRef::field("Nope", "x"), "", 1).is_err());
        assert!(g.add_edge(&r, src.clone(), NodeRef::new(NodeKind::Field, "nodot"), "", 1).is_err());
        assert!(g.add_edge(&r, src, NodeRef::object("bad name!"), "", 1).is_err());
        assert!(g.edges().is_empty());
    }

    #[test]
    fn diamond_uses_shortest_distance_and_unknown_node_has_no_impact() {
        let r = reg();
        let mut g = LineageGraph::new();
        let (s, a, b, c) = (NodeRef::source("s"), NodeRef::transform("a"), NodeRef::transform("b"), NodeRef::transform("c"));
        g.add_edge(&r, s.clone(), a.clone(), "", 1).unwrap();
        g.add_edge(&r, a.clone(), b.clone(), "", 1).unwrap();
        g.add_edge(&r, b.clone(), c.clone(), "", 1).unwrap();
        g.add_edge(&r, s.clone(), c.clone(), "", 1).unwrap();
        let imp = g.impact(&s);
        let dist = |n: &NodeRef| imp.iter().find(|i| &i.node == n).map(|i| i.distance);
        assert_eq!(dist(&c), Some(1));
        assert_eq!(dist(&b), Some(2));
        assert!(g.impact(&NodeRef::source("ghost")).is_empty());
        assert!(g.provenance(&NodeRef::source("ghost")).is_empty());
    }
}
