//! Ontology query engine: filtered object search, link traversal (neighbours and bounded
//! multi-hop paths) and governed metric aggregation (group-by over registry metrics).
//!
//! Every query validates its type, property and filter names against the registry, so an
//! agent cannot invent columns or metrics: it can only ask questions the ontology defines.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::json::Json;
use super::registry::{FilterOp, MetricDef, MetricFilter, MetricKind, PropertyType};
use super::store::{OntologyStore, StoredObject};
use crate::AetherError;

/// Default page size for [`search`] when the caller does not pass a limit.
pub const DEFAULT_SEARCH_LIMIT: usize = 100;
/// Hard cap on the page size [`search`] will return.
pub const MAX_SEARCH_LIMIT: usize = 1000;
/// Hard cap on [`traverse`] depth.
pub const MAX_TRAVERSAL_DEPTH: usize = 8;
/// Hard cap on the number of nodes [`traverse`] expands.
pub const MAX_TRAVERSAL_VISITS: usize = 10_000;
/// Hard cap on the number of groups [`aggregate`] produces.
pub const MAX_GROUPS: usize = 10_000;

fn bad(reason: &str) -> AetherError {
    AetherError::malformed(reason)
}

fn numeric(kind: PropertyType) -> bool {
    matches!(kind, PropertyType::Integer | PropertyType::Number | PropertyType::Timestamp)
}

/// Validates a filter against a registered object type: the property must exist, not be
/// marked sensitive, and the operator/value must fit the declared property type.
pub fn validate_filter(store: &OntologyStore, type_name: &str, filter: &MetricFilter) -> Result<(), AetherError> {
    let object = store.registry().object_type(type_name).ok_or_else(|| bad("object type is not registered"))?;
    let prop = object.property(&filter.property).ok_or_else(|| bad("filter names an undeclared property"))?;
    if prop.sensitive {
        return Err(AetherError::state("filtering on a sensitive property is refused"));
    }
    match filter.op {
        FilterOp::IsNull | FilterOp::IsNotNull => {
            if filter.value != Json::Null {
                return Err(bad("null checks take a null filter value"));
            }
        }
        FilterOp::Lt | FilterOp::Lte | FilterOp::Gt | FilterOp::Gte => {
            if !numeric(prop.kind) {
                return Err(bad("ordered filters need a numeric property"));
            }
            if !prop.kind.accepts(&filter.value) {
                return Err(bad("filter value does not match the property type"));
            }
        }
        FilterOp::Eq | FilterOp::Ne => {
            if filter.value != Json::Null && !prop.kind.accepts(&filter.value) {
                return Err(bad("filter value does not match the property type"));
            }
        }
    }
    Ok(())
}

/// True when one stored object satisfies one filter. A missing property counts as null.
pub(crate) fn matches(obj: &StoredObject, filter: &MetricFilter) -> bool {
    let actual = obj.get(&filter.property).unwrap_or(&Json::Null);
    match filter.op {
        FilterOp::Eq => actual == &filter.value,
        FilterOp::Ne => actual != &filter.value,
        FilterOp::IsNull => matches!(actual, Json::Null),
        FilterOp::IsNotNull => !matches!(actual, Json::Null),
        FilterOp::Lt | FilterOp::Lte | FilterOp::Gt | FilterOp::Gte => {
            let (Some(a), Some(b)) = (actual.as_f64(), filter.value.as_f64()) else {
                return false;
            };
            match filter.op {
                FilterOp::Lt => a < b,
                FilterOp::Lte => a <= b,
                FilterOp::Gt => a > b,
                FilterOp::Gte => a >= b,
                _ => false,
            }
        }
    }
}

/// Filtered, paginated object search. Objects come back ordered by id, so paging is
/// deterministic. `limit` defaults to [`DEFAULT_SEARCH_LIMIT`] and is capped at
/// [`MAX_SEARCH_LIMIT`].
pub fn search<'a>(
    store: &'a OntologyStore,
    type_name: &str,
    filters: &[MetricFilter],
    limit: Option<usize>,
    offset: usize,
) -> Result<Vec<&'a StoredObject>, AetherError> {
    if store.registry().object_type(type_name).is_none() {
        return Err(bad("object type is not registered"));
    }
    for f in filters {
        validate_filter(store, type_name, f)?;
    }
    let limit = limit.unwrap_or(DEFAULT_SEARCH_LIMIT).min(MAX_SEARCH_LIMIT);
    Ok(store
        .objects_of(type_name)
        .into_iter()
        .filter(|o| filters.iter().all(|f| matches(o, f)))
        .skip(offset)
        .take(limit)
        .collect())
}

/// Which way a link is followed relative to the object being queried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Source -> target, the declared direction of the link type.
    Outgoing,
    /// Target -> source; only allowed for non-directional link types.
    Incoming,
    /// Outgoing plus incoming (incoming only for non-directional link types).
    Both,
}

/// One object reached by following one link from a starting object.
#[derive(Debug, Clone, PartialEq)]
pub struct Neighbor {
    pub link_type: String,
    pub object_type: String,
    pub id: Json,
    /// True when the edge was followed source -> target.
    pub outgoing: bool,
}

/// One-hop neighbours of an object across every link type touching its type (or just
/// `link_type`). Ordered by (link type, object type, id).
pub fn neighbors(
    store: &OntologyStore,
    type_name: &str,
    id: &Json,
    link_type: Option<&str>,
    direction: Direction,
) -> Result<Vec<Neighbor>, AetherError> {
    let object = store.get_object(type_name, id).ok_or_else(|| bad("object does not exist"))?;
    let id = &object.id;
    let mut out: Vec<Neighbor> = Vec::new();
    for def in store.registry().link_types() {
        if link_type.is_some_and(|wanted| def.name != wanted) || def.deprecated {
            continue;
        }
        if matches!(direction, Direction::Outgoing | Direction::Both) && def.source == type_name {
            for l in store.links_from(&def.name, id) {
                out.push(Neighbor {
                    link_type: def.name.clone(),
                    object_type: def.target.clone(),
                    id: l.target_id.clone(),
                    outgoing: true,
                });
            }
        }
        if matches!(direction, Direction::Incoming | Direction::Both) && def.target == type_name {
            let incoming = store.links_to(&def.name, id);
            if incoming.is_empty() {
                continue;
            }
            if def.directional {
                if direction == Direction::Incoming {
                    return Err(AetherError::state("link type is directional; reverse traversal is refused"));
                }
                continue;
            }
            for l in incoming {
                out.push(Neighbor {
                    link_type: def.name.clone(),
                    object_type: def.source.clone(),
                    id: l.source_id.clone(),
                    outgoing: false,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        (&a.link_type, &a.object_type, a.id.to_text()).cmp(&(&b.link_type, &b.object_type, b.id.to_text()))
    });
    out.dedup();
    Ok(out)
}

/// A bounded path from a start object to a reached object.
#[derive(Debug, Clone, PartialEq)]
pub struct TraversalPath {
    pub depth: usize,
    /// `(object type, id)` pairs from the start object to the reached object.
    pub nodes: Vec<(String, Json)>,
    /// The link type followed at each hop (`nodes.len() - 1` entries).
    pub links: Vec<String>,
}

impl TraversalPath {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("depth", Json::int(self.depth as i64)),
            (
                "nodes",
                Json::Arr(
                    self.nodes
                        .iter()
                        .map(|(t, id)| Json::obj([("type", Json::str(t)), ("id", id.clone())]))
                        .collect(),
                ),
            ),
            ("links", Json::Arr(self.links.iter().map(Json::str).collect())),
        ])
    }
}

/// Breadth-first traversal from one object up to `max_depth` hops, returning the shortest
/// path to every reachable object (the start object itself is not included). Directional
/// links are only followed source -> target. `link_types` restricts which link types may
/// be followed.
pub fn traverse(
    store: &OntologyStore,
    type_name: &str,
    id: &Json,
    max_depth: usize,
    link_types: Option<&[&str]>,
) -> Result<Vec<TraversalPath>, AetherError> {
    if max_depth > MAX_TRAVERSAL_DEPTH {
        return Err(bad("traversal depth exceeds the ontology limit"));
    }
    let start = store.get_object(type_name, id).ok_or_else(|| bad("object does not exist"))?;
    let start_id = start.id.clone();
    if let Some(allowed) = link_types {
        for name in allowed {
            if store.registry().link_type(name).is_none() {
                return Err(bad("traversal names an unregistered link type"));
            }
        }
    }
    let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
    visited.insert((type_name.to_owned(), start_id.to_text()));
    let mut queue: VecDeque<TraversalPath> = VecDeque::new();
    queue.push_back(TraversalPath {
        depth: 0,
        nodes: vec![(type_name.to_owned(), start_id)],
        links: Vec::new(),
    });
    let mut reached: Vec<TraversalPath> = Vec::new();
    let mut visits = 0usize;
    while let Some(path) = queue.pop_front() {
        if path.depth >= max_depth {
            continue;
        }
        visits += 1;
        if visits > MAX_TRAVERSAL_VISITS {
            return Err(AetherError::state("traversal exceeded its visit budget"));
        }
        let (cur_type, cur_id) = path.nodes.last().cloned().ok_or_else(|| bad("traversal path is empty"))?;
        for n in neighbors(store, &cur_type, &cur_id, None, Direction::Both)? {
            if let Some(allowed) = link_types {
                if !allowed.contains(&n.link_type.as_str()) {
                    continue;
                }
            }
            if !visited.insert((n.object_type.clone(), n.id.to_text())) {
                continue;
            }
            let mut nodes = path.nodes.clone();
            nodes.push((n.object_type.clone(), n.id.clone()));
            let mut links = path.links.clone();
            links.push(n.link_type.clone());
            let next = TraversalPath { depth: path.depth + 1, nodes, links };
            reached.push(next.clone());
            queue.push_back(next);
        }
    }
    Ok(reached)
}

/// One group of a metric result. `key` is null when no group-by was requested.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricGroup {
    pub key: Json,
    pub value: Json,
    /// Number of objects aggregated into this group (for ratios: the denominator count).
    pub objects: u64,
}

impl MetricGroup {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("key", self.key.clone()),
            ("value", self.value.clone()),
            ("objects", Json::int(self.objects as i64)),
        ])
    }
}

/// The governed result of evaluating one metric, optionally grouped.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricResult {
    pub metric: String,
    pub group_by: Option<String>,
    pub groups: Vec<MetricGroup>,
}

impl MetricResult {
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("metric", Json::str(&self.metric)),
            ("group_by", self.group_by.as_ref().map_or(Json::Null, Json::str)),
            ("groups", Json::Arr(self.groups.iter().map(MetricGroup::to_json).collect())),
        ])
    }
}

fn reduce(def: &MetricDef, prop_kind: Option<PropertyType>, objects: &[&StoredObject]) -> Result<Json, AetherError> {
    match def.kind {
        MetricKind::Count => Ok(Json::int(objects.len() as i64)),
        MetricKind::DistinctCount => {
            let prop = def.property.as_deref().ok_or_else(|| bad("metric is missing its property"))?;
            let distinct: BTreeSet<String> = objects
                .iter()
                .filter_map(|o| o.get(prop))
                .filter(|v| !matches!(v, Json::Null))
                .map(Json::to_text)
                .collect();
            Ok(Json::int(distinct.len() as i64))
        }
        MetricKind::Sum | MetricKind::Avg | MetricKind::Min | MetricKind::Max => {
            let prop = def.property.as_deref().ok_or_else(|| bad("metric is missing its property"))?;
            let values: Vec<&Json> = objects
                .iter()
                .filter_map(|o| o.get(prop))
                .filter(|v| !matches!(v, Json::Null))
                .collect();
            match def.kind {
                MetricKind::Sum => {
                    let total: f64 = values.iter().filter_map(|v| v.as_f64()).sum();
                    Ok(Json::Num(total))
                }
                MetricKind::Avg => {
                    let nums: Vec<f64> = values.iter().filter_map(|v| v.as_f64()).collect();
                    if nums.is_empty() {
                        Ok(Json::Null)
                    } else {
                        Ok(Json::Num(nums.iter().sum::<f64>() / nums.len() as f64))
                    }
                }
                MetricKind::Min | MetricKind::Max => {
                    if prop_kind == Some(PropertyType::String) {
                        let strs: Vec<&str> = values.iter().filter_map(|v| v.as_str()).collect();
                        let pick = if def.kind == MetricKind::Min { strs.iter().min() } else { strs.iter().max() };
                        Ok(pick.map_or(Json::Null, |s| Json::str(*s)))
                    } else {
                        let nums: Vec<f64> = values.iter().filter_map(|v| v.as_f64()).collect();
                        let pick = if def.kind == MetricKind::Min {
                            nums.iter().copied().reduce(f64::min)
                        } else {
                            nums.iter().copied().reduce(f64::max)
                        };
                        Ok(pick.map_or(Json::Null, Json::Num))
                    }
                }
                _ => Err(bad("unsupported metric kind")),
            }
        }
        MetricKind::Ratio => Err(bad("ratio metrics are evaluated by aggregate")),
    }
}

/// Evaluates a governed metric from the registry, optionally grouped by one declared
/// property and optionally narrowed by extra filters. The metric's own governed filter is
/// always applied first, so every caller gets the same canonical computation.
pub fn aggregate(
    store: &OntologyStore,
    metric_name: &str,
    group_by: Option<&str>,
    filters: &[MetricFilter],
) -> Result<MetricResult, AetherError> {
    let def = store.registry().metric(metric_name).ok_or_else(|| bad("metric is not registered"))?;
    if def.deprecated {
        return Err(AetherError::state("metric is deprecated"));
    }
    let object = store.registry().object_type(&def.object_type).ok_or_else(|| bad("metric object type is not registered"))?;
    if let Some(g) = group_by {
        let prop = object.property(g).ok_or_else(|| bad("group_by names an undeclared property"))?;
        if prop.sensitive {
            return Err(AetherError::state("grouping by a sensitive property is refused"));
        }
    }
    for f in filters {
        validate_filter(store, &def.object_type, f)?;
    }
    if def.kind == MetricKind::Ratio {
        let numerator = def.numerator.as_deref().ok_or_else(|| bad("ratio metric is missing its numerator"))?;
        let denominator = def.denominator.as_deref().ok_or_else(|| bad("ratio metric is missing its denominator"))?;
        let num = aggregate(store, numerator, group_by, filters)?;
        let den = aggregate(store, denominator, group_by, filters)?;
        // A group the numerator did not match at all counts as zero; a zero denominator
        // yields a null ratio rather than an error or a panic.
        let num_map: BTreeMap<String, f64> =
            num.groups.iter().filter_map(|g| g.value.as_f64().map(|v| (g.key.to_text(), v))).collect();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut groups: Vec<MetricGroup> = Vec::new();
        for dg in den.groups {
            seen.insert(dg.key.to_text());
            let n = num_map.get(&dg.key.to_text()).copied().unwrap_or(0.0);
            let value = match dg.value.as_f64() {
                Some(d) if d != 0.0 => Json::Num(n / d),
                _ => Json::Null,
            };
            groups.push(MetricGroup { key: dg.key, value, objects: dg.objects });
        }
        for ng in num.groups {
            if !seen.contains(&ng.key.to_text()) {
                groups.push(MetricGroup { key: ng.key, value: Json::Null, objects: 0 });
            }
        }
        groups.sort_by_key(|g| g.key.to_text());
        return Ok(MetricResult { metric: def.name.clone(), group_by: group_by.map(str::to_owned), groups });
    }
    let prop_kind = def.property.as_deref().and_then(|p| object.property(p)).map(|p| p.kind);
    let mut buckets: BTreeMap<String, (Json, Vec<&StoredObject>)> = BTreeMap::new();
    for o in store.objects_of(&def.object_type) {
        if let Some(governed) = &def.filter {
            if !matches(o, governed) {
                continue;
            }
        }
        if !filters.iter().all(|f| matches(o, f)) {
            continue;
        }
        let key = match group_by {
            Some(g) => o.get(g).cloned().unwrap_or(Json::Null),
            None => Json::Null,
        };
        let entry = buckets.entry(key.to_text()).or_insert_with(|| (key.clone(), Vec::new()));
        entry.1.push(o);
        if buckets.len() > MAX_GROUPS {
            return Err(AetherError::state("aggregation produced too many groups"));
        }
    }
    if buckets.is_empty() && group_by.is_none() {
        buckets.insert(Json::Null.to_text(), (Json::Null, Vec::new()));
    }
    let mut groups: Vec<MetricGroup> = Vec::with_capacity(buckets.len());
    for (_, (key, objects)) in buckets {
        let value = reduce(def, prop_kind, &objects)?;
        groups.push(MetricGroup { key, value, objects: objects.len() as u64 });
    }
    groups.sort_by_key(|g| g.key.to_text());
    Ok(MetricResult { metric: def.name.clone(), group_by: group_by.map(str::to_owned), groups })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::seed::domain_store;
    use crate::ontology::store::OntologyStore;
    use std::collections::BTreeMap;

    fn props(pairs: &[(&str, Json)]) -> BTreeMap<String, Json> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
    }

    fn eq(property: &str, value: Json) -> MetricFilter {
        MetricFilter { property: property.to_owned(), op: FilterOp::Eq, value }
    }

    fn not_null(property: &str) -> MetricFilter {
        MetricFilter { property: property.to_owned(), op: FilterOp::IsNotNull, value: Json::Null }
    }

    /// Deterministic fixture: 2 identities, 3 devices, 2 conversations, 4 messages,
    /// 3 receipts, 2 relays.
    fn fixture() -> OntologyStore {
        let mut s = domain_store(1_000).unwrap();
        s.put_object(
            "Identity",
            props(&[
                ("id", Json::str("id-1")),
                ("created_at", Json::int(100)),
                ("status", Json::str("active")),
                ("verified", Json::Bool(true)),
            ]),
            1_000,
        )
        .unwrap();
        s.put_object(
            "Identity",
            props(&[("id", Json::str("id-2")), ("created_at", Json::int(110)), ("status", Json::str("retired"))]),
            1_000,
        )
        .unwrap();
        for (id, platform, revoked) in [("dev-1", "android", false), ("dev-2", "web", true), ("dev-3", "ios", false)] {
            s.put_object(
                "Device",
                props(&[
                    ("device_id", Json::str(id)),
                    ("platform", Json::str(platform)),
                    ("revoked", Json::Bool(revoked)),
                    ("registered_at", Json::int(200)),
                ]),
                1_000,
            )
            .unwrap();
        }
        for (id, kind, active) in [("conv-1", "direct", true), ("conv-2", "group", false)] {
            s.put_object(
                "Conversation",
                props(&[
                    ("conversation_id", Json::str(id)),
                    ("kind", Json::str(kind)),
                    ("active", Json::Bool(active)),
                    ("created_at", Json::int(300)),
                ]),
                1_000,
            )
            .unwrap();
        }
        // Messages: m1 delivered in 40ms, m2 delivered in 120ms, m3 read in 80ms, m4 failed.
        struct SeedMessage {
            id: &'static str,
            delivered_at: Option<i64>,
            latency_ms: Option<i64>,
            status: &'static str,
        }
        let messages = [
            SeedMessage { id: "m1", delivered_at: Some(1_100), latency_ms: Some(40), status: "delivered" },
            SeedMessage { id: "m2", delivered_at: Some(1_400), latency_ms: Some(120), status: "delivered" },
            SeedMessage { id: "m3", delivered_at: Some(1_500), latency_ms: Some(80), status: "read" },
            SeedMessage { id: "m4", delivered_at: None, latency_ms: None, status: "failed" },
        ];
        for SeedMessage { id, delivered_at, latency_ms: latency, status } in messages {
            let mut pairs = vec![
                ("message_id", Json::str(id)),
                ("sender_id", Json::str("id-1")),
                ("sent_at", Json::int(1_000)),
                ("status", Json::str(status)),
            ];
            if let Some(d) = delivered_at {
                pairs.push(("delivered_at", Json::int(d)));
            }
            if let Some(l) = latency {
                pairs.push(("delivery_latency_ms", Json::int(l)));
            }
            s.put_object("Message", props(&pairs), 1_000).unwrap();
        }
        for (id, kind) in [("r1", "delivered"), ("r2", "read"), ("r3", "delivered")] {
            s.put_object(
                "Receipt",
                props(&[("receipt_id", Json::str(id)), ("kind", Json::str(kind)), ("recorded_at", Json::int(1_200))]),
                1_000,
            )
            .unwrap();
        }
        for (id, healthy) in [("relay-1", true), ("relay-2", false)] {
            s.put_object(
                "Relay",
                props(&[
                    ("relay_id", Json::str(id)),
                    ("region", Json::str("eu")),
                    ("healthy", Json::Bool(healthy)),
                ]),
                1_000,
            )
            .unwrap();
        }
        s.link("owns", &Json::str("id-1"), &Json::str("dev-1"), 1_001).unwrap();
        s.link("owns", &Json::str("id-1"), &Json::str("dev-2"), 1_001).unwrap();
        s.link("owns", &Json::str("id-2"), &Json::str("dev-3"), 1_001).unwrap();
        s.link("has_message", &Json::str("conv-1"), &Json::str("m1"), 1_001).unwrap();
        s.link("has_message", &Json::str("conv-1"), &Json::str("m2"), 1_001).unwrap();
        s.link("has_message", &Json::str("conv-2"), &Json::str("m3"), 1_001).unwrap();
        s.link("has_message", &Json::str("conv-2"), &Json::str("m4"), 1_001).unwrap();
        s.link("has_receipt", &Json::str("m1"), &Json::str("r1"), 1_001).unwrap();
        s.link("has_receipt", &Json::str("m1"), &Json::str("r2"), 1_001).unwrap();
        s.link("has_receipt", &Json::str("m3"), &Json::str("r3"), 1_001).unwrap();
        s.link("routed_via", &Json::str("m1"), &Json::str("relay-1"), 1_001).unwrap();
        s.link("routed_via", &Json::str("m2"), &Json::str("relay-1"), 1_001).unwrap();
        s.link("routed_via", &Json::str("m3"), &Json::str("relay-2"), 1_001).unwrap();
        s
    }

    fn ids(objects: &[&StoredObject], pk: &str) -> Vec<String> {
        objects.iter().filter_map(|o| o.get(pk).and_then(Json::as_str).map(str::to_owned)).collect()
    }

    #[test]
    fn search_filters_paginates_and_validates() {
        let s = fixture();
        let all = search(&s, "Message", &[], None, 0).unwrap();
        assert_eq!(ids(&all, "message_id"), vec!["m1", "m2", "m3", "m4"]);
        let delivered = search(&s, "Message", &[not_null("delivered_at")], None, 0).unwrap();
        assert_eq!(ids(&delivered, "message_id"), vec!["m1", "m2", "m3"]);
        let failed = search(&s, "Message", &[eq("status", Json::str("failed"))], None, 0).unwrap();
        assert_eq!(ids(&failed, "message_id"), vec!["m4"]);
        let slow = search(
            &s,
            "Message",
            &[MetricFilter { property: "delivery_latency_ms".to_owned(), op: FilterOp::Gte, value: Json::int(80) }],
            None,
            0,
        )
        .unwrap();
        assert_eq!(ids(&slow, "message_id"), vec!["m2", "m3"]);
        let page = search(&s, "Message", &[], Some(2), 1).unwrap();
        assert_eq!(ids(&page, "message_id"), vec!["m2", "m3"]);
        assert_eq!(search(&s, "Message", &[], Some(0), 0).unwrap().len(), 0);
        // Unknown type / property / wrong value type are refused.
        assert!(search(&s, "Spaceship", &[], None, 0).is_err());
        assert!(search(&s, "Message", &[eq("nope", Json::str("x"))], None, 0).is_err());
        assert!(search(&s, "Message", &[eq("sent_at", Json::str("soon"))], None, 0).is_err());
        assert!(search(&s, "Message", &[eq("status", Json::str("bogus"))], None, 0).is_ok());
        assert!(search(
            &s,
            "Message",
            &[MetricFilter { property: "status".to_owned(), op: FilterOp::Gt, value: Json::str("a") }],
            None,
            0
        )
        .is_err());
    }

    #[test]
    fn search_combines_filters_and_handles_paging_edges() {
        let s = fixture();
        let both = search(
            &s,
            "Message",
            &[
                not_null("delivered_at"),
                MetricFilter { property: "delivery_latency_ms".to_owned(), op: FilterOp::Gte, value: Json::int(80) },
            ],
            None,
            0,
        )
        .unwrap();
        assert_eq!(ids(&both, "message_id"), vec!["m2", "m3"]);
        let none = search(&s, "Message", &[not_null("delivered_at"), eq("status", Json::str("failed"))], None, 0).unwrap();
        assert!(none.is_empty());
        assert!(search(&s, "Message", &[], None, 100).unwrap().is_empty());
        let huge = search(&s, "Message", &[], Some(usize::MAX), 0).unwrap();
        assert_eq!(huge.len(), 4);
    }

    #[test]
    fn neighbors_respect_direction_and_link_type() {
        let s = fixture();
        let out = neighbors(&s, "Identity", &Json::str("id-1"), Some("owns"), Direction::Outgoing).unwrap();
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|n| n.object_type == "Device" && n.outgoing));
        // `owns` is directional: reverse traversal is refused.
        assert!(neighbors(&s, "Device", &Json::str("dev-1"), Some("owns"), Direction::Incoming).is_err());
        assert!(neighbors(&s, "Device", &Json::str("dev-1"), None, Direction::Both).unwrap().is_empty());
        // `has_message` is non-directional: a message reaches its conversation.
        let back = neighbors(&s, "Message", &Json::str("m1"), Some("has_message"), Direction::Incoming).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].object_type, "Conversation");
        assert_eq!(back[0].id, Json::str("conv-1"));
        assert!(!back[0].outgoing);
        let all = neighbors(&s, "Message", &Json::str("m1"), None, Direction::Both).unwrap();
        // conv-1 (incoming), r1 + r2 (has_receipt outgoing), relay-1 (routed_via outgoing)
        assert_eq!(all.len(), 4);
        assert!(neighbors(&s, "Message", &Json::str("missing"), None, Direction::Both).is_err());
    }

    #[test]
    fn neighbors_with_unmatched_link_filter_or_wrong_side_is_empty_and_sorted() {
        let s = fixture();
        // A link filter naming no link type touching the object yields nothing.
        let none = neighbors(&s, "Message", &Json::str("m1"), Some("owns"), Direction::Both).unwrap();
        assert!(none.is_empty());
        let unknown = neighbors(&s, "Message", &Json::str("m1"), Some("no_such_link"), Direction::Both).unwrap();
        assert!(unknown.is_empty());
        // Results are ordered by (link type, object type, id).
        let all = neighbors(&s, "Message", &Json::str("m1"), None, Direction::Both).unwrap();
        let keys: Vec<(String, String)> = all.iter().map(|n| (n.link_type.clone(), n.object_type.clone())).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        // Repeated calls are deterministic.
        assert_eq!(all, neighbors(&s, "Message", &Json::str("m1"), None, Direction::Both).unwrap());
    }

    #[test]
    fn traverse_finds_multihop_paths_with_depth_and_link_limits() {
        let s = fixture();
        let paths = traverse(&s, "Conversation", &Json::str("conv-1"), 2, None).unwrap();
        let to_r1 = paths
            .iter()
            .find(|p| p.nodes.last() == Some(&("Receipt".to_owned(), Json::str("r1"))))
            .expect("conv-1 reaches receipt r1 in two hops");
        assert_eq!(to_r1.depth, 2);
        assert_eq!(to_r1.links, vec!["has_message".to_owned(), "has_receipt".to_owned()]);
        assert_eq!(
            to_r1.nodes,
            vec![
                ("Conversation".to_owned(), Json::str("conv-1")),
                ("Message".to_owned(), Json::str("m1")),
                ("Receipt".to_owned(), Json::str("r1")),
            ]
        );
        // depth 1 stops at messages.
        let shallow = traverse(&s, "Conversation", &Json::str("conv-1"), 1, None).unwrap();
        assert!(shallow.iter().all(|p| p.depth == 1));
        assert_eq!(shallow.len(), 2);
        // link filter keeps only the first hop type.
        let only_messages = traverse(&s, "Conversation", &Json::str("conv-1"), 3, Some(&["has_message"])).unwrap();
        assert!(only_messages.iter().all(|p| p.links == vec!["has_message".to_owned()]));
        // directional `owns` is not followed backwards: device does not reach its identity.
        assert!(traverse(&s, "Device", &Json::str("dev-1"), 2, None).unwrap().is_empty());
        // identity reaches its devices.
        assert_eq!(traverse(&s, "Identity", &Json::str("id-1"), 1, None).unwrap().len(), 2);
        // no cycles: each node appears once.
        let seen: BTreeSet<String> = paths.iter().map(|p| p.nodes.last().unwrap().1.to_text()).collect();
        assert_eq!(seen.len(), paths.len());
        // limits.
        assert!(traverse(&s, "Conversation", &Json::str("conv-1"), MAX_TRAVERSAL_DEPTH + 1, None).is_err());
        assert!(traverse(&s, "Conversation", &Json::str("conv-1"), 1, Some(&["nope"])).is_err());
        assert!(traverse(&s, "Conversation", &Json::str("missing"), 1, None).is_err());
        assert!(traverse(&s, "Conversation", &Json::str("conv-1"), 0, None).unwrap().is_empty());
    }

    #[test]
    fn traverse_is_breadth_first_and_walks_links_in_reverse() {
        let s = fixture();
        let paths = traverse(&s, "Conversation", &Json::str("conv-1"), 3, None).unwrap();
        let depths: Vec<usize> = paths.iter().map(|p| p.depth).collect();
        let mut sorted = depths.clone();
        sorted.sort_unstable();
        assert_eq!(depths, sorted, "paths are emitted breadth-first");
        // relay-1 reaches both of its messages via the reverse `routed_via` link.
        let from_relay = traverse(&s, "Relay", &Json::str("relay-1"), 1, Some(&["routed_via"])).unwrap();
        let mut reached: Vec<String> = from_relay.iter().map(|p| p.nodes.last().unwrap().1.to_text()).collect();
        reached.sort();
        assert_eq!(reached, vec!["\"m1\"".to_owned(), "\"m2\"".to_owned()]);
    }

    #[test]
    fn traverse_rejects_unknown_start_type_and_empty_link_filter_reaches_nothing() {
        let s = fixture();
        assert!(traverse(&s, "NoSuchType", &Json::str("x"), 1, None).is_err());
        let none = traverse(&s, "Conversation", &Json::str("conv-1"), 3, Some(&[])).unwrap();
        assert!(none.is_empty(), "an empty allow-list follows no links");
        // the depth bound itself is accepted.
        assert!(traverse(&s, "Conversation", &Json::str("conv-1"), MAX_TRAVERSAL_DEPTH, None).is_ok());
    }

    #[test]
    fn traverse_depth_zero_reaches_nothing_but_still_validates_start() {
        let s = fixture();
        let none = traverse(&s, "Conversation", &Json::str("conv-1"), 0, None).unwrap();
        assert!(none.is_empty(), "zero hops reaches no other object");
        assert!(traverse(&s, "Conversation", &Json::str("absent"), 0, None).is_err());
    }

    #[test]
    fn traverse_rejects_unregistered_link_filter_and_missing_start() {
        let s = fixture();
        assert!(traverse(&s, "Conversation", &Json::str("conv-1"), 2, Some(&["no_such_link"])).is_err());
        assert!(traverse(&s, "Conversation", &Json::str("absent"), 2, None).is_err());
    }

    #[test]
    fn traverse_is_deterministic_and_returns_shortest_paths() {
        let s = fixture();
        let a = traverse(&s, "Conversation", &Json::str("conv-1"), MAX_TRAVERSAL_DEPTH, None).unwrap();
        let b = traverse(&s, "Conversation", &Json::str("conv-1"), MAX_TRAVERSAL_DEPTH, None).unwrap();
        assert_eq!(a, b, "same store and inputs give identical paths");
        // every reached node is reported exactly once, at its minimal depth, never the start.
        let mut seen = BTreeSet::new();
        for p in &a {
            let last = p.nodes.last().unwrap().clone();
            assert_ne!(last, ("Conversation".to_owned(), Json::str("conv-1")));
            assert!(seen.insert((last.0, last.1.to_text())), "node reported twice");
            assert_eq!(p.nodes.len(), p.depth + 1);
            assert_eq!(p.links.len(), p.depth);
        }
        let m1 = a.iter().find(|p| p.nodes.last() == Some(&("Message".to_owned(), Json::str("m1")))).unwrap();
        assert_eq!(m1.depth, 1);
    }

    fn value(result: &MetricResult) -> &Json {
        assert_eq!(result.groups.len(), 1);
        &result.groups[0].value
    }

    #[test]
    fn governed_metrics_compute_their_canonical_values() {
        let s = fixture();
        // delivery latency: avg over messages carrying a latency value = (40+120+80)/3 = 80.
        let latency = aggregate(&s, "delivery_latency_ms", None, &[]).unwrap();
        assert!((value(&latency).as_f64().unwrap() - 80.0).abs() < 1e-9);
        // All four messages form the bucket; only the three carrying a value are averaged.
        assert_eq!(latency.groups[0].objects, 4);
        // delivered ratio: 3 delivered of 4 total = 0.75.
        let ratio = aggregate(&s, "delivered_ratio", None, &[]).unwrap();
        assert!((value(&ratio).as_f64().unwrap() - 0.75).abs() < 1e-9);
        assert_eq!(ratio.groups[0].objects, 4);
        // active conversations: 1 of 2.
        let active = aggregate(&s, "active_conversations", None, &[]).unwrap();
        assert_eq!(value(&active), &Json::int(1));
        // totals.
        assert_eq!(value(&aggregate(&s, "messages_total", None, &[]).unwrap()), &Json::int(4));
        assert_eq!(value(&aggregate(&s, "delivered_messages", None, &[]).unwrap()), &Json::int(3));
    }

    #[test]
    fn metric_group_by_and_extra_filters() {
        let s = fixture();
        let by_status = aggregate(&s, "delivery_latency_ms", Some("status"), &[]).unwrap();
        let map: BTreeMap<String, Option<f64>> = by_status
            .groups
            .iter()
            .map(|g| (g.key.as_str().unwrap().to_owned(), g.value.as_f64()))
            .collect();
        assert_eq!(map.len(), 3);
        assert!((map["delivered"].unwrap() - 80.0).abs() < 1e-9);
        assert!((map["read"].unwrap() - 80.0).abs() < 1e-9);
        // The failed message carries no latency value, so its average is null.
        assert!(map["failed"].is_none());
        // ratio grouped by status: delivered status 2/2 = 1.0, read 1/1, failed 0/1.
        let ratio_by_status = aggregate(&s, "delivered_ratio", Some("status"), &[]).unwrap();
        let rmap: BTreeMap<String, Option<f64>> = ratio_by_status
            .groups
            .iter()
            .map(|g| (g.key.as_str().unwrap().to_owned(), g.value.as_f64()))
            .collect();
        assert!((rmap["delivered"].unwrap() - 1.0).abs() < 1e-9);
        assert!((rmap["read"].unwrap() - 1.0).abs() < 1e-9);
        assert!((rmap["failed"].unwrap() - 0.0).abs() < 1e-9);
        // extra filter narrows the canonical computation: only conv-2 messages (m3, m4).
        let narrowed = aggregate(&s, "delivered_ratio", None, &[eq("status", Json::str("failed"))]).unwrap();
        assert_eq!(narrowed.groups[0].objects, 1);
        assert!((value(&narrowed).as_f64().unwrap()).abs() < 1e-9);
        // grouping by a property with no value on some objects yields a null bucket.
        let by_delivered = aggregate(&s, "messages_total", Some("delivered_at"), &[]).unwrap();
        assert!(by_delivered.groups.iter().any(|g| g.key == Json::Null));
    }

    #[test]
    fn metric_aggregation_rejects_unknown_metrics_and_properties() {
        let s = fixture();
        assert!(aggregate(&s, "nope", None, &[]).is_err());
        assert!(aggregate(&s, "messages_total", Some("nope"), &[]).is_err());
        assert!(aggregate(&s, "messages_total", None, &[eq("nope", Json::str("x"))]).is_err());
        assert!(aggregate(&s, "messages_total", None, &[eq("status", Json::str("bogus"))]).is_ok());
        // Zero denominator yields a null ratio, never a panic.
        let zero = aggregate(&s, "delivered_ratio", None, &[eq("message_id", Json::str("missing"))]).unwrap();
        assert_eq!(value(&zero), &Json::Null);
        // Result serializes deterministically.
        let result = aggregate(&s, "delivered_ratio", Some("status"), &[]).unwrap();
        let text = result.to_json().to_text();
        assert!(text.contains("\"metric\":\"delivered_ratio\""));
        assert!(Json::parse(&text).is_ok());
    }

    #[test]
    fn aggregation_refuses_sensitive_group_by_and_deprecated_metrics() {
        use crate::ontology::registry::{ObjectType, OntologyRegistry, PropertyDef};
        let prop = |name: &str, sensitive: bool| PropertyDef {
            name: name.to_owned(),
            kind: PropertyType::String,
            required: name == "id",
            sensitive,
            allowed: Vec::new(),
            description: String::new(),
        };
        let mut reg = OntologyRegistry::new();
        reg.register_object_type(
            ObjectType {
                name: "Thing".to_owned(),
                primary_key: "id".to_owned(),
                properties: vec![prop("id", false), prop("owner_label", true), prop("kind", false)],
                version: 1,
                tags: Vec::new(),
                deprecated: false,
                description: String::new(),
            },
            1_000,
            "initial",
        )
        .unwrap();
        let metric = |name: &str, deprecated: bool| MetricDef {
            name: name.to_owned(),
            object_type: "Thing".to_owned(),
            kind: MetricKind::Count,
            property: None,
            numerator: None,
            denominator: None,
            filter: None,
            unit: String::new(),
            description: String::new(),
            version: 1,
            deprecated,
        };
        reg.register_metric(metric("things_total", false), 1_000, "initial").unwrap();
        reg.register_metric(metric("things_old", true), 1_000, "initial").unwrap();
        let s = OntologyStore::new(reg);
        assert!(aggregate(&s, "things_total", Some("owner_label"), &[]).is_err());
        assert!(aggregate(&s, "things_total", Some("kind"), &[]).is_ok());
        assert!(aggregate(&s, "things_old", None, &[]).is_err());
    }
}
