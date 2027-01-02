//! Agent surface: MCP-style tool descriptors plus a JSON dispatcher (and an HTTP-style
//! route mapping) over the ontology store, query engine, lineage graph and governed actions.
//!
//! The caller's [`Principal`] is supplied by the host after authentication; it is never read
//! from tool arguments, so an agent cannot grant itself roles. Reads mask sensitive
//! properties unless the principal holds the PII reader role. Every failure becomes
//! `{"ok":false,"error":...}`; messages are the core's coarse errors and never echo data.

use std::collections::BTreeMap;

use super::actions::{mask_properties, ActionEngine, Principal};
use super::json::Json;
use super::lineage::{LineageGraph, NodeKind, NodeRef};
use super::query::{aggregate, neighbors, search, traverse, Direction};
use super::registry::{FilterOp, MetricFilter};
use super::store::OntologyStore;
use crate::AetherError;

fn bad(reason: &str) -> AetherError {
    AetherError::malformed(reason)
}

/// Everything an agent can reach: data, governed actions and lineage.
#[derive(Debug, Clone)]
pub struct OntologyService {
    pub store: OntologyStore,
    pub engine: ActionEngine,
    pub lineage: LineageGraph,
}

/// The tool names exposed to agents, in descriptor order.
pub const TOOLS: [&str; 9] = [
    "ontology_describe",
    "ontology_search",
    "ontology_neighbors",
    "ontology_traverse",
    "ontology_metric",
    "ontology_impact",
    "ontology_provenance",
    "ontology_action",
    "ontology_audit",
];

fn tool(name: &str, description: &str, required: &[&str], props: &[(&'static str, &str)]) -> Json {
    let properties: BTreeMap<String, Json> = props
        .iter()
        .map(|(k, t)| ((*k).to_owned(), Json::obj([("type", Json::str(*t))])))
        .collect();
    Json::obj([
        ("name", Json::str(name)),
        ("description", Json::str(description)),
        (
            "input_schema",
            Json::obj([
                ("type", Json::str("object")),
                ("properties", Json::Obj(properties)),
                ("required", Json::Arr(required.iter().map(|r| Json::str(*r)).collect())),
            ]),
        ),
    ])
}

/// MCP-style tool descriptors (`name`, `description`, JSON-schema `input_schema`).
pub fn tool_descriptors() -> Json {
    Json::Arr(vec![
        tool("ontology_describe", "List object types, link types, governed metrics and actions.", &[], &[]),
        tool(
            "ontology_search",
            "Filtered object search. filters: [{property, op, value}].",
            &["type"],
            &[("type", "string"), ("filters", "array"), ("limit", "integer"), ("offset", "integer")],
        ),
        tool(
            "ontology_neighbors",
            "One-hop neighbours of an object. direction: outgoing|incoming|both.",
            &["type", "id"],
            &[("type", "string"), ("id", "string"), ("link_type", "string"), ("direction", "string")],
        ),
        tool(
            "ontology_traverse",
            "Shortest paths from an object up to max_depth hops.",
            &["type", "id"],
            &[("type", "string"), ("id", "string"), ("max_depth", "integer"), ("link_types", "array")],
        ),
        tool(
            "ontology_metric",
            "Evaluate a governed metric, optionally grouped. Use this instead of computing KPIs yourself.",
            &["metric"],
            &[("metric", "string"), ("group_by", "string"), ("filters", "array")],
        ),
        tool(
            "ontology_impact",
            "Everything downstream that depends on a lineage node (kind: object_type|field|source|transform|consumer).",
            &["kind", "name"],
            &[("kind", "string"), ("name", "string")],
        ),
        tool(
            "ontology_provenance",
            "Everything upstream a lineage node is derived from.",
            &["kind", "name"],
            &[("kind", "string"), ("name", "string")],
        ),
        tool(
            "ontology_action",
            "Run a governed action. Set dry_run=true to get the planned change without committing.",
            &["action", "target_id"],
            &[("action", "string"), ("target_id", "string"), ("params", "object"), ("dry_run", "boolean")],
        ),
        tool("ontology_audit", "Verify the audit hash chain and return the entry count and head hash.", &[], &[]),
    ])
}

fn filters_from(v: Option<&Json>) -> Result<Vec<MetricFilter>, AetherError> {
    let Some(v) = v else { return Ok(vec![]) };
    let arr = v.as_arr().ok_or_else(|| bad("filters must be an array"))?;
    arr.iter()
        .map(|f| {
            let property = f.get("property").and_then(Json::as_str).ok_or_else(|| bad("filter property missing"))?;
            let op = f.get("op").and_then(Json::as_str).and_then(FilterOp::parse).ok_or_else(|| bad("filter op invalid"))?;
            Ok(MetricFilter { property: property.to_owned(), op, value: f.get("value").cloned().unwrap_or(Json::Null) })
        })
        .collect()
}

fn req_str<'a>(args: &'a Json, key: &str) -> Result<&'a str, AetherError> {
    args.get(key).and_then(Json::as_str).ok_or_else(|| bad("a required string argument is missing"))
}

fn opt_usize(args: &Json, key: &str) -> Result<Option<usize>, AetherError> {
    match args.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| bad("a numeric argument is out of range")),
    }
}

fn node_from(args: &Json) -> Result<NodeRef, AetherError> {
    let kind = NodeKind::parse(req_str(args, "kind")?).ok_or_else(|| bad("lineage node kind invalid"))?;
    Ok(NodeRef::new(kind, req_str(args, "name")?))
}

fn fail(e: &AetherError) -> Json {
    Json::obj([("ok", Json::Bool(false)), ("error", Json::str(e.to_string()))])
}

fn ok(mut body: BTreeMap<String, Json>) -> Json {
    body.insert("ok".to_owned(), Json::Bool(true));
    Json::Obj(body)
}

impl OntologyService {
    pub fn new(store: OntologyStore, engine: ActionEngine, lineage: LineageGraph) -> Self {
        Self { store, engine, lineage }
    }

    /// The ÆTHER domain: seeded registry, domain actions and domain lineage, empty data.
    pub fn domain(at_ms: i64) -> Result<Self, AetherError> {
        let store = super::seed::domain_store(at_ms)?;
        let engine = ActionEngine::with_domain(&store)?;
        let lineage = super::lineage::domain_lineage(store.registry(), at_ms)?;
        Ok(Self::new(store, engine, lineage))
    }

    /// Serializes store, lineage and the hash-chained audit log into one document.
    pub fn to_json(&self) -> Json {
        Json::obj([
            ("schema", Json::str("aether.ontology.service/1")),
            ("store", self.store.to_json()),
            ("lineage", self.lineage.to_json()),
            ("audit", self.engine.audit_to_json()),
        ])
    }

    /// Restores a service saved by [`Self::to_json`]. Everything is re-validated, and the
    /// audit chain must verify, so a tampered file is refused. Domain actions are rebuilt.
    pub fn from_json(v: &Json) -> Result<Self, AetherError> {
        if v.get("schema").and_then(Json::as_str) != Some("aether.ontology.service/1") {
            return Err(bad("ontology service schema marker missing or unsupported"));
        }
        let store = OntologyStore::from_json(v.get("store").ok_or_else(|| bad("service needs a store"))?)?;
        let lineage = LineageGraph::from_json(store.registry(), v.get("lineage").ok_or_else(|| bad("service needs lineage"))?)?;
        let mut engine = ActionEngine::with_domain(&store)?;
        engine.restore_audit(v.get("audit").ok_or_else(|| bad("service needs an audit log"))?)?;
        Ok(Self::new(store, engine, lineage))
    }

    /// Saves atomically (temp file, then rename) so a crash never leaves a torn file.
    pub fn save_to_file(&self, path: &std::path::Path) -> Result<(), AetherError> {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        std::fs::write(&tmp, self.to_json().to_text()).map_err(|_| bad("cannot write ontology file"))?;
        std::fs::rename(&tmp, path).map_err(|_| bad("cannot replace ontology file"))
    }

    pub fn load_from_file(path: &std::path::Path) -> Result<Self, AetherError> {
        let text = std::fs::read_to_string(path).map_err(|_| bad("cannot read ontology file"))?;
        Self::from_json(&Json::parse(&text)?)
    }

    /// Dispatches one tool call. Never panics on hostile input; failures are JSON.
    pub fn call(&mut self, principal: &Principal, tool_name: &str, args: &Json, at_ms: i64) -> Json {
        match self.dispatch(principal, tool_name, args, at_ms) {
            Ok(v) => v,
            Err(e) => fail(&e),
        }
    }

    /// Route mapping for the HTTP style used by the host: `GET /ontology/tools` and
    /// `POST /ontology/tools/<name>` with a JSON body. Returns `(status, body)`.
    pub fn handle_http(&mut self, principal: &Principal, method: &str, path: &str, body: &str, at_ms: i64) -> (u16, Json) {
        if method == "GET" && path == "/ontology/tools" {
            return (200, Json::obj([("ok", Json::Bool(true)), ("tools", tool_descriptors())]));
        }
        let Some(name) = path.strip_prefix("/ontology/tools/") else {
            return (404, fail(&bad("unknown route")));
        };
        if method != "POST" {
            return (405, fail(&bad("method not allowed")));
        }
        if !TOOLS.contains(&name) {
            return (404, fail(&bad("unknown tool")));
        }
        if body.len() > 64 * 1024 {
            return (413, fail(&bad("request body too large")));
        }
        let args = if body.trim().is_empty() {
            Json::Obj(BTreeMap::new())
        } else {
            match Json::parse(body) {
                Ok(v) => v,
                Err(e) => return (400, fail(&e)),
            }
        };
        let out = self.call(principal, name, &args, at_ms);
        let status = if out.get("ok").and_then(Json::as_bool) == Some(true) {
            200
        } else if out.get("error").and_then(Json::as_str).is_some_and(|m| m.contains("policy denied")) {
            403
        } else {
            400
        };
        (status, out)
    }

    fn masked_object(&self, principal: &Principal, o: &super::store::StoredObject) -> Json {
        let mut j = o.to_json();
        if let Json::Obj(m) = &mut j {
            m.insert("properties".to_owned(), Json::Obj(mask_properties(&self.store, principal, &o.type_name, &o.properties)));
        }
        j
    }

    fn dispatch(&mut self, principal: &Principal, name: &str, args: &Json, at_ms: i64) -> Result<Json, AetherError> {
        if !matches!(args, Json::Obj(_)) {
            return Err(bad("arguments must be an object"));
        }
        let mut out = BTreeMap::new();
        match name {
            "ontology_describe" => {
                out.insert("registry".to_owned(), self.store.registry().to_json());
                let actions = self.engine.actions().map(|a| a.to_json()).collect();
                out.insert("actions".to_owned(), Json::Arr(actions));
            }
            "ontology_search" => {
                let t = req_str(args, "type")?;
                let filters = filters_from(args.get("filters"))?;
                let found = search(&self.store, t, &filters, opt_usize(args, "limit")?, opt_usize(args, "offset")?.unwrap_or(0))?;
                let objs: Vec<Json> = found.into_iter().map(|o| self.masked_object(principal, o)).collect();
                out.insert("objects".to_owned(), Json::Arr(objs));
            }
            "ontology_neighbors" => {
                let direction = match args.get("direction").and_then(Json::as_str).unwrap_or("both") {
                    "outgoing" => Direction::Outgoing,
                    "incoming" => Direction::Incoming,
                    "both" => Direction::Both,
                    _ => return Err(bad("direction must be outgoing, incoming or both")),
                };
                let ns = neighbors(
                    &self.store,
                    req_str(args, "type")?,
                    args.get("id").ok_or_else(|| bad("id missing"))?,
                    args.get("link_type").and_then(Json::as_str),
                    direction,
                )?;
                let list = ns
                    .iter()
                    .map(|n| {
                        Json::obj([
                            ("link_type", Json::str(&n.link_type)),
                            ("type", Json::str(&n.object_type)),
                            ("id", n.id.clone()),
                            ("outgoing", Json::Bool(n.outgoing)),
                        ])
                    })
                    .collect();
                out.insert("neighbors".to_owned(), Json::Arr(list));
            }
            "ontology_traverse" => {
                let allowed: Option<Vec<String>> = match args.get("link_types") {
                    None | Some(Json::Null) => None,
                    Some(v) => Some(
                        v.as_arr()
                            .ok_or_else(|| bad("link_types must be an array"))?
                            .iter()
                            .map(|s| s.as_str().map(str::to_owned).ok_or_else(|| bad("link type must be a string")))
                            .collect::<Result<_, _>>()?,
                    ),
                };
                let refs: Option<Vec<&str>> = allowed.as_ref().map(|v| v.iter().map(String::as_str).collect());
                let paths = traverse(
                    &self.store,
                    req_str(args, "type")?,
                    args.get("id").ok_or_else(|| bad("id missing"))?,
                    opt_usize(args, "max_depth")?.unwrap_or(2),
                    refs.as_deref(),
                )?;
                out.insert("paths".to_owned(), Json::Arr(paths.iter().map(|p| p.to_json()).collect()));
            }
            "ontology_metric" => {
                let r = aggregate(
                    &self.store,
                    req_str(args, "metric")?,
                    args.get("group_by").and_then(Json::as_str),
                    &filters_from(args.get("filters"))?,
                )?;
                out.insert("result".to_owned(), r.to_json());
            }
            "ontology_impact" | "ontology_provenance" => {
                let node = node_from(args)?;
                let list = if name == "ontology_impact" { self.lineage.impact(&node) } else { self.lineage.provenance(&node) };
                let arr = list
                    .iter()
                    .map(|i| Json::obj([("node", i.node.to_json()), ("distance", Json::int(i64::from(i.distance)))]))
                    .collect();
                out.insert("nodes".to_owned(), Json::Arr(arr));
            }
            "ontology_action" => {
                let params = match args.get("params") {
                    None | Some(Json::Null) => BTreeMap::new(),
                    Some(Json::Obj(m)) => m.clone(),
                    Some(_) => return Err(bad("params must be an object")),
                };
                let dry_run = match args.get("dry_run") {
                    None | Some(Json::Null) => false,
                    Some(Json::Bool(b)) => *b,
                    Some(_) => return Err(bad("dry_run must be a boolean")),
                };
                let outcome = self.engine.execute(
                    &mut self.store,
                    principal,
                    req_str(args, "action")?,
                    args.get("target_id").ok_or_else(|| bad("target_id missing"))?,
                    &params,
                    at_ms,
                    dry_run,
                )?;
                out.insert("outcome".to_owned(), outcome.to_json());
            }
            "ontology_audit" => {
                let head = self.engine.verify_audit()?;
                out.insert("entries".to_owned(), Json::int(self.engine.audit_log().len() as i64));
                out.insert("head_hash".to_owned(), Json::str(head));
            }
            _ => return Err(bad("unknown tool")),
        }
        Ok(ok(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::seed::SEED_AT_MS;

    fn args(text: &str) -> Json {
        Json::parse(text).unwrap()
    }

    fn svc() -> (OntologyService, i64) {
        let t = SEED_AT_MS + 1000;
        let mut s = OntologyService::domain(SEED_AT_MS).unwrap();
        let put = |s: &mut OntologyService, ty: &str, v: &str| {
            let Json::Obj(m) = args(v) else { panic!() };
            s.store.put_object(ty, m, t).unwrap();
        };
        put(&mut s, "Identity", &format!(r#"{{"id":"alice","created_at":{t},"status":"active"}}"#));
        put(&mut s, "Device", &format!(r#"{{"device_id":"d1","platform":"android","revoked":false,"registered_at":{t}}}"#));
        s.store.link("owns", &Json::str("alice"), &Json::str("d1"), t).unwrap();
        put(&mut s, "Conversation", &format!(r#"{{"conversation_id":"c1","kind":"direct","active":true,"created_at":{t}}}"#));
        (s, t)
    }

    fn alice() -> Principal {
        Principal::new("alice", &["member"], &[("identity_id", "alice")])
    }

    #[test]
    fn descriptors_cover_every_tool() {
        let d = tool_descriptors();
        let names: Vec<&str> = d.as_arr().unwrap().iter().map(|t| t.get("name").and_then(Json::as_str).unwrap()).collect();
        assert_eq!(names, TOOLS);
        for t in d.as_arr().unwrap() {
            assert!(t.get("input_schema").and_then(|s| s.get("required")).is_some());
        }
    }

    #[test]
    fn action_dry_run_then_commit_then_query_through_agent_surface() {
        let (mut s, t) = svc();
        let a = alice();
        let body = r#"{"action":"send_message","target_id":"m1","params":{"conversation_id":"c1","size_bytes":64},"dry_run":true}"#;
        let r = s.call(&a, "ontology_action", &args(body), t + 5);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.store.objects_of("Message").len(), 0, "dry run must not write");
        let commit = body.replace("true", "false");
        let r = s.call(&a, "ontology_action", &args(&commit), t + 6);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.store.objects_of("Message").len(), 1);

        let r = s.call(&a, "ontology_search", &args(r#"{"type":"Message","filters":[{"property":"status","op":"eq","value":"sent"}]}"#), t + 7);
        assert_eq!(r.get("objects").and_then(Json::as_arr).unwrap().len(), 1);
        let r = s.call(&a, "ontology_neighbors", &args(r#"{"type":"Conversation","id":"c1","direction":"outgoing"}"#), t + 7);
        assert_eq!(r.get("neighbors").and_then(Json::as_arr).unwrap().len(), 1);
        let r = s.call(&a, "ontology_traverse", &args(r#"{"type":"Identity","id":"alice","max_depth":2}"#), t + 7);
        assert!(!r.get("paths").and_then(Json::as_arr).unwrap().is_empty());
        let r = s.call(&a, "ontology_metric", &args(r#"{"metric":"messages_total"}"#), t + 7);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
        let r = s.call(&a, "ontology_audit", &args("{}"), t + 8);
        assert_eq!(r.get("entries").and_then(Json::as_i64), Some(2));
    }

    #[test]
    fn policy_denial_and_bad_input_are_json_errors() {
        let (mut s, t) = svc();
        let nobody = Principal::new("eve", &[], &[("identity_id", "eve")]);
        let body = r#"{"action":"send_message","target_id":"m1","params":{"conversation_id":"c1"}}"#;
        let r = s.call(&nobody, "ontology_action", &args(body), t + 5);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert!(r.get("error").and_then(Json::as_str).unwrap().contains("policy denied"));
        assert_eq!(s.store.objects_of("Message").len(), 0);
        // The denied attempt is audited and the chain still verifies.
        assert_eq!(s.engine.audit_log().len(), 1);
        s.engine.verify_audit().unwrap();

        for (tool_name, a) in [
            ("ontology_search", r#"{}"#),
            ("ontology_search", r#"{"type":"Nope"}"#),
            ("ontology_search", r#"{"type":"Message","filters":[{"property":"x","op":"zz"}]}"#),
            ("ontology_search", r#"{"type":"Message","limit":-1}"#),
            ("ontology_traverse", r#"{"type":"Identity","id":"alice","max_depth":99}"#),
            ("ontology_impact", r#"{"kind":"bogus","name":"x"}"#),
            ("ontology_action", r#"{"action":"send_message","target_id":"m1","params":5}"#),
            ("nope", r#"{}"#),
        ] {
            let r = s.call(&alice(), tool_name, &args(a), t + 6);
            assert_eq!(r.get("ok"), Some(&Json::Bool(false)), "{tool_name} {a}");
        }
        assert_eq!(s.call(&alice(), "ontology_describe", &Json::Null, t).get("ok"), Some(&Json::Bool(false)));
    }

    #[test]
    fn impact_and_provenance_through_surface() {
        let (mut s, t) = svc();
        let r = s.call(&alice(), "ontology_impact", &args(r#"{"kind":"object_type","name":"Message"}"#), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
        let r = s.call(&alice(), "ontology_provenance", &args(r#"{"kind":"object_type","name":"Message"}"#), t);
        assert!(!r.get("nodes").and_then(Json::as_arr).unwrap().is_empty());
    }

    #[test]
    fn http_routes_map_status_codes() {
        let (mut s, t) = svc();
        let a = alice();
        assert_eq!(s.handle_http(&a, "GET", "/ontology/tools", "", t).0, 200);
        assert_eq!(s.handle_http(&a, "GET", "/other", "", t).0, 404);
        assert_eq!(s.handle_http(&a, "GET", "/ontology/tools/ontology_describe", "", t).0, 405);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/zzz", "{}", t).0, 404);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe", "", t).0, 200);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_search", "{not json", t).0, 400);
        let big = "x".repeat(70_000);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_search", &big, t).0, 413);
        let nobody = Principal::new("eve", &[], &[]);
        let body = r#"{"action":"mark_read","target_id":"m9"}"#;
        let code = s.handle_http(&nobody, "POST", "/ontology/tools/ontology_action", body, t).0;
        assert!(code == 403 || code == 400);
    }

    #[test]
    fn http_method_checked_before_tool_and_paths_are_not_normalised() {
        let (mut s, t) = svc();
        let a = alice();
        assert_eq!(s.handle_http(&a, "GET", "/ontology/tools/zzz", "", t).0, 405);
        assert_eq!(s.handle_http(&a, "DELETE", "/ontology/tools/ontology_describe", "", t).0, 405);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe?x=1", "{}", t).0, 404);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/", "{}", t).0, 404);
        assert_eq!(s.handle_http(&a, "get", "/ontology/tools", "", t).0, 404);
    }

    #[test]
    fn rejected_requests_never_touch_the_audit_log() {
        let (mut s, t) = svc();
        let before = s.engine.audit_log().len();
        let a = alice();
        let _ = s.handle_http(&a, "POST", "/ontology/tools/ontology_action", "[1,2]", t);
        let _ = s.handle_http(&a, "POST", "/ontology/tools/ontology_action", "{not json", t);
        let _ = s.handle_http(&a, "POST", "/ontology/tools/", "{}", t);
        let _ = s.handle_http(&a, "DELETE", "/ontology/tools/ontology_action", "{}", t);
        assert_eq!(s.engine.audit_log().len(), before, "malformed requests must not append audit entries");
        let nobody = Principal::new("eve", &[], &[]);
        let body = r#"{"action":"revoke_device","target_id":"d1","params":{},"dry_run":false}"#;
        let (code, _) = s.handle_http(&nobody, "POST", "/ontology/tools/ontology_action", body, t);
        assert!(code >= 400);
        assert!(s.engine.audit_log().len() <= before + 1, "a denial records at most one audit entry");
    }

    #[test]
    fn sensitive_properties_are_masked_for_agents() {
        use crate::ontology::registry::{PropertyDef, PropertyType};
        use crate::ontology::seed::domain_registry;
        let t = SEED_AT_MS + 1000;
        let mut registry = domain_registry(SEED_AT_MS).unwrap();
        let mut device = registry.object_type("Device").unwrap().clone();
        device.version += 1;
        device.properties.push(PropertyDef {
            name: "nickname".to_owned(),
            kind: PropertyType::String,
            required: false,
            sensitive: true,
            allowed: Vec::new(),
            description: "user-chosen label".to_owned(),
        });
        registry.register_object_type(device, SEED_AT_MS + 1, "add sensitive nickname").unwrap();
        let mut store = OntologyStore::new(registry);
        let Json::Obj(m) = args(&format!(
            r#"{{"device_id":"d1","platform":"android","revoked":false,"registered_at":{t},"nickname":"secret-label"}}"#
        )) else {
            panic!()
        };
        store.put_object("Device", m, t).unwrap();
        let engine = ActionEngine::with_domain(&store).unwrap();
        let lineage = super::super::lineage::domain_lineage(store.registry(), SEED_AT_MS).unwrap();
        let mut s = OntologyService::new(store, engine, lineage);

        let r = s.call(&alice(), "ontology_search", &args(r#"{"type":"Device"}"#), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
        let text = r.to_text();
        assert!(!text.contains("secret-label"), "sensitive value leaked: {text}");
        assert!(text.contains("***"));

        let cleared = Principal::new("alice", &["member", "pii_reader"], &[("identity_id", "alice")]);
        let r = s.call(&cleared, "ontology_search", &args(r#"{"type":"Device"}"#), t);
        assert!(r.to_text().contains("secret-label"));

        // Sensitive columns are not usable as filters by uncleared callers' queries either.
        let r = s.call(
            &alice(),
            "ontology_search",
            &args(r#"{"type":"Device","filters":[{"property":"nickname","op":"eq","value":"secret-label"}]}"#),
            t,
        );
        assert!(!r.to_text().contains("secret-label\""), "filter oracle leaked value: {}", r.to_text());
    }

    #[test]
    fn service_persists_to_file_and_refuses_tampering() {
        let (mut s, t) = svc();
        let _ = s.call(&alice(), "ontology_action", &args(r#"{"action":"mark_read","target":"c1","params":{}}"#), t + 1);
        let dir = std::env::temp_dir().join(format!("aether-onto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("svc.json");
        s.save_to_file(&path).unwrap();
        let back = OntologyService::load_from_file(&path).unwrap();
        assert_eq!(back.to_json().to_text(), s.to_json().to_text());
        assert_eq!(back.engine.audit_log().len(), s.engine.audit_log().len());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(OntologyService::from_json(&Json::parse(&text.replacen("aether.ontology.service/1", "x", 1)).unwrap()).is_err());
        assert!(OntologyService::load_from_file(&dir.join("missing.json")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_body_limit_boundary_and_non_object_bodies() {
        let (mut s, t) = svc();
        let a = alice();
        let pad = " ".repeat(64 * 1024 - 2);
        let at_limit = format!("{{{pad}}}");
        assert_eq!(at_limit.len(), 64 * 1024);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe", &at_limit, t).0, 200);
        let over = format!("{at_limit} ");
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe", &over, t).0, 413);
        for body in ["[1,2]", "42", "\"x\"", "null"] {
            assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe", body, t).0, 400, "body {body}");
        }
    }

    #[test]
    fn http_whitespace_body_is_empty_args_and_empty_tool_name_is_rejected() {
        let (mut s, t) = svc();
        let a = alice();
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe", " \n\t ", t).0, 200);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/", "{}", t).0, 404);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools", "{}", t).0, 404);
        assert_eq!(s.handle_http(&a, "GET", "/ontology/tools/", "", t).0, 405);
    }

    #[test]
    fn http_routes_are_exact_and_multibyte_bodies_count_bytes() {
        let (mut s, t) = svc();
        let a = alice();
        for path in ["/ontology/tools?x=1", "/ontology/tools/", "/ontology", "/Ontology/tools", "/ontology/tools/../tools"] {
            let (code, _) = s.handle_http(&a, "GET", path, "", t);
            assert!(code == 404 || code == 405, "path {path} gave {code}");
        }
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools", "{}", t).0, 404);
        // 3-byte chars: 22000 chars = 66000 bytes > 64 KiB although char count is below the cap.
        let big = format!("{{\"q\":\"{}\"}}", "\u{20ac}".repeat(22000));
        assert!(big.chars().count() < 64 * 1024 && big.len() > 64 * 1024);
        assert_eq!(s.handle_http(&a, "POST", "/ontology/tools/ontology_describe", &big, t).0, 413);
    }

    #[test]
    fn numeric_arguments_out_of_range_are_rejected_not_clamped() {
        let (mut s, t) = svc();
        let a = alice();
        for bad_arg in [r#""limit":-1"#, r#""limit":"5""#, r#""offset":-3"#, r#""limit":1.5"#] {
            let body = format!(r#"{{"type":"Device",{bad_arg}}}"#);
            let r = s.call(&a, "ontology_search", &args(&body), t);
            assert_eq!(r.get("ok"), Some(&Json::Bool(false)), "arg {bad_arg} must be rejected");
        }
        let r = s.call(&a, "ontology_search", &args(r#"{"type":"Device","limit":null}"#), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
    }

    #[test]
    fn malformed_neighbors_and_traverse_arguments_are_rejected() {
        let (mut s, t) = svc();
        let a = alice();
        for (tool, body) in [
            ("ontology_neighbors", r#"{"type":"Conversation","id":"c1","direction":"sideways"}"#),
            ("ontology_neighbors", r#"{"type":"Conversation"}"#),
            ("ontology_neighbors", r#"{"id":"c1"}"#),
            ("ontology_traverse", r#"{"type":"Identity","id":"alice","link_types":"owns"}"#),
            ("ontology_traverse", r#"{"type":"Identity","id":"alice","link_types":[5]}"#),
            ("ontology_traverse", r#"{"type":"Identity","id":"alice","max_depth":-1}"#),
            ("ontology_traverse", r#"{"type":"Identity"}"#),
        ] {
            let r = s.call(&a, tool, &args(body), t);
            assert_eq!(r.get("ok"), Some(&Json::Bool(false)), "{tool} {body} must be rejected");
        }
        let r = s.call(&a, "ontology_traverse", &args(r#"{"type":"Identity","id":"alice","link_types":null}"#), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
    }

    #[test]
    fn corrupt_or_audit_tampered_files_are_refused() {
        let (mut s, t) = svc();
        let body = r#"{"action":"send_message","target_id":"m1","params":{"conversation_id":"c1","size_bytes":64},"dry_run":false}"#;
        let r = s.call(&alice(), "ontology_action", &args(body), t + 5);
        assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
        let text = s.to_json().to_text();
        assert!(OntologyService::from_json(&Json::parse(&text).unwrap()).is_ok());
        let at = text.rfind("send_message").expect("audit entry present");
        let mut forged = text.clone();
        forged.replace_range(at..at + "send_message".len(), "mark_read   ");
        let parsed = Json::parse(&forged);
        assert!(parsed.is_err() || OntologyService::from_json(&parsed.unwrap()).is_err(), "forged audit entry must not load");
        assert!(Json::parse(&text[..text.len() / 2]).is_err());
    }

    #[test]
    fn every_advertised_tool_dispatches_and_unknown_tool_is_rejected() {
        let (mut s, t) = svc();
        let a = alice();
        let r = s.call(&a, "ontology_nope", &args("{}"), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        let unknown_msg = r.to_text();
        for name in TOOLS {
            let r = s.call(&a, name, &args("{}"), t);
            assert!(r.get("ok").is_some(), "{name} must return an ok field");
            assert_ne!(r.to_text(), unknown_msg, "{name} must not hit the unknown-tool path");
        }
    }

    #[test]
    fn unknown_metric_and_object_type_yield_json_errors() {
        let (mut s, t) = svc();
        let a = alice();
        let r = s.call(&a, "ontology_metric", &args(r#"{"metric":"no_such_metric"}"#), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        let r = s.call(&a, "ontology_search", &args(r#"{"object_type":"NoSuchType"}"#), t);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
    }

    #[test]
    fn search_limit_and_offset_paginate_through_agent_surface() {
        let (mut s, t) = svc();
        let a = alice();
        let all = s.call(&a, "ontology_search", &args(r#"{"type":"Device"}"#), t);
        assert_eq!(all.get("ok"), Some(&Json::Bool(true)));
        let n = match all.get("objects") {
            Some(Json::Arr(v)) => v.len(),
            _ => panic!("objects missing"),
        };
        assert_eq!(n, 1);
        let past = s.call(&a, "ontology_search", &args(r#"{"type":"Device","offset":1}"#), t);
        assert_eq!(past.get("objects"), Some(&Json::Arr(Vec::new())));
        let zero = s.call(&a, "ontology_search", &args(r#"{"type":"Device","limit":0}"#), t);
        assert_eq!(zero.get("objects"), Some(&Json::Arr(Vec::new())));
    }

    #[test]
    fn committed_message_survives_file_round_trip_and_audit_chain_continues() {
        let (mut s, t) = svc();
        let a = alice();
        let body = r#"{"action":"send_message","target_id":"m1","params":{"conversation_id":"c1","size_bytes":64},"dry_run":false}"#;
        assert_eq!(s.call(&a, "ontology_action", &args(body), t + 1).get("ok"), Some(&Json::Bool(true)));
        let dir = std::env::temp_dir().join(format!("aether-onto-rt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("svc.json");
        s.save_to_file(&path).unwrap();
        let mut back = OntologyService::load_from_file(&path).unwrap();
        assert_eq!(back.store.objects_of("Message").len(), 1);
        let body2 = body.replace("m1", "m2");
        assert_eq!(back.call(&a, "ontology_action", &args(&body2), t + 2).get("ok"), Some(&Json::Bool(true)));
        assert_eq!(back.store.objects_of("Message").len(), 2);
        assert_eq!(back.engine.audit_log().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn revoke_device_dry_run_then_commit_through_agent_surface() {
        let (mut s, t) = svc();
        let a = alice();
        let dry = r#"{"action":"revoke_device","target_id":"d1","params":{},"dry_run":true}"#;
        assert_eq!(s.call(&a, "ontology_action", &args(dry), t + 1).get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.engine.audit_log().len(), 1);
        let live = dry.replace("true", "false");
        assert_eq!(s.call(&a, "ontology_action", &args(&live), t + 2).get("ok"), Some(&Json::Bool(true)));
        let again = s.call(&a, "ontology_action", &args(&live), t + 3);
        assert_eq!(again.get("ok"), Some(&Json::Bool(false)));
    }
    #[test]
    fn mark_read_through_agent_surface_requires_delivered_then_commits() {
        let (mut s, t) = svc();
        let a = alice();
        let send = r#"{"action":"send_message","target_id":"m1","params":{"conversation_id":"c1","size_bytes":8},"dry_run":false}"#;
        assert_eq!(s.call(&a, "ontology_action", &args(send), t + 1).get("ok"), Some(&Json::Bool(true)));
        let dry = r#"{"action":"mark_read","target_id":"m1","params":{},"dry_run":true}"#;
        let live = dry.replace("true", "false");
        assert_eq!(s.call(&a, "ontology_action", &args(&live), t + 2).get("ok"), Some(&Json::Bool(false)), "sent is not delivered");
        let mut p = s.store.get_object("Message", &Json::str("m1")).unwrap().properties.clone();
        p.insert("status".to_owned(), Json::str("delivered"));
        s.store.put_object("Message", p, t + 3).unwrap();
        assert_eq!(s.call(&a, "ontology_action", &args(dry), t + 4).get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.store.get_object("Message", &Json::str("m1")).unwrap().get("status"), Some(&Json::str("delivered")));
        assert_eq!(s.call(&a, "ontology_action", &args(&live), t + 5).get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.store.get_object("Message", &Json::str("m1")).unwrap().get("status"), Some(&Json::str("read")));
    }
    #[test]
    fn send_message_to_unknown_conversation_fails_without_writes() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"send_message","target_id":"m1","params":{"conversation_id":"nope","size_bytes":8},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
        assert!(s.engine.audit_log().len() <= 1, "a failed action records at most one audit entry");
    }
    #[test]
    fn revoke_device_by_non_owner_is_denied_and_device_stays_active() {
        let (mut s, t) = svc();
        let mallory = Principal::new("mallory", &["member"], &[("identity_id", "mallory")]);
        let live = r#"{"action":"revoke_device","target_id":"d1","params":{},"dry_run":false}"#;
        let r = s.call(&mallory, "ontology_action", &args(live), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));
    }
    #[test]
    fn http_policy_denial_for_non_owner_revoke_is_403_and_changes_nothing() {
        let (mut s, t) = svc();
        let mallory = Principal::new("mallory", &["member"], &[("identity_id", "mallory")]);
        let live = r#"{"action":"revoke_device","target_id":"d1","params":{},"dry_run":false}"#;
        let (code, _) = s.handle_http(&mallory, "POST", "/ontology/tools/ontology_action", live, t + 1);
        assert_eq!(code, 403);
        assert_eq!(s.store.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));
    }
    #[test]
    fn non_boolean_dry_run_is_rejected_and_writes_nothing() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"send_message","target_id":"m9","params":{"conversation_id":"c1","size_bytes":8},"dry_run":"false"}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
    }
    #[test]
    fn send_message_dry_run_creates_no_message_but_commit_does() {
        let (mut s, t) = svc();
        let a = alice();
        let dry = r#"{"action":"send_message","target_id":"m7","params":{"conversation_id":"c1","size_bytes":8},"dry_run":true}"#;
        assert_eq!(s.call(&a, "ontology_action", &args(dry), t + 1).get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.store.objects_of("Message").len(), 0, "dry run must not write");
        let live = dry.replace("true", "false");
        assert_eq!(s.call(&a, "ontology_action", &args(&live), t + 2).get("ok"), Some(&Json::Bool(true)));
        assert_eq!(s.store.objects_of("Message").len(), 1);
    }
    #[test]
    fn duplicate_send_message_id_is_rejected_and_keeps_original() {
        let (mut s, t) = svc();
        let a = alice();
        let first = r#"{"action":"send_message","target_id":"m5","params":{"conversation_id":"c1","size_bytes":8},"dry_run":false}"#;
        assert_eq!(s.call(&a, "ontology_action", &args(first), t + 1).get("ok"), Some(&Json::Bool(true)));
        let second = first.replace("\"size_bytes\":8", "\"size_bytes\":99");
        let r = s.call(&a, "ontology_action", &args(&second), t + 2);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 1);
        assert_eq!(s.store.get_object("Message", &Json::str("m5")).unwrap().get("size_bytes"), Some(&Json::int(8)));
    }
    #[test]
    fn unknown_action_name_is_rejected_and_writes_nothing() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"delete_everything","target_id":"m1","params":{},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
        assert_eq!(s.store.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));
    }
    #[test]
    fn send_message_with_non_integer_size_is_rejected_and_writes_nothing() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"send_message","target_id":"m8","params":{"conversation_id":"c1","size_bytes":"big"},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
    }
    #[test]
    fn send_message_missing_conversation_id_is_rejected_and_writes_nothing() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"send_message","target_id":"m10","params":{"size_bytes":8},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
    }
    #[test]
    fn send_message_to_unknown_conversation_is_rejected_and_writes_nothing() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"send_message","target_id":"m11","params":{"conversation_id":"nope","size_bytes":8},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
    }
    #[test]
    fn mark_read_on_unknown_message_is_rejected_and_writes_nothing() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"mark_read","target_id":"ghost","params":{},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(s.store.objects_of("Message").len(), 0);
        assert_eq!(s.store.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));
    }
    #[test]
    fn revoke_device_on_unknown_device_is_rejected_and_d1_stays_active() {
        let (mut s, t) = svc();
        let a = alice();
        let bad = r#"{"action":"revoke_device","target_id":"ghost","params":{},"dry_run":false}"#;
        let r = s.call(&a, "ontology_action", &args(bad), t + 1);
        assert_eq!(r.get("ok"), Some(&Json::Bool(false)));
        assert!(s.store.get_object("Device", &Json::str("ghost")).is_none());
        assert_eq!(s.store.get_object("Device", &Json::str("d1")).unwrap().get("revoked"), Some(&Json::Bool(false)));
    }
}
