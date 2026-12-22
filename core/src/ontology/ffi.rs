//! UniFFI export of the agent surface so Kotlin/Android (and other hosts) can call the
//! ontology. The host supplies the authenticated principal at construction; callers cannot
//! change it through tool arguments. Results are JSON text.

use std::sync::Mutex;

use super::actions::Principal;
use super::agent::{tool_descriptors, OntologyService};
use super::json::Json;
use crate::AetherError;

/// A domain-seeded ontology plus the principal it acts for.
#[derive(uniffi::Object)]
pub struct OntologyAgent {
    service: Mutex<OntologyService>,
    principal: Principal,
}

#[uniffi::export]
impl OntologyAgent {
    /// Creates the ÆTHER domain ontology for an already-authenticated principal.
    #[uniffi::constructor]
    pub fn new(principal_id: String, roles: Vec<String>, at_ms: i64) -> Result<Self, AetherError> {
        if principal_id.is_empty() || principal_id.len() > 128 || roles.len() > 32 {
            return Err(AetherError::malformed("invalid principal"));
        }
        let role_refs: Vec<&str> = roles.iter().map(String::as_str).collect();
        Ok(Self {
            service: Mutex::new(OntologyService::domain(at_ms)?),
            principal: Principal::new(&principal_id, &role_refs, &[]),
        })
    }

    /// Restores a previously saved ontology (store, lineage and audit chain are re-verified).
    #[uniffi::constructor]
    pub fn open(principal_id: String, roles: Vec<String>, path: String) -> Result<Self, AetherError> {
        if principal_id.is_empty() || principal_id.len() > 128 || roles.len() > 32 {
            return Err(AetherError::malformed("invalid principal"));
        }
        let role_refs: Vec<&str> = roles.iter().map(String::as_str).collect();
        Ok(Self {
            service: Mutex::new(OntologyService::load_from_file(std::path::Path::new(&path))?),
            principal: Principal::new(&principal_id, &role_refs, &[]),
        })
    }

    /// Atomically persists the ontology to `path`.
    pub fn save(&self, path: String) -> Result<(), AetherError> {
        let svc = self
            .service
            .lock()
            .map_err(|_| AetherError::malformed("unavailable"))?;
        svc.save_to_file(std::path::Path::new(&path))
    }

    /// MCP-style tool descriptors as JSON text.
    pub fn tools_json(&self) -> String {
        tool_descriptors().to_text()
    }

    /// Calls one tool with JSON-text arguments; always returns JSON text (`ok` true/false).
    pub fn call(&self, tool: String, args_json: String, at_ms: i64) -> String {
        let args = match Json::parse(if args_json.trim().is_empty() { "{}" } else { &args_json }) {
            Ok(v) => v,
            Err(_) => return r#"{"ok":false,"error":"malformed arguments"}"#.to_owned(),
        };
        let Ok(mut svc) = self.service.lock() else {
            return r#"{"ok":false,"error":"unavailable"}"#.to_owned();
        };
        svc.call(&self.principal, &tool, &args, at_ms).to_text()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_call_round_trip_and_bad_input() {
        let a = OntologyAgent::new("agent-1".into(), vec![], 1_000).unwrap();
        assert!(Json::parse(&a.tools_json()).is_ok());
        let ok = Json::parse(&a.call("ontology_describe".into(), "{}".into(), 2_000)).unwrap();
        assert_eq!(ok.get("ok").and_then(Json::as_bool), Some(true));
        let bad = Json::parse(&a.call("ontology_describe".into(), "{not json".into(), 2_000)).unwrap();
        assert_eq!(bad.get("ok").and_then(Json::as_bool), Some(false));
        let unknown = Json::parse(&a.call("nope".into(), "{}".into(), 2_000)).unwrap();
        assert_eq!(unknown.get("ok").and_then(Json::as_bool), Some(false));
        assert!(OntologyAgent::new(String::new(), vec![], 0).is_err());
    }

    #[test]
    fn ffi_save_and_open_round_trip() {
        let dir = std::env::temp_dir().join(format!("aether-ffi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("onto.json").to_string_lossy().into_owned();
        let a = OntologyAgent::new("agent-1".into(), vec![], 1_000).unwrap();
        a.save(path.clone()).unwrap();
        let b = OntologyAgent::open("agent-1".into(), vec![], path.clone()).unwrap();
        let r = Json::parse(&b.call("ontology_describe".into(), "{}".into(), 2_000)).unwrap();
        assert_eq!(r.get("ok").and_then(Json::as_bool), Some(true));
        assert!(OntologyAgent::open("agent-1".into(), vec![], dir.join("missing.json").to_string_lossy().into_owned()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffi_tool_descriptors_are_unique_and_described() {
        let a = OntologyAgent::new("agent-1".into(), vec![], 1_000).unwrap();
        let d = Json::parse(&a.tools_json()).unwrap();
        let tools = d.as_arr().unwrap();
        assert!(!tools.is_empty());
        let mut names: Vec<&str> = tools.iter().map(|t| t.get("name").and_then(Json::as_str).unwrap()).collect();
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n, "duplicate tool names");
        for t in tools {
            assert!(t.get("description").and_then(Json::as_str).is_some_and(|x| !x.is_empty()));
        }
    }
}
