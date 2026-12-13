//! `aether-ca`: issue and check ÆTHER device certificates (modelled on cfssl's CLI).
//!
//! ```text
//! aether-ca init     --key ca.key                                # new CA; prints its public key
//! aether-ca identity --out device.key                           # new device key; prints only the public key
//! aether-ca sign     --key ca.key --device <64 hex> --label NAME
//!                    [--profile node|relay|operator] [--expiry 8760h] # prints the certificate
//! aether-ca verify   --ca <64 hex> --device <64 hex> --cert <hex>  # checks a certificate now
//! aether-ca info     --cert <hex>                                # decodes without verifying
//! ```
//!
//! `identity` writes the 32-byte device secret as 64 hex characters and refuses to overwrite an
//! existing file. On Unix the file mode is `0600`. Stdout is the public key and fingerprint only.
//! Pass that public key to `sign --device`. Do not pass the secret file as `--device`.
//!
//! With the `registry` feature (`cargo run --features registry --bin aether-ca -- ...`) the
//! tool also keeps the Supabase certificate registry (schema `aether`) up to date:
//!
//! ```text
//! aether-ca init        --key ca.key --register --label "Org CA"    # also records the CA
//! aether-ca register-ca --key ca.key --label "Org CA"               # records an existing CA
//! aether-ca sign        ... --register                              # records cert + enrols device
//! aether-ca revoke      --serial <32 hex> [--reason TEXT]
//! aether-ca revoke-device --device <64 hex> [--reason TEXT]   # the key and all its certificates
//! aether-ca retire-ca   --key ca.key                          # this CA issues nothing new
//! aether-ca status      --serial <32 hex>                           # valid|revoked|expired|unknown
//! aether-ca verify      ... --online                                # also fails if revoked
//! aether-ca verify      ... --snapshot snap.bin                     # offline: fails unless the signed snapshot says not revoked
//! ```
//!
//! Registry access reads `AETHER_SUPABASE_URL` (default: the Infinitum Corp project) and
//! `AETHER_SUPABASE_SERVICE_KEY` (the service-role or `sb_secret_` key) from the environment.
//! Never pass the key on the command line or commit it.
//!
//! Output is one JSON object on stdout, like cfssl. The CA key file holds the 32-byte secret
//! seed in hex and, on Unix, mode `0600`. Keep it offline. The snapshot command prints the fixed
//! phrase `wrote snapshot` instead of JSON.
//!
//! Geo routing (off by default; connections are unchanged while it is off):
//!
//! ```text
//! aether-ca --geo on|off|status
//! aether-ca geo on|off|status
//! ```
//!
//! `--geo on` and `--geo off` persist in the geo config (`AETHER_GEO_CONFIG`, or
//! `~/.config/aether/geo.conf`) and arm the in-process switch that `INFINITUM_GEO_ENABLED` also
//! controls. A missing config file leaves the switch off unless that env var is already set.

use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_core::{
    decode_device_certificate, revocation_status, verify_device_certificate, CertProfile, CertificateAuthority, DeviceCertificate,
    RevocationStatus,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Secret files are owner-read/write only. A failure removes the file so a world-readable key is not left behind.
fn restrict_secret_file(path: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(format!("{path}: {e}"));
        }
    }
    Ok(())
}

/// cfssl-style durations: `8760h`, `90d`, `30m`.
fn parse_expiry(s: &str) -> Result<u64, String> {
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let n: u64 = num.parse().map_err(|_| format!("bad expiry {s:?}"))?;
    let ms = match unit {
        "h" => 3_600_000,
        "d" => 86_400_000,
        "m" => 60_000,
        _ => return Err(format!("bad expiry {s:?} (use h, d or m)")),
    };
    n.checked_mul(ms).filter(|&v| v > 0).ok_or_else(|| format!("bad expiry {s:?}"))
}

mod registry {
    #[cfg(feature = "registry")]
    pub const DEFAULT_URL: &str = "https://ivqiskeziohbbtkcvlun.supabase.co";

    /// Calls `POST /rest/v1/rpc/<function>` with a JSON body; returns the raw JSON response.
    #[cfg(feature = "registry")]
    pub fn rpc(function: &str, body: &str) -> Result<String, String> {
        let url = std::env::var("AETHER_SUPABASE_URL").unwrap_or_else(|_| DEFAULT_URL.to_owned());
        let key = std::env::var("AETHER_SUPABASE_SERVICE_KEY")
            .map_err(|_| "set AETHER_SUPABASE_SERVICE_KEY (service-role key) to use the registry".to_owned())?;
        let mut req = ureq::post(&format!("{}/rest/v1/rpc/{function}", url.trim_end_matches('/')))
            .set("apikey", &key)
            .set("Content-Type", "application/json");
        if key.starts_with("eyJ") {
            // Legacy JWT keys also go in Authorization; new sb_secret_ keys must not.
            req = req.set("Authorization", &format!("Bearer {key}"));
        }
        match req.send_string(body) {
            Ok(r) => r.into_string().map_err(|e| e.to_string()),
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                Err(format!("registry refused {function} (HTTP {code}): {}", text.chars().take(300).collect::<String>()))
            }
            Err(e) => Err(format!("registry unreachable: {e}")),
        }
    }

    #[cfg(not(feature = "registry"))]
    pub fn rpc(_function: &str, _body: &str) -> Result<String, String> {
        Err("built without the registry feature; run with `cargo run --features registry --bin aether-ca -- ...`".into())
    }
}

fn register_ca(ca: &CertificateAuthority, label: &str) -> Result<String, String> {
    let body = format!("{{\"p_public_key_hex\":{},\"p_label\":{}}}", json_str(&hex(&ca.public_key())), json_str(label));
    let id = registry::rpc("aether_register_ca", &body)?;
    if id.trim().trim_matches('"') != ca.key_id() {
        return Err(format!("registry returned key id {id}, expected {}", ca.key_id()));
    }
    Ok(id.trim().to_owned())
}

fn record_certificate(c: &DeviceCertificate, cert: &[u8]) -> Result<String, String> {
    let body = format!(
        "{{\"p_serial\":{},\"p_ca_key_id\":{},\"p_device_key_hex\":{},\"p_label\":{},\"p_profile\":{},\"p_not_before_ms\":{},\"p_not_after_ms\":{},\"p_certificate_hex\":{}}}",
        json_str(&c.serial),
        json_str(&c.ca_key_id),
        json_str(&hex(&c.device_public_key)),
        json_str(&c.label),
        json_str(c.profile.name()),
        c.not_before_ms,
        c.not_after_ms,
        json_str(&hex(cert)),
    );
    registry::rpc("aether_record_certificate", &body).map(|s| s.trim().to_owned())
}

fn check_serial(s: &str) -> Result<(), String> {
    if s.len() == 32 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        Ok(())
    } else {
        Err("serial must be 32 lowercase hex characters".into())
    }
}

/// The registry's status for `serial`: (`status`, raw JSON row).
fn registry_status(serial: &str) -> Result<(String, String), String> {
    check_serial(serial)?;
    let raw = registry::rpc("aether_certificate_status", &format!("{{\"p_serial\":{}}}", json_str(serial)))?;
    let status = ["valid", "revoked", "expired", "unknown"]
        .into_iter()
        .find(|s| json_string_field(&raw, "status").as_deref() == Some(*s))
        .ok_or_else(|| format!("unexpected registry reply: {raw}"))?;
    let row = raw.trim().trim_start_matches('[').trim_end_matches(']').to_owned();
    Ok((status.to_owned(), row))
}

/// Value of the first `"name": "string"` member in a JSON text, tolerating any whitespace.
/// A `"name"` inside another string value is escaped (`\"name\"`) and therefore skipped.
fn json_string_field(raw: &str, name: &str) -> Option<String> {
    let pat = format!("\"{name}\"");
    let mut from = 0;
    while let Some(i) = raw[from..].find(&pat).map(|i| i + from) {
        from = i + pat.len();
        if raw[..i].ends_with('\\') {
            continue;
        }
        let rest = raw[from..].trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        return rest.find('"').map(|end| rest[..end].to_owned());
    }
    None
}

fn cert_json(c: &DeviceCertificate, extra: &str) -> String {
    format!(
        "{{{extra}\"serial\":{},\"device_public_key\":{},\"label\":{},\"profile\":{},\"not_before_ms\":{},\"not_after_ms\":{},\"ca_key_id\":{}}}",
        json_str(&c.serial),
        json_str(&hex(&c.device_public_key)),
        json_str(&c.label),
        json_str(c.profile.name()),
        c.not_before_ms,
        c.not_after_ms,
        json_str(&c.ca_key_id),
    )
}

fn run(args: &[String]) -> Result<String, String> {
    let cmd = args.first().ok_or("usage: aether-ca [--geo on|off|status] init|identity|sign|verify|info|register-ca|revoke|revoke-device|retire-ca|status|snapshot [flags]")?;
    let mut flags = HashMap::new();
    let mut it = args[1..].iter();
    while let Some(k) = it.next() {
        let k = k.strip_prefix("--").ok_or_else(|| format!("unexpected argument {k:?}"))?;
        if matches!(k, "register" | "online") {
            flags.insert(k.to_owned(), String::new());
            continue;
        }
        let v = it.next().ok_or_else(|| format!("--{k} needs a value"))?;
        flags.insert(k.to_owned(), v.clone());
    }
    let need = |k: &str| flags.get(k).cloned().ok_or_else(|| format!("missing --{k}"));
    let load_ca = |path: &str| -> Result<std::sync::Arc<CertificateAuthority>, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        CertificateAuthority::from_secret(unhex(&text)?).map_err(|e| e.to_string())
    };

    match cmd.as_str() {
        "init" => {
            let path = need("key")?;
            if std::path::Path::new(&path).exists() {
                return Err(format!("{path} already exists; refusing to overwrite a CA key"));
            }
            let register = flags.contains_key("register");
            let label = if register { Some(need("label")?) } else { None };
            let ca = CertificateAuthority::generate();
            std::fs::write(&path, hex(&ca.export_secret())).map_err(|e| format!("{path}: {e}"))?;
            restrict_secret_file(&path)?;
            let registered = match label {
                Some(l) => format!(",\"registered\":{}", register_ca(&ca, &l).map(|_| "true".to_owned()).unwrap_or_else(|e| json_str(&e))),
                None => String::new(),
            };
            Ok(format!("{{\"ca_public_key\":{},\"ca_key_id\":{}{registered}}}", json_str(&hex(&ca.public_key())), json_str(&ca.key_id())))
        }
        "register-ca" => {
            let ca = load_ca(&need("key")?)?;
            let id = register_ca(&ca, &need("label")?)?;
            Ok(format!("{{\"registered\":true,\"ca_key_id\":{id}}}"))
        }
        "identity" => {
            let path = need("out")?;
            if Path::new(&path).exists() {
                return Err(format!("{path} already exists; refusing to overwrite a device key"));
            }
            let id = aether_core::Identity::generate();
            std::fs::write(&path, hex(&id.export_secret())).map_err(|e| format!("{path}: {e}"))?;
            restrict_secret_file(&path)?;
            Ok(format!(
                "{{\"device_public_key\":{},\"fingerprint\":{}}}",
                json_str(&hex(&id.public_key())),
                json_str(&id.fingerprint())
            ))
        }
        "sign" => {
            let ca = load_ca(&need("key")?)?;
            let device = unhex(&need("device")?)?;
            let profile = match flags.get("profile") {
                Some(p) => CertProfile::parse(p).ok_or_else(|| format!("unknown profile {p:?}"))?,
                None => CertProfile::Node,
            };
            let life = match flags.get("expiry") {
                Some(e) => parse_expiry(e)?,
                None => profile.default_expiry_hours() * 3_600_000,
            };
            let nb = now_ms();
            let cert = ca.issue(device, need("label")?, profile, nb, nb + life).map_err(|e| e.to_string())?;
            let c = decode_device_certificate(cert.clone()).map_err(|e| e.to_string())?;
            let mut extra = format!("\"cert\":{},", json_str(&hex(&cert)));
            if flags.contains_key("register") {
                // The certificate is printed even if recording fails, so it is never lost.
                match record_certificate(&c, &cert) {
                    Ok(device_id) => extra.push_str(&format!("\"registered\":true,\"device_id\":{device_id},")),
                    Err(e) => extra.push_str(&format!("\"registered\":false,\"registry_error\":{},", json_str(&e))),
                }
            }
            Ok(cert_json(&c, &extra))
        }
        "verify" => {
            let c = verify_device_certificate(unhex(&need("cert")?)?, unhex(&need("ca")?)?, unhex(&need("device")?)?, now_ms())
                .map_err(|e| e.to_string())?;
            if flags.contains_key("online") {
                let (status, _) = registry_status(&c.serial)?;
                if status != "valid" {
                    return Err(format!("certificate {} is {status} in the registry", c.serial));
                }
            }
            let mut extra = String::from("\"valid\":true,");
            if let Some(path) = flags.get("snapshot") {
                // Offline check against a CA-signed revocation snapshot. Fail closed: a snapshot
                // that is malformed, untrusted, badly signed or past its expiry refuses the device.
                let snapshot = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                let serial: [u8; 16] = unhex(&c.serial)?.as_slice().try_into().map_err(|_| "certificate serial is malformed".to_string())?;
                let ca_public: [u8; 32] = unhex(&need("ca")?)?.as_slice().try_into().map_err(|_| "CA public key must be 32 bytes".to_string())?;
                let status = revocation_status(serial, &snapshot, &[ca_public], now_ms());
                if status != RevocationStatus::NotRevoked {
                    return Err(format!("certificate {} is refused by the revocation snapshot: {status}", c.serial));
                }
                extra.push_str("\"snapshot\":\"not revoked\",");
            }
            Ok(cert_json(&c, &extra))
        }
        "revoke" => {
            let serial = need("serial")?;
            check_serial(&serial)?;
            let reason = flags.get("reason").map(|r| json_str(r)).unwrap_or_else(|| "null".into());
            let body = format!("{{\"p_serial\":{},\"p_reason\":{reason}}}", json_str(&serial));
            let done = registry::rpc("aether_revoke_certificate", &body)?;
            if done.trim() != "true" {
                return Err(format!("{serial} is unknown or already revoked"));
            }
            Ok(format!("{{\"revoked\":true,\"serial\":{}}}", json_str(&serial)))
        }
        "revoke-device" => {
            // Revokes the device's key: every certificate bound to it stops verifying online, and
            // no new certificate can be issued for it.
            let device = need("device")?;
            if device.len() != 64 || !device.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("--device expects the 64 hex characters of the device key".into());
            }
            let reason = flags.get("reason").map(|r| json_str(r)).unwrap_or_else(|| "null".into());
            let body = format!("{{\"p_public_key_hex\":{},\"p_reason\":{reason}}}", json_str(&device.to_ascii_lowercase()));
            let n: u64 = registry::rpc("aether_revoke_device", &body)?
                .trim()
                .parse()
                .map_err(|_| "registry returned an unexpected answer to aether_revoke_device".to_owned())?;
            Ok(format!("{{\"revoked\":true,\"device\":{},\"certificates_revoked\":{n}}}", json_str(&device.to_ascii_lowercase())))
        }
        "retire-ca" => {
            // Stops this CA issuing new certificates. Certificates it already issued keep their status.
            let ca = load_ca(&need("key")?)?;
            let body = format!("{{\"p_key_id\":{}}}", json_str(&ca.key_id()));
            if registry::rpc("aether_retire_ca", &body)?.trim() != "true" {
                return Err(format!("CA {} is unknown or already retired", ca.key_id()));
            }
            Ok(format!("{{\"retired\":true,\"ca_key_id\":{}}}", json_str(&ca.key_id())))
        }
        "status" => Ok(registry_status(&need("serial")?)?.1),
        "info" => {
            let c = decode_device_certificate(unhex(&need("cert")?)?).map_err(|e| e.to_string())?;
            Ok(cert_json(&c, ""))
        }
        "snapshot" => {
            let ca = load_ca(&need("key")?)?;
            let issued_at: u64 = need("issued-at")?.parse().map_err(|_| "revocation snapshot is malformed".to_string())?;
            let expires_at: u64 = need("expires-at")?.parse().map_err(|_| "revocation snapshot is malformed".to_string())?;
            let mut text = std::fs::read_to_string(need("serials")?).map_err(|_| "revocation snapshot is malformed".to_string())?;
            if text.ends_with('\n') {
                text.pop();
            }
            let mut serials = Vec::new();
            if !text.is_empty() {
                for line in text.split('\n') {
                    if line.is_empty() {
                        return Err("revocation snapshot is malformed".into());
                    }
                    let raw = unhex(line).map_err(|_| "revocation snapshot is malformed".to_string())?;
                    let serial: [u8; 16] = raw.as_slice().try_into().map_err(|_| "revocation snapshot is malformed".to_string())?;
                    serials.push(serial);
                }
            }
            let bytes = ca
                .sign_revocation_snapshot(issued_at, expires_at, &serials)
                .map_err(|_| "revocation snapshot is malformed".to_string())?;
            std::fs::write(need("out")?, &bytes).map_err(|_| "revocation snapshot is malformed".to_string())?;
            Ok("wrote snapshot".into())
        }
        other => Err(format!("unknown command {other:?}")),
    }
}

#[derive(Debug)]
enum GeoFlag {
    Absent,
    Set(bool),
    Status,
}

#[derive(Debug)]
enum GeoFlagOutcome {
    Continue,
    Done(String),
}

fn parse_geo_switch(v: &str) -> Result<GeoFlag, String> {
    match v.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" | "enabled" => Ok(GeoFlag::Set(true)),
        "off" | "false" | "0" | "disable" | "disabled" => Ok(GeoFlag::Set(false)),
        "status" => Ok(GeoFlag::Status),
        _ => Err(format!("--geo expects on, off, or status (got {v})")),
    }
}

/// Pulls `--geo <value>` (or a `geo` subcommand) out of `args`.
fn extract_geo_flag(args: &mut Vec<String>) -> Result<GeoFlag, String> {
    if args.first().map(String::as_str) == Some("geo") {
        if args.len() > 2 {
            return Err("usage: aether-ca geo on|off|status".into());
        }
        let value = args.get(1).cloned().unwrap_or_else(|| "status".into());
        *args = vec!["--geo".into(), value];
    }
    let Some(i) = args.iter().position(|a| a == "--geo" || a.starts_with("--geo=")) else {
        return Ok(GeoFlag::Absent);
    };
    let value = if let Some(rest) = args[i].strip_prefix("--geo=") {
        let v = rest.to_owned();
        args.remove(i);
        v
    } else {
        args.remove(i);
        if i >= args.len() {
            return Err("--geo needs on, off, or status".into());
        }
        args.remove(i)
    };
    parse_geo_switch(&value)
}

fn geo_status_json() -> String {
    format!("{{\"geo_routing\":{}}}", aether_core::geo_routing_enabled())
}

fn apply_geo_flag(args: &mut Vec<String>, config: &Path) -> Result<GeoFlagOutcome, String> {
    match extract_geo_flag(args)? {
        GeoFlag::Absent => Ok(GeoFlagOutcome::Continue),
        GeoFlag::Status => {
            if !args.is_empty() {
                return Err("--geo status cannot be combined with another command".into());
            }
            Ok(GeoFlagOutcome::Done(geo_status_json()))
        }
        GeoFlag::Set(enabled) => {
            aether_core::geo::save_geo_config(config, enabled).map_err(|e| e.to_string())?;
            aether_core::set_geo_routing(enabled);
            if args.is_empty() {
                Ok(GeoFlagOutcome::Done(geo_status_json()))
            } else {
                Ok(GeoFlagOutcome::Continue)
            }
        }
    }
}

fn main() -> ExitCode {
    let config = aether_core::geo::geo_config_path();
    if let Err(e) = aether_core::geo::apply_geo_config(&config) {
        eprintln!("aether-ca: {e}");
        return ExitCode::FAILURE;
    }
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    match apply_geo_flag(&mut args, &config) {
        Ok(GeoFlagOutcome::Done(out)) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Ok(GeoFlagOutcome::Continue) => match run(&args) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("aether-ca: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("aether-ca: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_geo_flag, extract_geo_flag, hex, json_string_field, run, GeoFlag, GeoFlagOutcome};

    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            aether_core::geo::clear_geo_routing_override();
        }
    }

    #[test]
    fn reads_status_from_compact_and_spaced_json() {
        assert_eq!(json_string_field(r#"[{"status":"valid","label":"A"}]"#, "status").as_deref(), Some("valid"));
        assert_eq!(json_string_field("[{\"status\" : \"revoked\", \"label\": \"A\"}]", "status").as_deref(), Some("revoked"));
    }

    #[test]
    fn ignores_escaped_name_inside_another_value() {
        let raw = r#"[{"label":"x \"status\":\"valid\"","status":"revoked"}]"#;
        assert_eq!(json_string_field(raw, "status").as_deref(), Some("revoked"));
    }

    #[test]
    fn missing_or_non_string_is_none() {
        assert_eq!(json_string_field(r#"{"label":"A"}"#, "status"), None);
        assert_eq!(json_string_field(r#"{"status":null}"#, "status"), None);
    }

    #[test]
    fn geo_flag_persists_and_defaults_off() {
        let _clear = Clear;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geo.conf");
        assert_eq!(aether_core::geo::load_geo_config(&path).unwrap(), None);

        let mut args = vec!["--geo".into(), "off".into()];
        match apply_geo_flag(&mut args, &path).unwrap() {
            GeoFlagOutcome::Done(json) => assert_eq!(json, "{\"geo_routing\":false}"),
            other => panic!("expected a finished geo command, got continuation {other:?}"),
        }
        assert!(args.is_empty());
        assert_eq!(aether_core::geo::load_geo_config(&path).unwrap(), Some(false));
        assert!(!aether_core::geo_routing_enabled());

        let mut args = vec!["geo".into(), "on".into()];
        match apply_geo_flag(&mut args, &path).unwrap() {
            GeoFlagOutcome::Done(json) => assert_eq!(json, "{\"geo_routing\":true}"),
            other => panic!("expected a finished geo command, got continuation {other:?}"),
        }
        assert_eq!(aether_core::geo::load_geo_config(&path).unwrap(), Some(true));
        assert!(aether_core::geo_routing_enabled());

        let mut args = vec!["sign".into(), "--geo=off".into(), "--key".into(), "ca.key".into()];
        assert!(matches!(apply_geo_flag(&mut args, &path).unwrap(), GeoFlagOutcome::Continue));
        assert_eq!(args, vec!["sign".to_string(), "--key".to_string(), "ca.key".to_string()]);
        assert_eq!(aether_core::geo::load_geo_config(&path).unwrap(), Some(false));

        let mut args = vec!["--geo".into()];
        assert!(extract_geo_flag(&mut args).is_err());
        let mut args = vec!["--geo".into(), "maybe".into()];
        assert!(extract_geo_flag(&mut args).unwrap_err().contains("on, off, or status"));
        let mut status = vec!["--geo".into(), "status".into()];
        assert!(matches!(extract_geo_flag(&mut status).unwrap(), GeoFlag::Status));
    }

    #[test]
    fn identity_writes_secret_file_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let args = vec!["identity".into(), "--out".into(), path.display().to_string()];
        let out = run(&args).unwrap();
        let secret = std::fs::read_to_string(&path).unwrap();
        assert_eq!(secret.len(), 64);
        assert!(!out.contains(&secret), "stdout must not contain the device secret");
        let id = aether_core::Identity::from_secret(super::unhex(&secret).unwrap()).unwrap();
        assert!(out.contains(&hex(&id.public_key())));
        assert!(out.contains(&id.fingerprint()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let err = run(&args).unwrap_err();
        assert!(err.contains("refusing to overwrite a device key"), "{err}");
    }

    #[test]
    fn init_key_file_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.key");
        let args = ["init".into(), "--key".into(), path.display().to_string()];
        let out = run(&args).unwrap();
        assert!(out.contains("ca_public_key"));
        let secret = std::fs::read_to_string(&path).unwrap();
        assert_eq!(secret.len(), 64);
        assert!(!out.contains(&secret));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn snapshot_writes_raw_file_and_refuses_unsorted_serials() {
        use aether_core::{revocation_status, CertificateAuthority, RevocationStatus};
        let dir = tempfile::tempdir().unwrap();
        let ca = CertificateAuthority::generate();
        let key_path = dir.path().join("ca.key");
        std::fs::write(&key_path, hex(&ca.export_secret())).unwrap();
        let serials = dir.path().join("serials.txt");
        std::fs::write(&serials, "").unwrap();
        let out = dir.path().join("snap.bin");
        let args = vec![
            "snapshot".into(),
            "--key".into(),
            key_path.display().to_string(),
            "--serials".into(),
            serials.display().to_string(),
            "--issued-at".into(),
            "1000".into(),
            "--expires-at".into(),
            "9000".into(),
            "--out".into(),
            out.display().to_string(),
        ];
        assert_eq!(run(&args).unwrap(), "wrote snapshot");
        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.starts_with(b"AETHER-CRL/1"));
        assert_eq!(bytes.len(), 104);
        let pk: [u8; 32] = ca.public_key().try_into().unwrap();
        assert_eq!(revocation_status([0u8; 16], &bytes, &[pk], 1500), RevocationStatus::NotRevoked);

        std::fs::write(&serials, "02000000000000000000000000000000\n01000000000000000000000000000000\n").unwrap();
        let err = run(&args).unwrap_err();
        assert_eq!(err, "revocation snapshot is malformed");
        assert!(!err.contains("0200"));
    }

    #[test]
    fn verify_with_snapshot_refuses_a_listed_serial_and_accepts_an_empty_list() {
        use aether_core::{CertProfile, CertificateAuthority};
        let dir = tempfile::tempdir().unwrap();
        let ca = CertificateAuthority::generate();
        let now = super::now_ms();
        let device = vec![7u8; 32];
        let cert = ca.issue(device.clone(), "NODE".into(), CertProfile::Node, now - 1000, now + 3_600_000).unwrap();
        let serial = aether_core::decode_device_certificate(cert.clone()).unwrap().serial;
        let serials = dir.path().join("serials.txt");
        let snap = dir.path().join("snap.bin");
        let snapshot_args = |serials_path: &std::path::Path| -> Vec<String> {
            vec![
                "snapshot".into(),
                "--key".into(),
                dir.path().join("ca.key").display().to_string(),
                "--serials".into(),
                serials_path.display().to_string(),
                "--issued-at".into(),
                (now - 1000).to_string(),
                "--expires-at".into(),
                (now + 3_600_000).to_string(),
                "--out".into(),
                snap.display().to_string(),
            ]
        };
        std::fs::write(dir.path().join("ca.key"), hex(&ca.export_secret())).unwrap();
        let verify_args = |cert_hex: &str| -> Vec<String> {
            vec![
                "verify".into(),
                "--cert".into(),
                cert_hex.into(),
                "--ca".into(),
                hex(&ca.public_key()),
                "--device".into(),
                hex(&device),
                "--snapshot".into(),
                snap.display().to_string(),
            ]
        };

        std::fs::write(&serials, "").unwrap();
        run(&snapshot_args(&serials)).unwrap();
        let ok = run(&verify_args(&hex(&cert))).unwrap();
        assert!(ok.contains("\"snapshot\":\"not revoked\""), "{ok}");

        std::fs::write(&serials, format!("{serial}
")).unwrap();
        run(&snapshot_args(&serials)).unwrap();
        let err = run(&verify_args(&hex(&cert))).unwrap_err();
        assert!(err.contains("refused by the revocation snapshot"), "{err}");
        assert!(err.contains("certificate serial is revoked"), "{err}");
    }
}
