//! Г†THER security core.
//!
//! One Rust crate shared by every Г†THER client (Android first, iOS later).
//! It owns all cryptography so the platform layers never touch raw key
//! material beyond opaque byte buffers:
//!
//! * [`Identity`]: a long-term X25519 static key and its human-readable fingerprint.
//! * [`Handshake`] / [`Session`]: mutually authenticated, forward-secret channels built on
//!   the Noise `XX` pattern. Protocol v2 (default) is hybrid post-quantum: X25519 plus an
//!   ML-KEM-768 secret mixed in as `psk3` (`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`); v1
//!   (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) remains for fallback.
//! * [`CertificateAuthority`]: Ed25519 device certificates over identity keys (cfssl-style profiles).
//! * [`ChatMessage`]: the versioned plaintext envelope carried inside a session.
//! * [`KeyDrop`]: an identity key card shared under a codename inside a session.
//! * Burner numbers: disposable mesh numbers bound to their own keys, plus remote-burn codes.
//! * [`Vault`]: an append-only, XChaCha20-Poly1305 encrypted record store.
//! * Geo routing is off unless `INFINITUM_GEO_ENABLED` or the settings toggle turns it on.
//!   While off, peer labels stay exactly as they were.

uniffi::setup_scaffolding!();

mod audit;
mod burner;
pub mod cascade;
mod devicecert;
mod eidetic;
mod envelope;
mod error;
mod field;
mod fingerprint;
pub mod geo;
mod gpx;
mod hello;
mod identity;
mod inf512;
#[cfg(test)]
mod inf512_vectors;
mod keydrop;
mod nav;
pub mod outbox;
mod revocation;
mod session;
mod tak;
mod vault;
pub mod vault_v2;
pub mod hybrid;
pub mod classical;
pub mod bundle;
pub mod mail;
pub mod msg;
pub mod ratchet;
pub mod group;
pub mod link;
pub mod ontology;

pub use audit::{audit_append, audit_append_keyed, audit_verify, audit_verify_keyed, AuditEntry};
pub use eidetic::{
    eidetic_authorize, eidetic_check_enrollment, eidetic_decide, eidetic_match, eidetic_open_review, EideticDataset,
    EideticPurpose, EideticRole, EnrolledTemplate, MatchCandidate, MatchResult, PolicyDecision, Review, ReviewOutcome,
    SearchRequest,
};
pub use field::{
    decode_field_message, encode_field_message, field_refine, field_verify_packet, mission_accept, mission_cancel,
    mission_claim, mission_post, mission_reject, mission_release, mission_submit, place_is_protected, Capture,
    FieldMessage, Mission, MissionState, Packet, PlaceClass, Precedence, RefineOutcome,
};
pub use gpx::{
    decode_position, encode_position, parse_gpx, write_gpx, write_kml, GpxDocument, PositionKind, PositionReport, Route,
    Track, TrackSegment, Waypoint,
};

pub use burner::{
    burn_code_hash, burner_number, burner_number_matches, format_burner_number, generate_burn_code,
    parse_burner_number, verify_burn_code,
};
pub use devicecert::{
    decode_device_certificate, verify_device_certificate, CertProfile, CertificateAuthority, DeviceCertificate,
    MAX_CERT_LABEL_BYTES,
};
pub use envelope::{ChatMessage, MessageKind, MAX_BODY_BYTES};
pub use outbox::{Outbox, OutboxItem, DEFAULT_TTL_MS, MAX_QUEUED};
pub use error::AetherError;
pub use fingerprint::{fingerprint, safety_number};
pub use geo::{describe_endpoint, geo_routing_enabled, set_geo_routing};
pub use hello::{check_peer_certificate, decode_hello, encode_hello, Hello, PeerCertStatus, PeerCertificate};
pub use identity::Identity;
pub use inf512::{
    info_string, is_inf5, migrate_to_gcm, open_gcm, open_xts, random_master, seal_gcm, seal_xts,
    tweak_from_sector, xts_raw, Inf5Error, GCM_NONCE_LEN, GCM_TAG_LEN, HEADER_LEN, MAC_LEN, MASTER_LEN, SALT_LEN,
    XTS_MIN_LEN, XTS_TWEAK_LEN,
};
pub use nav::{
    elevation_profile, format_coordinate, from_mgrs, from_utm, geodesic_destination, geodesic_inverse, mercator_unit,
    parse_coordinate, path_length, polygon_area, polygon_perimeter, simplify_track, tile_for_point, tile_origin, tms_row,
    to_mgrs, to_utm, track_stats, CoordFormat, GeoPoint, Geodesic, ProfilePoint, TileAddress, TrackPoint, TrackStats,
    UtmCoordinate,
};
pub use keydrop::{decode_key_drop, encode_key_drop, suggest_codename, KeyDrop};
pub use revocation::{revocation_status, RevocationStatus};
pub use session::{Handshake, Session, LATEST_PROTOCOL, NOISE_PARAMS, NOISE_PARAMS_V2, PROLOGUE, PROLOGUE_V2};
pub use vault::Vault;

/// Version byte of the plaintext message envelope (independent of the handshake version).
pub const PROTOCOL_VERSION: u8 = 1;

/// Returns the core library version, for diagnostics screens.
#[uniffi::export]
pub fn core_version() -> String {
    format!("{} (handshake v{}, envelope v{})", env!("CARGO_PKG_VERSION"), LATEST_PROTOCOL, PROTOCOL_VERSION)
}
