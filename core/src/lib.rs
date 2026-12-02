//! Г†THER security core.
//!
//! One Rust crate shared by every Г†THER client (Android first, iOS later).
//! It owns all cryptography so the platform layers never touch raw key
//! material beyond opaque byte buffers:
//!
//! * [`Identity`]: a long-term X25519 static key and its human-readable fingerprint.
//! * [`Handshake`] / [`Session`]: mutually authenticated, forward-secret channels built on
//!   the Noise `XX` pattern. Protocol v3 (default, the 512 suite) is
//!   `Noise_XXpsk3_25519_AESGCM_SHA512` with an ML-KEM-1024 secret mixed in as `psk3`; v2
//!   (`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` + ML-KEM-768) and v1
//!   (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) remain as downgrade-protected fallbacks.
//! * [`CertificateAuthority`]: Ed25519 device certificates over identity keys (cfssl-style profiles).
//! * [`ChatMessage`]: the versioned plaintext envelope carried inside a session.
//! * [`KeyDrop`]: an identity key card shared under a codename inside a session.
//! * Burner numbers: disposable mesh numbers bound to their own keys, plus remote-burn codes.
//! * [`Vault`]: an append-only encrypted record store (format v2: AES-256-GCM-SIV under
//!   HKDF-SHA512-derived keys; legacy XChaCha20-Poly1305 vaults migrate on write).
//! * Geo routing is off unless `INFINITUM_GEO_ENABLED` or the settings toggle turns it on.
//!   While off, peer labels stay exactly as they were.

uniffi::setup_scaffolding!();

mod audit;
mod burner;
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
mod keydrop;
mod nav;
pub mod outbox;
mod revocation;
mod session;
mod social;
mod tak;
mod vault;
mod voice;

pub use audit::{audit_append, audit_verify, AuditEntry};
pub use eidetic::{
    decode_eidetic_message, eidetic_authorize, eidetic_check_enrollment, eidetic_decide, eidetic_match, eidetic_open_review,
    encode_eidetic_message, EideticDataset, EideticMessage, EideticPurpose, EideticRole, EnrolledTemplate, MatchCandidate,
    MatchResult, PolicyDecision, Review, ReviewOutcome, ReviewRequest, SearchRequest,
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
pub use fingerprint::{fingerprint, fingerprint_matches, fingerprint_v1, safety_number, safety_number_matches, safety_number_v1};
pub use geo::{describe_endpoint, geo_routing_enabled, set_geo_routing};
pub use hello::{check_peer_certificate, decode_hello, encode_hello, Hello, PeerCertStatus, PeerCertificate};
pub use identity::Identity;
pub use nav::{
    elevation_profile, format_coordinate, from_mgrs, from_utm, geodesic_destination, geodesic_inverse, mercator_unit,
    parse_coordinate, path_length, polygon_area, polygon_perimeter, simplify_track, tile_for_point, tile_origin, tms_row,
    to_mgrs, to_utm, track_stats, CoordFormat, GeoPoint, Geodesic, ProfilePoint, TileAddress, TrackPoint, TrackStats,
    UtmCoordinate,
};
pub use keydrop::{decode_key_drop, encode_key_drop, suggest_codename, KeyDrop};
pub use revocation::{revocation_status, RevocationStatus};
pub use session::{
    downgrade_refused, next_fallback_version, protocol_suite, Handshake, Session, LATEST_PROTOCOL, MIN_PROTOCOL, NOISE_PARAMS,
    NOISE_PARAMS_V2, NOISE_PARAMS_V3, PROLOGUE, PROLOGUE_V2, PROLOGUE_V3,
};
pub use social::{
    decode_social, encode_social, social_chunk_count, social_event, social_validate, SocialEvent, SocialKind, SOCIAL_CHUNK_BYTES,
    SOCIAL_MAX_FILE_BYTES, SOCIAL_TIMERS,
};
pub use vault::Vault;
pub use voice::{decode_voice, encode_voice, VoiceFrame, VOICE_MAX_BURST_FRAMES, VOICE_MAX_FRAME_MS};

/// Version byte of the plaintext message envelope (independent of the handshake version).
pub const PROTOCOL_VERSION: u8 = 1;

/// Returns the core library version, for diagnostics screens.
#[uniffi::export]
pub fn core_version() -> String {
    format!(
        "{} (handshake v{} {}, envelope v{})",
        env!("CARGO_PKG_VERSION"),
        LATEST_PROTOCOL,
        protocol_suite(LATEST_PROTOCOL),
        PROTOCOL_VERSION
    )
}
