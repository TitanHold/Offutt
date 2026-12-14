#![forbid(unsafe_code)]

pub mod catalog;
pub mod crypto;
pub mod error;
pub mod omaha;
pub mod storage;
pub mod version;

pub use catalog::{
    CANONICAL_CHANNELS, CATALOG_SCHEMA_VERSION, Catalog, ChannelState, DEFAULT_APP_ID, DEFAULT_BOARD, PayloadArtifact,
    ReleaseEntry, SignedCatalogEnvelope, normalize_channel_name, sign_catalog, validate_catalog_progression,
    validate_epoch_monotonic, verify_and_decode,
};
pub use error::{OffuttError, Result};
pub use omaha::{
    FreshnessAttrs, OmahaAppOutcome, OmahaAppRequest, OmahaRequest, UpdateDirective, parse_omaha_request,
    parse_omaha_request_with_limit, render_omaha_response, resolve_update,
};
pub use storage::{StorageBackend, validate_payload_filename};
pub use version::ReleaseVersion;
