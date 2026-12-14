#![forbid(unsafe_code)]

pub mod catalog;
pub mod crypto;
pub mod error;
pub mod omaha;
pub mod storage;
pub mod version;

pub use catalog::{
    normalize_channel_name, sign_catalog, validate_catalog_progression, validate_epoch_monotonic, verify_and_decode,
    Catalog, ChannelState, PayloadArtifact, ReleaseEntry, SignedCatalogEnvelope, CANONICAL_CHANNELS,
    CATALOG_SCHEMA_VERSION, DEFAULT_APP_ID, DEFAULT_BOARD,
};
pub use error::{OffuttError, Result};
pub use omaha::{
    parse_omaha_request, parse_omaha_request_with_limit, render_omaha_response, resolve_update, FreshnessAttrs,
    OmahaAppOutcome, OmahaAppRequest, OmahaRequest, UpdateDirective,
};
pub use storage::{validate_payload_filename, StorageBackend};
pub use version::ReleaseVersion;
