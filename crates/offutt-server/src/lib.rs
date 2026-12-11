#![forbid(unsafe_code)]

pub mod config;
pub mod routes;
pub mod state;

pub use config::OffuttConfig;
pub use routes::build_router;
pub use state::{load_and_verify_catalog, AppState, LoadedCatalog};
