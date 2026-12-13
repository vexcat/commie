//! A Windows build: extraction from installation media, and its components.
mod corpus;
mod dcs;
pub mod extract;
pub mod paths;

pub use corpus::*;
pub use dcs::decode_payload;
