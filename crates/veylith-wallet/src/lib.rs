//! Reusable Veylith client wallet core & HTTP/JSON-RPC transport.
//!
//! Shared by the terminal CLI (`veylith-wallet`) and the desktop GUI (`veylith-desktop`).

mod keystore;
mod scanner;
mod transport;
mod tx;

#[cfg(test)]
mod tests;

pub use keystore::*;
pub use scanner::*;
pub use transport::*;
pub use tx::*;
