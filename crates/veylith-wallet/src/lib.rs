//! Reusable Veylith client wallet core & HTTP/JSON-RPC transport.
//!
//! Shared by the terminal CLI (eylith-wallet) and the desktop GUI (eylith-desktop).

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
