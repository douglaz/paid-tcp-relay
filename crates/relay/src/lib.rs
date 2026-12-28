//! A relay that carries TCP over WebSocket for the holders of a pass, as this repository's documents
//! specify it. Comments cite their requirements by identifier.

// Nothing the network can reach may end the program.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod admin;
mod auth;
mod bolt11;
pub mod config;
mod control;
mod dns;
mod ingress;
mod ledger;
mod limits;
mod lnd;
pub mod machine;
mod net;
pub mod operations;
mod policy;
mod relay;
pub mod server;
mod settings;
mod socket;
mod timing;
mod tunnel;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

pub(crate) fn log(line: std::fmt::Arguments) {
    eprintln!("paid-tcp-relay: {line}");
}
