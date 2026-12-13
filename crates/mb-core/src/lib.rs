//! MortalBow — motor portável.
//!
//! Regras desta crate: nenhum `unsafe`, nenhuma chamada de sistema além de
//! ler arquivos, nenhuma rede. Tudo aqui roda e é testado em qualquer SO.
#![forbid(unsafe_code)]

pub mod ban;
pub mod browsers;
pub mod behavior;
pub mod cmdline;
pub mod config;
pub mod deps;
pub mod drivers;
pub mod eventlog;
pub mod events;
pub mod fw;
pub mod harden;
pub mod i18n;
pub mod hash;
pub mod hashdb;
pub mod magic;
pub mod pe;
pub mod pending;
pub mod privacy;
pub mod quarantine;
pub mod release;
pub mod ransom;
pub mod report;
pub mod scan;
pub mod secrets;
pub mod shred;
pub mod store;
pub mod update;
#[cfg(feature = "yara")]
pub mod yara;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
