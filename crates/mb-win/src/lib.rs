//! MortalBow — camada Windows.
//!
//! Única crate do projeto com `unsafe`: chamadas diretas à API do Windows.
//! Regras: cada bloco `unsafe` é pequeno e comentado; toda decisão (o que
//! bloquear, o que é suspeito) fica em `mb-core`, que é testável.
#![cfg(windows)]

pub mod evlog;
pub mod net;
pub mod shell;
pub mod tray;
pub mod util;
pub mod wfp;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
