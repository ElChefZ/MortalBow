//! Embaralha as regras YARA embutidas.
//!
//! As regras citam nomes de antivírus e marcas de minerador. Em texto puro
//! dentro do executável, elas fazem o próprio MortalBow (e outros antivírus)
//! acusarem o MortalBow. Embaralhadas, só voltam a ser texto na memória.

use std::path::PathBuf;

/// Mesma chave usada em `store::builtin_rules`.
const KEY: u8 = 0xA7;

fn main() {
    let src = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../rules/mortalbow.yar");
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed=build.rs");
    let text = std::fs::read(&src).expect("rules/mortalbow.yar");
    let out: Vec<u8> = text.iter().enumerate().map(|(i, b)| b ^ KEY ^ (i as u8)).collect();
    let dst = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("regras.bin");
    std::fs::write(dst, out).expect("gravar regras.bin");
}
