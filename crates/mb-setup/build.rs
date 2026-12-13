//! Monta o instalador: põe o ícone no .exe e embute os dois programas.
//!
//! Os programas vêm da pasta em `MB_PAYLOAD_DIR` (o `build-instalador.bat`
//! aponta para a saída do build). Sem a variável, o instalador compila vazio
//! e avisa isso ao ser aberto — assim o workspace sempre compila.
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=MB_PAYLOAD_DIR");
    println!("cargo:rerun-if-changed=../../assets/mortalbow.ico");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let mut code = String::new();
    for (name, file) in [("CLI", "mortalbow.exe"), ("UI", "mortalbow-ui.exe")] {
        let found = std::env::var("MB_PAYLOAD_DIR").ok().map(|d| Path::new(&d).join(file)).filter(|p| p.is_file());
        match found {
            Some(p) => {
                println!("cargo:rerun-if-changed={}", p.display());
                code.push_str(&format!("pub const {name}: &[u8] = include_bytes!({:?});\n", p.display().to_string()));
            }
            None => code.push_str(&format!("pub const {name}: &[u8] = &[];\n")),
        }
    }
    std::fs::write(Path::new(&out).join("payload.rs"), code).expect("payload.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") && cfg!(windows) {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/mortalbow.ico");
        res.set("ProductName", "MortalBow");
        res.set("FileDescription", "Instalador do MortalBow");
        res.set("CompanyName", "ElChefZ");
        if let Err(e) = res.compile() {
            println!("cargo:warning=instalador sem ícone (não achei o compilador de recursos do Windows): {e}");
        }
    }
}
