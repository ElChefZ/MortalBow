//! Põe o ícone e as informações de versão no .exe (só ao compilar no Windows).
fn main() {
    println!("cargo:rerun-if-changed=../../assets/mortalbow.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") && cfg!(windows) {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/mortalbow.ico");
        res.set("ProductName", "MortalBow");
        res.set("FileDescription", "MortalBow (linha de comando e serviço)");
        res.set("CompanyName", "ElChefZ");
        if let Err(e) = res.compile() {
            println!("cargo:warning=executável sem ícone (não achei o compilador de recursos do Windows): {e}");
        }
    }
}
