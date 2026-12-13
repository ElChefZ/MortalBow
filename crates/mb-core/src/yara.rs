//! Regras YARA, via `yara-x` (implementação em Rust da VirusTotal).

use crate::report::{Finding, Level};
use std::path::Path;
use std::time::Duration;

/// Tamanho máximo de um arquivo de regras.
const MAX_RULE_FILE: u64 = 8 * 1024 * 1024;

pub struct RuleSet {
    rules: yara_x::Rules,
    count: usize,
    source_hash: [u8; 32],
}

impl RuleSet {
    /// Compila fontes `(nome, texto)`. `include` fica desligado: uma regra
    /// não pode puxar outro arquivo do disco.
    pub fn compile(sources: &[(String, String)]) -> Result<RuleSet, String> {
        let mut c = yara_x::Compiler::new();
        c.enable_includes(false);
        for (name, src) in sources {
            c.add_source(src.as_str()).map_err(|e| format!("{name}: {e}"))?;
        }
        let rules = c.build();
        let count = rules.iter().len();
        let all: String = sources.iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>().join("\u{0}");
        Ok(RuleSet { rules, count, source_hash: crate::hash::sha256_bytes(all.as_bytes()) })
    }

    /// Compila todos os `.yar`/`.yara` de uma pasta.
    pub fn load_dir(dir: &Path) -> Result<RuleSet, String> {
        RuleSet::compile(&read_rule_dir(dir)?)
    }

    pub fn count(&self) -> usize {
        self.count
    }

    /// Hash do texto das regras (entra na identidade do cache de varredura).
    pub fn source_hash(&self) -> [u8; 32] {
        self.source_hash
    }

    pub fn scanner(&self, timeout: Duration) -> Scanner<'_> {
        let mut s = yara_x::Scanner::new(&self.rules);
        s.set_timeout(timeout);
        s.max_matches_per_pattern(1000);
        Scanner { inner: s }
    }
}

/// Lê os `.yar`/`.yara` de uma pasta (sem descer em subpastas), em ordem
/// alfabética. Erro se não houver nenhum ou se algum passar de 8 MB.
pub fn read_rule_dir(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara")).unwrap_or(false))
        .collect();
    files.sort();
    let mut sources = Vec::new();
    for p in files {
        let meta = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !meta.is_file() || meta.len() > MAX_RULE_FILE {
            return Err(format!("{}: não é arquivo comum ou passa de 8 MB", p.display()));
        }
        let src = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        sources.push((p.display().to_string(), src));
    }
    if sources.is_empty() {
        return Err(format!("{}: nenhum arquivo .yar/.yara", dir.display()));
    }
    Ok(sources)
}

pub struct Scanner<'r> {
    inner: yara_x::Scanner<'r>,
}

impl Scanner<'_> {
    /// Achados para `data`. Erro (ex.: tempo esgotado) volta como texto.
    pub fn scan(&mut self, data: &[u8]) -> Result<Vec<Finding>, String> {
        let res = self.inner.scan(data).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in res.matching_rules() {
            let mut level = Level::High;
            let mut desc = String::new();
            for (k, v) in r.metadata() {
                if let yara_x::MetaValue::String(s) = v {
                    match k {
                        "severity" | "severidade" => {
                            if let Some(l) = Level::parse(s) {
                                level = l;
                            }
                        }
                        "description" | "descricao" => desc = s.to_string(),
                        _ => {}
                    }
                }
            }
            out.push(Finding::new(level, "yara", format!("Regra YARA: {}", r.identifier())).detail(desc));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs(src: &str) -> RuleSet {
        RuleSet::compile(&[("teste".into(), src.into())]).unwrap()
    }

    #[test]
    fn regra_casa_e_le_metadados() {
        let r = rs(r#"rule Marcador { meta: severity = "medium" descricao = "marcador de teste" strings: $a = "MB-MARCADOR-TESTE" condition: $a }"#);
        assert_eq!(r.count(), 1);
        let mut s = r.scanner(Duration::from_secs(5));
        let f = s.scan(b"....MB-MARCADOR-TESTE....").unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::Medium);
        assert_eq!(f[0].title, "Regra YARA: Marcador");
        assert_eq!(f[0].detail, "marcador de teste");
        assert!(s.scan(b"arquivo limpo").unwrap().is_empty());
    }

    #[test]
    fn regra_invalida_da_erro_com_nome() {
        let e = RuleSet::compile(&[("ruim.yar".into(), "rule X { condition: ".into())]).err().unwrap();
        assert!(e.starts_with("ruim.yar:"));
    }

    #[test]
    fn include_esta_desligado() {
        let e = RuleSet::compile(&[("inc.yar".into(), "include \"/etc/passwd\"\nrule X { condition: true }".into())]);
        assert!(e.is_err());
    }

    #[test]
    fn le_pasta_de_regras() {
        let d = std::env::temp_dir().join(format!("mb-yara-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(read_rule_dir(&d).is_err()); // vazia
        std::fs::write(d.join("b.yar"), "rule B { condition: false }").unwrap();
        std::fs::write(d.join("a.YARA"), "rule A { condition: false }").unwrap();
        std::fs::write(d.join("ignorado.txt"), "x").unwrap();
        let v = read_rule_dir(&d).unwrap();
        let r = RuleSet::load_dir(&d).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(v.len(), 2);
        assert!(v[0].0.ends_with("a.YARA"));
        assert_eq!(r.count(), 2);
    }

    #[test]
    fn regras_embutidas_compilam() {
        let src = crate::store::builtin_rules();
        assert!(src.contains("rule MB_Suspeita_Derruba_Antivirus_Por_Driver"));
        let r = rs(&src);
        assert_eq!(r.count(), 2);
    }
}
