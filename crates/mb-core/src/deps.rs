//! Guarda de supply chain: audita arquivos de dependências (Cargo.lock,
//! package-lock.json, requirements.txt) sem instalar nem executar nada.
//!
//! Checagens offline: pacote que consta num feed de pacotes maliciosos,
//! dependência vinda de fora do registro oficial, script de instalação,
//! versão não fixada.

use crate::report::{Finding, Level};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Feed de pacotes maliciosos: `ecossistema nome [versão]` por linha
/// (ecossistema: npm, pypi, cargo). Sem versão = todas.
#[derive(Debug, Default)]
pub struct Feed {
    any: HashSet<(String, String)>,
    exact: HashSet<(String, String, String)>,
}

fn norm(eco: &str, name: &str) -> String {
    let n = name.trim().to_ascii_lowercase();
    // PyPI trata '-', '_' e '.' como iguais.
    if eco == "pypi" {
        n.replace(['_', '.'], "-")
    } else {
        n
    }
}

impl Feed {
    pub fn parse(text: &str) -> Feed {
        let mut f = Feed::default();
        for l in text.lines() {
            let l = l.split('#').next().unwrap_or("").trim();
            let mut it = l.split_whitespace();
            let (Some(eco), Some(name)) = (it.next(), it.next()) else { continue };
            let eco = eco.to_ascii_lowercase();
            match it.next() {
                Some(v) => f.exact.insert((eco.clone(), norm(&eco, name), v.to_string())),
                None => f.any.insert((eco.clone(), norm(&eco, name))),
            };
        }
        f
    }

    pub fn is_malicious(&self, eco: &str, name: &str, version: &str) -> bool {
        let n = norm(eco, name);
        self.any.contains(&(eco.to_string(), n.clone())) || self.exact.contains(&(eco.to_string(), n, version.to_string()))
    }

    pub fn len(&self) -> usize {
        self.any.len() + self.exact.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn malicious(eco: &str, name: &str, version: &str, file: &str) -> Finding {
    Finding::new(Level::Critical, "deps.malicioso", format!("Pacote malicioso conhecido: {name} {version} ({eco})"))
        .detail(file.to_string())
        .fix("Não instale. Se já instalou: trate a máquina como comprometida, troque senhas e tokens, e remova o pacote.")
}

pub fn audit_cargo_lock(text: &str, feed: &Feed, file: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let (mut name, mut version, mut source) = (String::new(), String::new(), String::new());
    let flush = |name: &mut String, version: &mut String, source: &mut String, out: &mut Vec<Finding>| {
        if !name.is_empty() {
            if feed.is_malicious("cargo", name, version) {
                out.push(malicious("cargo", name, version, file));
            }
            if !source.is_empty() && !source.starts_with("registry+https://github.com/rust-lang/crates.io-index") && !source.starts_with("sparse+https://index.crates.io/") {
                out.push(Finding::new(Level::Low, "deps.fonte", format!("{name} {version} vem de fora do crates.io")).detail(format!("{file}\n{source}")).fix("Confirme que essa origem é de confiança e está fixada por commit."));
            }
        }
        name.clear();
        version.clear();
        source.clear();
    };
    let val = |l: &str| l.split_once('=').map(|(_, v)| v.trim().trim_matches('"').to_string()).unwrap_or_default();
    for l in text.lines() {
        let l = l.trim();
        if l == "[[package]]" {
            flush(&mut name, &mut version, &mut source, &mut out);
        } else if l.starts_with("name =") {
            name = val(l);
        } else if l.starts_with("version =") {
            version = val(l);
        } else if l.starts_with("source =") {
            source = val(l);
        }
    }
    flush(&mut name, &mut version, &mut source, &mut out);
    out
}

pub fn audit_package_lock(text: &str, feed: &Feed, file: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![Finding::new(Level::Low, "deps.ilegivel", "package-lock.json ilegível").detail(file.to_string())];
    };
    let Some(pk) = v.get("packages").and_then(|p| p.as_object()) else { return out };
    let mut scripts = Vec::new();
    for (path, info) in pk {
        let name = match path.rsplit_once("node_modules/") {
            Some((_, n)) => n,
            None => continue, // raiz do projeto
        };
        let version = info.get("version").and_then(|x| x.as_str()).unwrap_or("");
        if feed.is_malicious("npm", name, version) {
            out.push(malicious("npm", name, version, file));
        }
        if let Some(r) = info.get("resolved").and_then(|x| x.as_str()) {
            if !r.starts_with("https://registry.npmjs.org/") {
                out.push(Finding::new(Level::Medium, "deps.fonte", format!("{name} {version} não vem do registro oficial do npm")).detail(format!("{file}\n{r}")).fix("Pode ser registro privado legítimo ou sequestro de dependência. Confirme a origem."));
            }
        }
        if info.get("hasInstallScript").and_then(|x| x.as_bool()) == Some(true) {
            scripts.push(format!("{name}@{version}"));
        }
    }
    if !scripts.is_empty() {
        scripts.sort();
        let n = scripts.len();
        scripts.truncate(30);
        out.push(Finding::new(Level::Low, "deps.script", format!("{n} pacote(s) executam script na instalação")).detail(format!("{file}\n{}", scripts.join(", "))).fix("Script de instalação é o caminho mais usado por pacote malicioso. Instale com 'npm ci --ignore-scripts' e rode só os scripts que você conhece."));
    }
    out
}

pub fn audit_requirements(text: &str, feed: &Feed, file: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut unpinned = Vec::new();
    for raw in text.lines() {
        let l = raw.split(" #").next().unwrap_or("").trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(rest) = l.strip_prefix("--index-url").or_else(|| l.strip_prefix("--extra-index-url")).or_else(|| l.strip_prefix("-i ")) {
            let url = rest.trim_start_matches(['=', ' ']);
            if !url.starts_with("https://pypi.org/") {
                out.push(Finding::new(Level::Medium, "deps.fonte", "requirements usa índice que não é o PyPI oficial").detail(format!("{file}\n{url}")).fix("Com dois índices, o pip pode pegar um pacote de mesmo nome do índice errado (confusão de dependência)."));
            }
            continue;
        }
        if l.starts_with('-') {
            continue;
        }
        if l.contains("://") || l.starts_with("git+") {
            out.push(Finding::new(Level::Low, "deps.fonte", "Dependência Python instalada direto de URL").detail(format!("{file}\n{l}")).fix("Fixe por commit ou hash."));
            continue;
        }
        let spec = l.split(';').next().unwrap_or("").trim();
        let end = spec.find(|c: char| "=<>!~ [".contains(c)).unwrap_or(spec.len());
        let name = &spec[..end];
        let version = spec.split_once("==").map(|(_, v)| v.trim().split([' ', ',']).next().unwrap_or("")).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if feed.is_malicious("pypi", name, version) {
            out.push(malicious("pypi", name, version, file));
        }
        if version.is_empty() {
            unpinned.push(name.to_string());
        }
    }
    if !unpinned.is_empty() {
        let n = unpinned.len();
        unpinned.truncate(30);
        out.push(Finding::new(Level::Low, "deps.sem-versao", format!("{n} dependência(s) Python sem versão fixa")).detail(format!("{file}\n{}", unpinned.join(", "))).fix("Fixe com '==' (ou use lockfile com hashes): sem isso, a próxima instalação pode trazer uma versão comprometida."));
    }
    out
}

/// Procura arquivos de dependências em `dir` (até 4 níveis; pula
/// node_modules, target, .git, venv) e audita cada um.
pub fn audit_dir(dir: &Path, feed: &Feed) -> (Vec<Finding>, usize) {
    let mut out = Vec::new();
    let mut files = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().to_string();
            if ft.is_dir() {
                if depth < 4 && !matches!(name.as_str(), "node_modules" | "target" | ".git" | "venv" | ".venv" | "__pycache__") {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let kind = match name.as_str() {
                "Cargo.lock" => 0,
                "package-lock.json" => 1,
                n if n.starts_with("requirements") && n.ends_with(".txt") => 2,
                _ => continue,
            };
            let Ok(md) = e.metadata() else { continue };
            if md.len() > 64 * 1024 * 1024 {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            files += 1;
            let label = p.display().to_string();
            out.extend(match kind {
                0 => audit_cargo_lock(&text, feed, &label),
                1 => audit_package_lock(&text, feed, &label),
                _ => audit_requirements(&text, feed, &label),
            });
        }
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.level));
    (out, files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed() -> Feed {
        Feed::parse("# feed de teste\nnpm pacote-ruim\npypi Pacote_Ruim 1.0.0\ncargo crate-ruim 0.1.0\n")
    }
    fn codes(v: &[Finding]) -> Vec<&'static str> {
        v.iter().map(|f| f.code).collect()
    }

    #[test]
    fn feed_casa_por_nome_e_por_versao() {
        let f = feed();
        assert_eq!(f.len(), 3);
        assert!(f.is_malicious("npm", "Pacote-Ruim", "9.9.9"));
        assert!(f.is_malicious("pypi", "pacote.ruim", "1.0.0"));
        assert!(!f.is_malicious("pypi", "pacote-ruim", "2.0.0"));
        assert!(!f.is_malicious("cargo", "pacote-ruim", "1.0.0"));
    }

    #[test]
    fn cargo_lock() {
        let lock = "version = 4\n\n[[package]]\nname = \"bom\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"crate-ruim\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"de-git\"\nversion = \"0.2.0\"\nsource = \"git+https://example.com/x#abc\"\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n";
        assert_eq!(codes(&audit_cargo_lock(lock, &feed(), "Cargo.lock")), vec!["deps.malicioso", "deps.fonte"]);
        assert!(audit_cargo_lock("", &feed(), "x").is_empty());
    }

    #[test]
    fn package_lock() {
        let j = r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/ok":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz"},"node_modules/a/node_modules/pacote-ruim":{"version":"2.0.0","resolved":"https://registry.npmjs.org/x.tgz"},"node_modules/@esc/de-fora":{"version":"1.0.0","resolved":"https://evil.example/x.tgz","hasInstallScript":true}}}"#;
        let mut c = codes(&audit_package_lock(j, &feed(), "package-lock.json"));
        c.sort();
        assert_eq!(c, vec!["deps.fonte", "deps.malicioso", "deps.script"]);
        assert_eq!(codes(&audit_package_lock("{nao e json", &feed(), "x")), vec!["deps.ilegivel"]);
        assert!(audit_package_lock("{}", &feed(), "x").is_empty());
    }

    #[test]
    fn requirements() {
        let r = "# comentario\nrequests==2.32.0\nPacote.Ruim==1.0.0 ; python_version > '3.8'\nflask>=2\nnumpy\n--extra-index-url https://interno.example/simple\n-r outro.txt\ngit+https://example.com/x.git\n";
        let f = audit_requirements(r, &feed(), "requirements.txt");
        let mut c = codes(&f);
        c.sort();
        assert_eq!(c, vec!["deps.fonte", "deps.fonte", "deps.malicioso", "deps.sem-versao"]);
        let sem = f.iter().find(|x| x.code == "deps.sem-versao").unwrap();
        assert!(sem.title.starts_with("2 ") && sem.detail.contains("flask, numpy"));
        assert!(audit_requirements("--index-url https://pypi.org/simple\nx==1\n", &feed(), "r").is_empty());
    }

    #[test]
    fn varre_pasta_e_pula_node_modules() {
        let d = std::env::temp_dir().join(format!("mb-deps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("app/node_modules/x")).unwrap();
        std::fs::write(d.join("app/requirements-dev.txt"), "pacote-ruim==1.0.0\n").unwrap();
        std::fs::write(d.join("app/node_modules/x/requirements.txt"), "pacote-ruim==1.0.0\n").unwrap();
        let (f, files) = audit_dir(&d, &feed());
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(files, 1);
        assert_eq!(codes(&f), vec!["deps.malicioso"]);
    }
}
