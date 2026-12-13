//! Anti-ransomware sem driver: arquivo-isca e detecção de rajada.
//!
//! * Isca: um arquivo plantado na pasta protegida, que ninguém tem motivo
//!   para tocar. Se sumir ou mudar, alguém está alterando tudo por ali.
//! * Rajada: muitos arquivos diferentes alterados em poucos segundos.
//!
//! Avisa e (se configurado) corta a rede. Não impede a criptografia: para
//! isso existe o "Acesso controlado a pastas" do Windows, que o `harden` cobra.

use crate::hash::{hex, sha256_bytes, sha256_file};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const CANARY_NAME: &str = "~mortalbow-isca-nao-apague.docx";

fn canary_bytes(dir: &Path) -> Vec<u8> {
    let mut out = b"MortalBow - arquivo-isca contra ransomware. Nao apague, nao edite.\r\n".to_vec();
    let mut block = sha256_bytes(dir.display().to_string().as_bytes());
    for _ in 0..64 {
        out.extend_from_slice(hex(&block).as_bytes());
        out.extend_from_slice(b"\r\n");
        block = sha256_bytes(&block);
    }
    out
}

/// Planta (ou confirma) a isca em `dir`. Devolve o caminho e o SHA-256.
pub fn plant(dir: &Path) -> std::io::Result<(PathBuf, String)> {
    let path = dir.join(CANARY_NAME);
    let data = canary_bytes(dir);
    if !path.exists() {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    Ok((path.clone(), hex(&sha256_file(&path)?)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryState {
    Ok,
    Missing,
    Changed,
}

pub fn check(path: &Path, sha256: &str) -> CanaryState {
    match sha256_file(path) {
        Ok(h) if hex(&h).eq_ignore_ascii_case(sha256) => CanaryState::Ok,
        Ok(_) => CanaryState::Changed,
        Err(_) => CanaryState::Missing,
    }
}

/// Registro das iscas: `sha256<TAB>caminho` por linha.
pub fn parse_registry(text: &str) -> Vec<(PathBuf, String)> {
    text.lines().filter_map(|l| l.split_once('\t')).filter(|(h, p)| h.len() == 64 && !p.is_empty()).map(|(h, p)| (PathBuf::from(p), h.to_string())).collect()
}

pub fn registry_to_text(items: &[(PathBuf, String)]) -> String {
    items.iter().map(|(p, h)| format!("{h}\t{}\n", p.display())).collect()
}

/// Conta arquivos distintos alterados dentro de uma janela de tempo.
pub struct Burst {
    window: u64,
    threshold: usize,
    seen: VecDeque<(u64, [u8; 8])>,
}

impl Burst {
    pub fn new(window_secs: u64, threshold: usize) -> Burst {
        Burst { window: window_secs, threshold, seen: VecDeque::new() }
    }

    /// Registra uma alteração. Devolve `true` quando a rajada é atingida
    /// (e zera, para não repetir o alerta a cada arquivo).
    pub fn record(&mut self, path: &Path, now: u64) -> bool {
        let mut id = [0u8; 8];
        id.copy_from_slice(&sha256_bytes(path.display().to_string().to_lowercase().as_bytes())[..8]);
        while self.seen.front().map(|(t, _)| now.saturating_sub(*t) > self.window).unwrap_or(false) {
            self.seen.pop_front();
        }
        if !self.seen.iter().any(|(_, x)| *x == id) {
            self.seen.push_back((now, id));
        }
        if self.seen.len() >= self.threshold {
            self.seen.clear();
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isca_planta_confere_e_detecta_mudanca() {
        let d = std::env::temp_dir().join(format!("mb-isca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (p, h) = plant(&d).unwrap();
        assert_eq!(check(&p, &h), CanaryState::Ok);
        // Plantar de novo não muda nada.
        assert_eq!(plant(&d).unwrap(), (p.clone(), h.clone()));
        // Ransomware criptografa o conteúdo...
        std::fs::write(&p, b"conteudo criptografado").unwrap();
        assert_eq!(check(&p, &h), CanaryState::Changed);
        // ...ou renomeia para .locked.
        std::fs::rename(&p, d.join("x.locked")).unwrap();
        assert_eq!(check(&p, &h), CanaryState::Missing);
        let reg = registry_to_text(&[(p.clone(), h.clone())]);
        assert_eq!(parse_registry(&reg), vec![(p, h)]);
        assert!(parse_registry("lixo\nabc\tx\n").is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rajada_conta_arquivos_distintos_na_janela() {
        let mut b = Burst::new(10, 5);
        // O mesmo arquivo salvo muitas vezes não é rajada.
        for t in 0..50 {
            assert!(!b.record(Path::new("C:\\docs\\a.txt"), t));
        }
        // Cinco arquivos diferentes em 3 segundos: é.
        let mut b = Burst::new(10, 5);
        let fired: Vec<bool> = (0..5).map(|i| b.record(Path::new(&format!("C:\\docs\\f{i}.txt")), 100 + i / 2)).collect();
        assert_eq!(fired, vec![false, false, false, false, true]);
        // Espalhados no tempo: não.
        let mut b = Burst::new(10, 5);
        assert!((0..20).all(|i| !b.record(Path::new(&format!("C:\\docs\\g{i}.txt")), i * 11)));
    }
}
