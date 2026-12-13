//! Base de hashes conhecidos.
//!
//! Formato de texto, uma entrada por linha:
//! `sha256<TAB>categoria<TAB>nome`
//! Prefixo `a:` no hash = Authentihash SHA-256 de PE. `#` inicia comentário.

use crate::hash::{parse_hex32, Sha256Sum};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub category: String,
    pub name: String,
}

#[derive(Debug, Default)]
pub struct HashDb {
    file: HashMap<Sha256Sum, Entry>,
    authenti: HashMap<Sha256Sum, Entry>,
}

impl HashDb {
    /// Lê o texto. Linhas inválidas não derrubam a carga: voltam em `erros`
    /// (número da linha, começando em 1).
    pub fn parse(text: &str) -> (HashDb, Vec<usize>) {
        let mut db = HashDb::default();
        let mut bad = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.splitn(3, '\t');
            let h = it.next().unwrap_or("");
            let category = it.next().unwrap_or("").trim().to_string();
            let name = it.next().unwrap_or("").trim().to_string();
            let (is_auth, hx) = match h.strip_prefix("a:") {
                Some(r) => (true, r),
                None => (false, h),
            };
            match parse_hex32(hx.trim()) {
                Some(sum) => {
                    let e = Entry { category, name };
                    if is_auth {
                        db.authenti.entry(sum).or_insert(e);
                    } else {
                        db.file.entry(sum).or_insert(e);
                    }
                }
                None => bad.push(i + 1),
            }
        }
        (db, bad)
    }

    pub fn by_file_hash(&self, sum: &Sha256Sum) -> Option<&Entry> {
        self.file.get(sum)
    }

    pub fn by_authentihash(&self, sum: &Sha256Sum) -> Option<&Entry> {
        self.authenti.get(sum)
    }

    pub fn len(&self) -> usize {
        self.file.len() + self.authenti.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Base de drivers vulneráveis/maliciosos embutida (LOLDrivers, Apache-2.0).
pub fn builtin_drivers() -> HashDb {
    HashDb::parse(include_str!("../data/loldrivers.tsv")).0
}

/// Base de malware embutida (por enquanto: arquivo de teste EICAR).
pub fn builtin_malware() -> HashDb {
    HashDb::parse(include_str!("../data/malware.tsv")).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{parse_hex32, sha256_bytes};

    #[test]
    fn le_os_dois_tipos_e_reporta_linha_ruim() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        let txt = format!("# comentario\n\n{a}\tvulnerable\tx.sys\na:{b}\tmalicious\ty.sys\nlixo\tz\tz\n");
        let (db, bad) = HashDb::parse(&txt);
        assert_eq!(bad, vec![5]);
        assert_eq!(db.len(), 2);
        assert_eq!(db.by_file_hash(&parse_hex32(&a).unwrap()).unwrap().name, "x.sys");
        assert!(db.by_authentihash(&parse_hex32(&a).unwrap()).is_none());
        assert_eq!(db.by_authentihash(&parse_hex32(&b).unwrap()).unwrap().category, "malicious");
    }

    #[test]
    fn base_embutida_carrega_sem_erros() {
        let (db, bad) = HashDb::parse(include_str!("../data/loldrivers.tsv"));
        assert!(bad.is_empty(), "linhas ruins: {bad:?}");
        assert!(db.len() > 3000);
        // Driver usado pelo Blackout (GMER).
        let h = parse_hex32("18c909a2b8c5e16821d6ef908f56881aa0ecceeaccb5fa1e54995935fcfd12f7").unwrap();
        assert_eq!(db.by_file_hash(&h).unwrap().category, "malicious");
    }

    #[test]
    fn eicar_esta_na_base() {
        // Montado em pedaços para o código-fonte não disparar antivírus.
        let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        assert!(builtin_malware().by_file_hash(&sha256_bytes(eicar.as_bytes())).is_some());
    }
}
