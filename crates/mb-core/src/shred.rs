//! Triturador: sobrescreve o conteúdo antes de apagar.
//!
//! Limite honesto: em SSD e em sistemas de arquivos com cópia-na-escrita o
//! disco pode gravar os dados novos em outro lugar, e os antigos continuam
//! lá até serem reaproveitados. Em HD comum funciona como esperado.

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

/// Sobrescreve com dados aleatórios, zera o tamanho, troca o nome e apaga.
/// Devolve quantos bytes foram sobrescritos.
pub fn shred(path: &Path) -> std::io::Result<u64> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.to_string());
    let md = fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(bad("só arquivos comuns (não pasta nem link)"));
    }
    let len = md.len();
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut left = len;
    f.seek(SeekFrom::Start(0))?;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        getrandom::fill(&mut buf[..n]).map_err(|e| bad(&format!("sem fonte de aleatoriedade: {e}")))?;
        f.write_all(&buf[..n])?;
        left -= n as u64;
    }
    f.sync_all()?;
    f.set_len(0)?;
    f.sync_all()?;
    drop(f);
    // Nome novo: o nome original também é informação.
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| bad(&e.to_string()))?;
    let anon = path.with_file_name(crate::hash::hex(&rnd));
    let target = if fs::rename(path, &anon).is_ok() { anon } else { path.to_path_buf() };
    fs::remove_file(target)?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tritura_arquivo_e_recusa_pasta() {
        let d = std::env::temp_dir().join(format!("mb-shred-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let p = d.join("segredo.txt");
        fs::write(&p, vec![b'S'; 3_000_000]).unwrap();
        assert_eq!(shred(&p).unwrap(), 3_000_000);
        assert!(!p.exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        assert!(shred(&d).is_err());
        assert!(shred(&d.join("nao-existe")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn nao_segue_link() {
        let d = std::env::temp_dir().join(format!("mb-shred-l-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("alvo"), b"importante").unwrap();
        std::os::unix::fs::symlink(d.join("alvo"), d.join("link")).unwrap();
        assert!(shred(&d.join("link")).is_err());
        assert_eq!(fs::read(d.join("alvo")).unwrap(), b"importante");
        fs::remove_dir_all(&d).unwrap();
    }
}
