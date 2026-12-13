//! Leitura mínima de executáveis PE: só o necessário para o Authentihash.
//!
//! O Authentihash é o hash que a assinatura digital cobre. Ele ignora o
//! checksum, a entrada da tabela de certificados e os próprios certificados.
//! Por que importa: um atacante pode acrescentar bytes a um driver assinado
//! (mudando o SHA-256 do arquivo) sem quebrar a assinatura. O Authentihash
//! continua igual, então a lista de bloqueio continua pegando.
//!
//! Entrada hostil: todo acesso é com checagem de limites; nada aqui entra em
//! pânico com arquivo malformado.

use crate::hash::Sha256Sum;
use sha2::{Digest, Sha256};

fn u16le(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Deslocamento do cabeçalho opcional, se `d` for um PE válido.
fn optional_header(d: &[u8]) -> Option<usize> {
    if d.get(..2)? != b"MZ" {
        return None;
    }
    let e = u32le(d, 0x3c)? as usize;
    if d.get(e..e.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    e.checked_add(24)
}

pub fn is_pe(d: &[u8]) -> bool {
    optional_header(d).is_some()
}

/// Authentihash SHA-256. `None` se não for PE ou se o cabeçalho for inválido.
pub fn authentihash_sha256(d: &[u8]) -> Option<Sha256Sum> {
    let opt = optional_header(d)?;
    let dirs = match u16le(d, opt)? {
        0x10b => opt.checked_add(96)?,  // PE32
        0x20b => opt.checked_add(112)?, // PE32+
        _ => return None,
    };
    let num_dirs = u32le(d, dirs.checked_sub(4)?)?;
    let checksum = opt.checked_add(64)?;
    let after_checksum = checksum.checked_add(4)?;

    let mut h = Sha256::new();
    h.update(d.get(..checksum)?);

    if num_dirs <= 4 {
        // Sem entrada de certificados: tudo depois do checksum.
        h.update(d.get(after_checksum..)?);
        return Some(h.finalize().into());
    }

    let certdir = dirs.checked_add(4 * 8)?;
    let after_certdir = certdir.checked_add(8)?;
    let cert_off = u32le(d, certdir)? as usize;
    let cert_size = u32le(d, certdir + 4)? as usize;

    h.update(d.get(after_checksum..certdir)?);

    // Fim da área coberta: início da tabela de certificados, se houver.
    let end = if cert_off != 0 && cert_size != 0 {
        if cert_off < after_certdir || cert_off > d.len() {
            return None;
        }
        cert_off
    } else {
        d.len()
    };
    h.update(d.get(after_certdir..end)?);
    Some(h.finalize().into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hash::{hex, sha256_bytes};

    /// PE32+ sintético e mínimo, com `tail` depois dos cabeçalhos.
    /// `cert` vai no fim como tabela de certificados.
    pub(crate) fn pe_falso(tail: &[u8], cert: &[u8], checksum: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x40];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3c] = 0x40;
        d.extend_from_slice(b"PE\0\0");
        d.extend_from_slice(&[0u8; 20]); // COFF
        let opt = d.len();
        d.extend_from_slice(&[0u8; 112]);
        d[opt] = 0x0b;
        d[opt + 1] = 0x02;
        d[opt + 64..opt + 68].copy_from_slice(&checksum.to_le_bytes());
        d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dirs = d.len();
        d.extend_from_slice(&[0u8; 16 * 8]);
        d.extend_from_slice(tail);
        if !cert.is_empty() {
            let off = d.len() as u32;
            d[dirs + 32..dirs + 36].copy_from_slice(&off.to_le_bytes());
            d[dirs + 36..dirs + 40].copy_from_slice(&(cert.len() as u32).to_le_bytes());
            d.extend_from_slice(cert);
        }
        d
    }

    #[test]
    fn nao_pe_retorna_none() {
        assert_eq!(authentihash_sha256(b""), None);
        assert_eq!(authentihash_sha256(b"MZ"), None);
        assert_eq!(authentihash_sha256(&[0u8; 4096]), None);
        assert!(!is_pe(b"\x7fELF"));
    }

    #[test]
    fn ignora_checksum_e_certificado() {
        let a = pe_falso(b"codigo do driver", b"", 0);
        let b = pe_falso(b"codigo do driver", b"CERTIFICADO-1", 0x1234);
        let c = pe_falso(b"codigo do driver", b"OUTRO-CERTIFICADO-MAIOR", 0xffff);
        let ha = authentihash_sha256(&a).unwrap();
        // Mesmo código, assinatura/checksum diferentes: mesmo Authentihash...
        assert_eq!(ha, authentihash_sha256(&b).unwrap());
        assert_eq!(ha, authentihash_sha256(&c).unwrap());
        // ...mas SHA-256 do arquivo diferente (é isso que o atacante explora).
        assert_ne!(sha256_bytes(&a), sha256_bytes(&b));
    }

    #[test]
    fn mudar_o_codigo_muda_o_hash() {
        let a = pe_falso(b"codigo A", b"CERT", 0);
        let b = pe_falso(b"codigo B", b"CERT", 0);
        assert_ne!(authentihash_sha256(&a), authentihash_sha256(&b));
    }

    #[test]
    fn cabecalho_truncado_ou_mentiroso_nao_quebra() {
        let full = pe_falso(b"abc", b"CERT", 0);
        for n in 0..full.len() {
            let _ = authentihash_sha256(&full[..n]); // não pode entrar em pânico
        }
        // e_lfanew apontando para fora do arquivo.
        let mut bad = full.clone();
        bad[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        assert_eq!(authentihash_sha256(&bad), None);
        // Tabela de certificados apontando para fora.
        let mut bad = pe_falso(b"abc", b"", 0);
        let dirs = 0x40 + 4 + 20 + 112;
        bad[dirs + 32..dirs + 36].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
        bad[dirs + 36..dirs + 40].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(authentihash_sha256(&bad), None);
        let _ = hex(&[0]);
    }
}
