//! SHA-256 de arquivos e de memória.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub type Sha256Sum = [u8; 32];

pub fn sha256_bytes(data: &[u8]) -> Sha256Sum {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// SHA-256 em fluxo: não carrega o arquivo na memória.
pub fn sha256_file(path: &Path) -> io::Result<Sha256Sum> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

pub fn hex(sum: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(sum.len() * 2);
    for b in sum {
        s.push(T[(b >> 4) as usize] as char);
        s.push(T[(b & 15) as usize] as char);
    }
    s
}

/// Converte 64 dígitos hexadecimais em 32 bytes. Aceita maiúsculas.
pub fn parse_hex32(s: &str) -> Option<Sha256Sum> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (b[2 * i] as char).to_digit(16)?;
        let lo = (b[2 * i + 1] as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vetor_conhecido() {
        // SHA-256("abc"), vetor do NIST.
        assert_eq!(
            hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_ida_e_volta() {
        let h = sha256_bytes(b"x");
        assert_eq!(parse_hex32(&hex(&h)), Some(h));
        assert_eq!(parse_hex32(&hex(&h).to_uppercase()), Some(h));
        assert_eq!(parse_hex32("zz"), None);
        assert_eq!(parse_hex32(&"g".repeat(64)), None);
    }

    #[test]
    fn arquivo_igual_memoria() {
        let p = std::env::temp_dir().join(format!("mb-hash-{}", std::process::id()));
        let data = vec![7u8; 200_000];
        std::fs::write(&p, &data).unwrap();
        let a = sha256_file(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        assert_eq!(a, sha256_bytes(&data));
    }
}
