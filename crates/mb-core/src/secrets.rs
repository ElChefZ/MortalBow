//! Guarda de segredos: acha credenciais guardadas em texto puro nos lugares
//! que os ladrões de senha (infostealers) vasculham primeiro.
//!
//! Nunca mostra o segredo: os achados só citam o caminho do arquivo.

use crate::report::{Finding, Level};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    NotKey,
    Encrypted,
    Plain,
}

fn b64_decode(s: &str, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

/// Diz se o texto é uma chave privada e se está protegida por senha.
pub fn classify_private_key(data: &[u8]) -> KeyState {
    let text = String::from_utf8_lossy(&data[..data.len().min(16 * 1024)]);
    let Some(i) = text.find("-----BEGIN ") else { return KeyState::NotKey };
    let rest = &text[i + 11..];
    let Some(j) = rest.find("-----") else { return KeyState::NotKey };
    let label = &rest[..j];
    if !label.ends_with("PRIVATE KEY") {
        return KeyState::NotKey;
    }
    let body = &rest[j + 5..];
    if label == "OPENSSH PRIVATE KEY" {
        // Formato: "openssh-key-v1\0" + string(cifra) ... cifra "none" = sem senha.
        let raw = b64_decode(body.split("-----END").next().unwrap_or(""), 64);
        let magic = b"openssh-key-v1\0";
        if raw.len() < magic.len() + 8 || &raw[..magic.len()] != magic {
            return KeyState::Encrypted; // não deu para ler: não acusa
        }
        let n = u32::from_be_bytes([raw[15], raw[16], raw[17], raw[18]]) as usize;
        return match raw.get(19..19 + n) {
            Some(b"none") => KeyState::Plain,
            _ => KeyState::Encrypted,
        };
    }
    if label == "ENCRYPTED PRIVATE KEY" || body.contains("Proc-Type: 4,ENCRYPTED") {
        KeyState::Encrypted
    } else {
        KeyState::Plain
    }
}

fn read_head(p: &Path, max: usize) -> Option<Vec<u8>> {
    let f = std::fs::File::open(p).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut v = Vec::new();
    f.take(max as u64).read_to_end(&mut v).ok()?;
    Some(v)
}

fn contains_ci(hay: &[u8], needle: &str) -> bool {
    String::from_utf8_lossy(hay).to_ascii_lowercase().contains(needle)
}

/// Vasculha a pasta do usuário. Só olha lugares conhecidos; não varre o disco.
pub fn scan_home(home: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |level: Level, code: &'static str, title: &str, path: &Path, fix: &str| {
        out.push(Finding::new(level, code, title).detail(path.display().to_string()).fix(fix));
    };

    if let Ok(rd) = std::fs::read_dir(home.join(".ssh")) {
        let mut files: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        files.sort();
        for p in files.into_iter().take(200) {
            if let Some(h) = read_head(&p, 16 * 1024) {
                if classify_private_key(&h) == KeyState::Plain {
                    add(Level::High, "segredo.ssh", "Chave SSH privada sem senha", &p, "Proteja com senha: ssh-keygen -p -f <arquivo>. Qualquer programa rodando como você consegue copiar esta chave.");
                }
            }
        }
    }
    let checks: [(&str, &str, &'static str, &str, &str); 7] = [
        (".aws/credentials", "aws_secret_access_key", "segredo.aws", "Credencial da AWS em texto puro", "Use 'aws sso login' ou um cofre de credenciais em vez de chave fixa no arquivo."),
        (".git-credentials", "://", "segredo.git", "Senha/token do Git em texto puro", "Troque para o Git Credential Manager: git config --global credential.helper manager."),
        (".npmrc", "_authtoken", "segredo.npm", "Token do npm em texto puro", "Revogue o token no npmjs.com e use 'npm login' só quando for publicar."),
        (".pypirc", "password", "segredo.pypi", "Senha/token do PyPI em texto puro", "Use token com escopo de um projeto só, ou o cofre do sistema (keyring)."),
        (".netrc", "password", "segredo.netrc", "Senhas em texto puro no .netrc", "Remova as entradas que não usa; prefira tokens com validade."),
        ("_netrc", "password", "segredo.netrc", "Senhas em texto puro no _netrc", "Remova as entradas que não usa; prefira tokens com validade."),
        (".docker/config.json", "\"auth\"", "segredo.docker", "Login do Docker guardado no arquivo de configuração", "Configure um credential helper (credsStore) para tirar o login do arquivo."),
    ];
    for (rel, needle, code, title, fix) in checks {
        let p = home.join(rel);
        if let Some(h) = read_head(&p, 256 * 1024) {
            if contains_ci(&h, needle) {
                let level = if code == "segredo.docker" { Level::Low } else { Level::Medium };
                add(level, code, title, &p, fix);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Monta os PEM em pedaços para o código-fonte não parecer conter chave.
    fn pem(label: &str, body: &str) -> Vec<u8> {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n").into_bytes()
    }

    fn b64(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for ch in data.chunks(3) {
            let n = (ch[0] as u32) << 16 | (*ch.get(1).unwrap_or(&0) as u32) << 8 | *ch.get(2).unwrap_or(&0) as u32;
            s.push(T[(n >> 18) as usize & 63] as char);
            s.push(T[(n >> 12) as usize & 63] as char);
            s.push(if ch.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            s.push(if ch.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        s
    }

    fn openssh(cipher: &str) -> Vec<u8> {
        let mut raw = b"openssh-key-v1\0".to_vec();
        raw.extend_from_slice(&(cipher.len() as u32).to_be_bytes());
        raw.extend_from_slice(cipher.as_bytes());
        raw.extend_from_slice(&[0u8; 40]);
        pem("OPENSSH PRIVATE KEY", &b64(&raw))
    }

    #[test]
    fn base64_confere() {
        assert_eq!(b64_decode(&b64(b"ola mundo!"), 100), b"ola mundo!");
        assert_eq!(b64_decode("b2xh\nIG11bmRv", 100), b"ola mundo");
    }

    #[test]
    fn classifica_chaves() {
        assert_eq!(classify_private_key(&openssh("none")), KeyState::Plain);
        assert_eq!(classify_private_key(&openssh("aes256-ctr")), KeyState::Encrypted);
        assert_eq!(classify_private_key(&pem("RSA PRIVATE KEY", "MIIabc")), KeyState::Plain);
        assert_eq!(classify_private_key(&pem("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: x\n\nabc")), KeyState::Encrypted);
        assert_eq!(classify_private_key(&pem("ENCRYPTED PRIVATE KEY", "abc")), KeyState::Encrypted);
        assert_eq!(classify_private_key(&pem("PUBLIC KEY", "abc")), KeyState::NotKey);
        assert_eq!(classify_private_key(b"ssh-ed25519 AAAA usuario@pc"), KeyState::NotKey);
        assert_eq!(classify_private_key(b""), KeyState::NotKey);
        // Corpo ilegível: não acusa.
        assert_eq!(classify_private_key(&pem("OPENSSH PRIVATE KEY", "!!!!")), KeyState::Encrypted);
    }

    #[test]
    fn vasculha_pasta_e_nao_vaza_o_segredo() {
        let d = std::env::temp_dir().join(format!("mb-seg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(".ssh")).unwrap();
        std::fs::create_dir_all(d.join(".aws")).unwrap();
        std::fs::write(d.join(".ssh/id_ed25519"), openssh("none")).unwrap();
        std::fs::write(d.join(".ssh/id_protegida"), openssh("aes256-ctr")).unwrap();
        std::fs::write(d.join(".ssh/id_ed25519.pub"), b"ssh-ed25519 AAAA x").unwrap();
        std::fs::write(d.join(".aws/credentials"), b"[default]\naws_secret_access_key = SEGREDO-DE-TESTE\n").unwrap();
        std::fs::write(d.join(".npmrc"), b"registry=https://registry.npmjs.org/\n").unwrap();
        let f = scan_home(&d);
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(f.iter().map(|x| x.code).collect::<Vec<_>>(), vec!["segredo.ssh", "segredo.aws"]);
        assert!(f.iter().all(|x| !x.detail.contains("SEGREDO-DE-TESTE") && !x.title.contains("SEGREDO")));
    }
}
