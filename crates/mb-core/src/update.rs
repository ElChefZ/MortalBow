//! Listas assinadas (drivers, malware, zonas, regras).
//!
//! Um pacote é um arquivo de texto:
//! ```text
//! MortalBow-Lista: drivers
//! Versao: 12
//!
//! <conteúdo>
//! ```
//! mais um arquivo `.sig` com a assinatura Ed25519 (hex) do pacote inteiro.
//! Só entra se a assinatura confere com a chave pública embutida E a versão é
//! maior que a instalada (impede reinstalar lista antiga com falha conhecida).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Drivers,
    Malware,
    Zone(String),
    Yara(String),
}

impl Kind {
    fn parse(s: &str) -> Option<Kind> {
        let name_ok = |n: &str| !n.is_empty() && n.len() <= 40 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        match s.trim() {
            "drivers" => Some(Kind::Drivers),
            "malware" => Some(Kind::Malware),
            x => {
                let (k, n) = x.split_once(':')?;
                if !name_ok(n) {
                    return None; // o nome vira nome de arquivo
                }
                match k {
                    "zona" => Some(Kind::Zone(n.to_string())),
                    "yara" => Some(Kind::Yara(n.to_string())),
                    _ => None,
                }
            }
        }
    }

    /// Caminho relativo onde a lista é instalada (dentro da pasta de dados).
    pub fn file_name(&self) -> String {
        match self {
            Kind::Drivers => "listas/drivers.tsv".into(),
            Kind::Malware => "listas/malware.tsv".into(),
            Kind::Zone(n) => format!("zonas-disponiveis/{n}.txt"),
            Kind::Yara(n) => format!("regras/{n}.yar"),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Kind::Drivers => "drivers".into(),
            Kind::Malware => "malware".into(),
            Kind::Zone(n) => format!("zona:{n}"),
            Kind::Yara(n) => format!("yara:{n}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub kind: Kind,
    pub version: u64,
    pub body: String,
}

pub fn make_bundle(kind: &Kind, version: u64, body: &str) -> String {
    format!("MortalBow-Lista: {}\nVersao: {version}\n\n{body}", kind.label())
}

pub fn parse_bundle(bytes: &[u8]) -> Result<Bundle, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "pacote não é texto UTF-8")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let (head, body) = text.split_once("\n\n").or_else(|| text.split_once("\r\n\r\n")).ok_or("pacote sem cabeçalho")?;
    let mut kind = None;
    let mut version = None;
    for l in head.lines() {
        if let Some(v) = l.strip_prefix("MortalBow-Lista:") {
            kind = Kind::parse(v);
        } else if let Some(v) = l.strip_prefix("Versao:") {
            version = v.trim().parse::<u64>().ok();
        }
    }
    Ok(Bundle { kind: kind.ok_or("tipo de lista inválido")?, version: version.ok_or("versão inválida")?, body: body.to_string() })
}

fn unhex(s: &str, n: usize) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() != n * 2 {
        return None;
    }
    (0..n).map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// Confere a assinatura do pacote. `public_hex` = 64 dígitos, `sig_hex` = 128.
pub fn verify(public_hex: &str, bundle: &[u8], sig_hex: &str) -> Result<(), String> {
    let pk: [u8; 32] = unhex(public_hex, 32).and_then(|v| v.try_into().ok()).ok_or("chave pública inválida ou não configurada")?;
    let sig: [u8; 64] = unhex(sig_hex, 64).and_then(|v| v.try_into().ok()).ok_or("assinatura mal formada")?;
    let key = VerifyingKey::from_bytes(&pk).map_err(|_| "chave pública inválida")?;
    key.verify_strict(bundle, &Signature::from_bytes(&sig)).map_err(|_| "assinatura não confere".to_string())
}

/// Verificação completa: assinatura, formato e versão maior que a instalada.
pub fn accept(public_hex: &str, bundle: &[u8], sig_hex: &str, installed: impl Fn(&Kind) -> u64) -> Result<Bundle, String> {
    verify(public_hex, bundle, sig_hex)?;
    let b = parse_bundle(bundle)?;
    let have = installed(&b.kind);
    if b.version <= have {
        return Err(format!("versão {} não é mais nova que a instalada ({have})", b.version));
    }
    Ok(b)
}

/// Gera um par de chaves: (privada hex, pública hex).
pub fn keygen() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    let sk = SigningKey::from_bytes(&seed);
    Ok((crate::hash::hex(&seed), crate::hash::hex(&sk.verifying_key().to_bytes())))
}

pub fn sign(secret_hex: &str, bundle: &[u8]) -> Result<String, String> {
    let seed: [u8; 32] = unhex(secret_hex, 32).and_then(|v| v.try_into().ok()).ok_or("chave privada inválida")?;
    Ok(crate::hash::hex(&SigningKey::from_bytes(&seed).sign(bundle).to_bytes()))
}

/// `versoes.txt`: uma linha `tipo versão` por lista instalada.
pub fn versions_get(text: &str, kind: &Kind) -> u64 {
    let label = kind.label();
    text.lines().filter_map(|l| l.split_once(' ')).filter(|(k, _)| *k == label).filter_map(|(_, v)| v.trim().parse().ok()).max().unwrap_or(0)
}

pub fn versions_set(text: &str, kind: &Kind, version: u64) -> String {
    let label = kind.label();
    let mut out: String = text.lines().filter(|l| l.split_once(' ').map(|(k, _)| k != label).unwrap_or(false)).map(|l| format!("{l}\n")).collect();
    out.push_str(&format!("{label} {version}\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assina_verifica_e_recusa_adulterado() {
        let (sk, pk) = keygen().unwrap();
        let b = make_bundle(&Kind::Zone("teste-1".into()), 3, "1.2.3.4\n");
        let sig = sign(&sk, b.as_bytes()).unwrap();
        assert!(verify(&pk, b.as_bytes(), &sig).is_ok());
        assert!(verify(&pk, b.replace("1.2.3.4", "1.2.3.5").as_bytes(), &sig).is_err());
        let (_, outra) = keygen().unwrap();
        assert!(verify(&outra, b.as_bytes(), &sig).is_err());
        assert!(verify("", b.as_bytes(), &sig).is_err());
        assert!(verify(&pk, b.as_bytes(), "00").is_err());
    }

    #[test]
    fn recusa_versao_antiga_ou_igual() {
        let (sk, pk) = keygen().unwrap();
        let b = make_bundle(&Kind::Drivers, 5, "x");
        let sig = sign(&sk, b.as_bytes()).unwrap();
        assert_eq!(accept(&pk, b.as_bytes(), &sig, |_| 4).unwrap().version, 5);
        assert!(accept(&pk, b.as_bytes(), &sig, |_| 5).is_err());
        assert!(accept(&pk, b.as_bytes(), &sig, |_| 9).is_err());
    }

    #[test]
    fn nome_de_lista_nao_escapa_da_pasta() {
        for bad in ["zona:../x", "zona:a/b", "zona:A", "zona:", "zona:a b", "outro:x", "yara:..", ""] {
            assert!(Kind::parse(bad).is_none(), "{bad}");
        }
        assert_eq!(Kind::parse("zona:telemetria-windows").unwrap().file_name(), "zonas-disponiveis/telemetria-windows.txt");
        assert!(parse_bundle(b"MortalBow-Lista: zona:../../x\nVersao: 1\n\n").is_err());
        assert!(parse_bundle(b"sem cabecalho").is_err());
        assert!(parse_bundle(b"MortalBow-Lista: drivers\nVersao: x\n\n").is_err());
    }

    #[test]
    fn tabela_de_versoes() {
        let t = versions_set("", &Kind::Drivers, 2);
        let t = versions_set(&t, &Kind::Zone("a".into()), 7);
        let t = versions_set(&t, &Kind::Drivers, 3);
        assert_eq!(versions_get(&t, &Kind::Drivers), 3);
        assert_eq!(versions_get(&t, &Kind::Zone("a".into())), 7);
        assert_eq!(versions_get(&t, &Kind::Malware), 0);
        assert_eq!(t.lines().count(), 2);
    }
}
