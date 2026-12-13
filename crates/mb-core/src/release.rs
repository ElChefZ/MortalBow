//! Aviso de versão nova (opcional, desligado por padrão).
//!
//! Só a interface usa, sem privilégio: pergunta ao GitHub qual é a última
//! release e, se for mais nova, mostra um aviso com o link da página. Nada é
//! baixado nem instalado sozinho. Este módulo só valida e interpreta; a
//! conexão fica em `mb_win::net`.

/// Repositório no GitHub ("dono/nome"). Vazio = a opção nem aparece.
pub const REPO: &str = "ElChefZ/MortalBow";

/// Versão deste programa.
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// Intervalo mínimo entre duas consultas.
pub const INTERVAL_SECS: u64 = 24 * 3600;

/// Maior resposta aceita (a da API tem poucos KB).
pub const MAX_BODY: usize = 512 * 1024;

pub const API_HOST: &str = "api.github.com";

/// "dono/nome" só com letras, números, `-`, `_` e `.`.
pub fn valid_repo(repo: &str) -> bool {
    let ok = |s: &str| !s.is_empty() && s.len() <= 100 && !s.starts_with('.') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    matches!(repo.split_once('/'), Some((o, n)) if ok(o) && ok(n))
}

/// Caminho da API para a última release.
pub fn api_path(repo: &str) -> Option<String> {
    valid_repo(repo).then(|| format!("/repos/{repo}/releases/latest"))
}

/// "v1.2.3" ou "1.2.3" → (1, 2, 3).
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let mut it = s.split('.');
    let mut num = || -> Option<u64> {
        let p = it.next()?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let v = (num()?, num()?, num()?);
    it.next().is_none().then_some(v)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latest {
    /// Versão sem o "v", como "0.2.0".
    pub version: String,
    /// Página da release no GitHub (já conferida).
    pub url: String,
}

impl Latest {
    pub fn is_newer_than(&self, current: &str) -> bool {
        match (parse_version(&self.version), parse_version(current)) {
            (Some(a), Some(b)) => a > b,
            _ => false,
        }
    }
}

/// O link só pode ser uma página de release deste repositório, sem nada que
/// o Windows possa interpretar como outra coisa.
pub fn valid_release_url(url: &str, repo: &str) -> bool {
    let prefix = format!("https://github.com/{repo}/releases/");
    match url.strip_prefix(&prefix) {
        Some(rest) => url.len() <= 300 && !rest.is_empty() && !rest.contains("..") && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)),
        None => false,
    }
}

/// Interpreta a resposta da API. Rascunho, pré-versão, versão estranha ou
/// link de outro lugar: recusado.
pub fn parse_latest(body: &[u8], repo: &str) -> Result<Latest, String> {
    if body.len() > MAX_BODY {
        return Err("resposta grande demais".into());
    }
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "resposta inválida".to_string())?;
    if v.get("draft").and_then(|d| d.as_bool()) == Some(true) || v.get("prerelease").and_then(|d| d.as_bool()) == Some(true) {
        return Err("não é uma versão final".into());
    }
    let tag = v.get("tag_name").and_then(|t| t.as_str()).ok_or("sem tag_name")?;
    let (a, b, c) = parse_version(tag).ok_or("versão com formato estranho")?;
    let url = v.get("html_url").and_then(|t| t.as_str()).ok_or("sem html_url")?;
    if !valid_release_url(url, repo) {
        return Err("link fora do repositório".into());
    }
    Ok(Latest { version: format!("{a}.{b}.{c}"), url: url.to_string() })
}

/// Hora de consultar de novo?
pub fn due(last_check: Option<u64>, now: u64) -> bool {
    match last_check {
        Some(t) if t <= now => now - t >= INTERVAL_SECS,
        // Relógio voltou no tempo: consulta.
        Some(_) => true,
        None => true,
    }
}

/// Estado guardado na pasta do usuário: última consulta e o que achou.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub last_check: Option<u64>,
    pub latest: Option<Latest>,
}

impl State {
    pub fn parse(text: &str, repo: &str) -> State {
        let mut s = State::default();
        let (mut ver, mut url) = (None, None);
        for line in text.lines().take(8) {
            match line.split_once('=') {
                Some(("consulta", v)) => s.last_check = v.trim().parse().ok(),
                Some(("versao", v)) => ver = parse_version(v).map(|(a, b, c)| format!("{a}.{b}.{c}")),
                Some(("url", v)) if valid_release_url(v.trim(), repo) => url = Some(v.trim().to_string()),
                _ => {}
            }
        }
        if let (Some(version), Some(url)) = (ver, url) {
            s.latest = Some(Latest { version, url });
        }
        s
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("consulta={}\n", self.last_check.unwrap_or(0));
        if let Some(l) = &self.latest {
            out.push_str(&format!("versao={}\nurl={}\n", l.version, l.url));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = "dono/MortalBow";

    #[test]
    fn repositorio_valido() {
        assert!(valid_repo("ElChefZ/MortalBow"));
        assert!(valid_repo("a-b/c.d_e"));
        for bad in ["", "x", "/x", "x/", "a/b/c", "a/../b", "a/.git", "a b/c", "a/b?x", "a/b#", "a%2f/b"] {
            assert!(!valid_repo(bad), "{bad}");
        }
        assert_eq!(api_path(R).as_deref(), Some("/repos/dono/MortalBow/releases/latest"));
        assert_eq!(api_path("a/b/../c"), None);
    }

    #[test]
    fn versoes() {
        assert_eq!(parse_version("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_version("1.10.3"), Some((1, 10, 3)));
        for bad in ["", "v", "1.2", "1.2.3.4", "1.2.x", "1.2.3-beta", "+1.2.3", "1..3", "9999999999.0.0"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        let l = |v: &str| Latest { version: v.into(), url: String::new() };
        assert!(l("0.2.0").is_newer_than("0.1.0"));
        assert!(l("0.10.0").is_newer_than("0.9.9"));
        assert!(!l("0.1.0").is_newer_than("0.1.0"));
        assert!(!l("0.0.9").is_newer_than("0.1.0"));
        assert!(!l("lixo").is_newer_than("0.1.0"));
    }

    #[test]
    fn le_a_resposta_da_api_e_recusa_o_que_nao_presta() {
        let ok = br#"{"tag_name":"v0.2.0","html_url":"https://github.com/dono/MortalBow/releases/tag/v0.2.0","draft":false,"prerelease":false,"body":"..."}"#;
        assert_eq!(parse_latest(ok, R).unwrap(), Latest { version: "0.2.0".into(), url: "https://github.com/dono/MortalBow/releases/tag/v0.2.0".into() });
        let bad: [&[u8]; 8] = [
            br#"{"tag_name":"v0.2.0","html_url":"https://evil.example/releases/tag/v0.2.0"}"#,
            br#"{"tag_name":"v0.2.0","html_url":"https://github.com/outro/MortalBow/releases/tag/v0.2.0"}"#,
            br#"{"tag_name":"v0.2.0","html_url":"https://github.com/dono/MortalBow/releases/tag/v0.2.0\" calc"}"#,
            br#"{"tag_name":"v0.2.0","html_url":"http://github.com/dono/MortalBow/releases/tag/v0.2.0"}"#,
            br#"{"tag_name":"v0.2.0-rc1","html_url":"https://github.com/dono/MortalBow/releases/tag/x"}"#,
            br#"{"tag_name":"v0.2.0","html_url":"https://github.com/dono/MortalBow/releases/tag/v0.2.0","prerelease":true}"#,
            br#"{"tag_name":"v0.2.0"}"#,
            b"<html>erro</html>",
        ];
        for b in bad {
            assert!(parse_latest(b, R).is_err(), "{}", String::from_utf8_lossy(b));
        }
        assert!(parse_latest(&vec![b' '; MAX_BODY + 1], R).is_err());
    }

    #[test]
    fn consulta_uma_vez_por_dia() {
        assert!(due(None, 100));
        assert!(!due(Some(1000), 1000 + INTERVAL_SECS - 1));
        assert!(due(Some(1000), 1000 + INTERVAL_SECS));
        assert!(due(Some(5000), 1000));
    }

    #[test]
    fn estado_vai_e_volta_e_ignora_link_adulterado() {
        let s = State { last_check: Some(42), latest: Some(Latest { version: "0.2.0".into(), url: "https://github.com/dono/MortalBow/releases/tag/v0.2.0".into() }) };
        assert_eq!(State::parse(&s.to_text(), R), s);
        let t = "consulta=42\nversao=0.2.0\nurl=https://evil.example/x\n";
        assert_eq!(State::parse(t, R), State { last_check: Some(42), latest: None });
        assert_eq!(State::parse("", R), State::default());
    }
}
