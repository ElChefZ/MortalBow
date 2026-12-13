//! Idiomas. O texto de origem do programa é o português; os outros idiomas
//! vêm de catálogos embutidos (`i18n/<idioma>.tsv`: origem, TAB, tradução).
//!
//! A tradução acontece na hora de mostrar, sobre o texto já pronto. Isso
//! cobre o que foi gravado antes em português (histórico de alertas) e o que
//! vem de outro programa do MortalBow. Texto com valores no meio ("3 itens")
//! casa com a entrada do catálogo que tem `{}` no lugar dos valores.
//!
//! Sem entrada no catálogo, o texto sai como veio.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Pt,
    Es,
    Fr,
    De,
}

pub const LANGS: [Lang; 5] = [Lang::En, Lang::Pt, Lang::Es, Lang::Fr, Lang::De];

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Pt => "pt",
            Lang::Es => "es",
            Lang::Fr => "fr",
            Lang::De => "de",
        }
    }

    /// Nome do idioma, escrito no próprio idioma.
    pub fn name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Pt => "Português",
            Lang::Es => "Español",
            Lang::Fr => "Français",
            Lang::De => "Deutsch",
        }
    }

    pub fn from_code(code: &str) -> Option<Lang> {
        LANGS.into_iter().find(|l| l.code() == code.trim())
    }

    /// Idioma para um nome de localidade do sistema ("pt-BR", "de_DE.UTF-8").
    /// O que o MortalBow não tem cai no inglês.
    pub fn from_locale(locale: &str) -> Lang {
        let two: String = locale.trim().chars().take(2).collect::<String>().to_lowercase();
        Lang::from_code(&two).unwrap_or(Lang::En)
    }

    fn index(self) -> usize {
        LANGS.iter().position(|l| *l == self).unwrap_or(0)
    }
}

static LANG: AtomicU8 = AtomicU8::new(0); // inglês

pub fn lang() -> Lang {
    LANGS[(LANG.load(Ordering::Relaxed) as usize).min(LANGS.len() - 1)]
}

pub fn set_lang(l: Lang) {
    LANG.store(l.index() as u8, Ordering::Relaxed);
}

struct Pattern {
    /// Pedaços fixos da origem, entre os valores. `parts.len() - 1` valores.
    parts: Vec<String>,
    to: String,
}

struct Catalog {
    exact: HashMap<String, String>,
    patterns: Vec<Pattern>,
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(o) => out.push(o),
            None => {}
        }
    }
    out
}

fn parse(text: &str) -> Catalog {
    let mut c = Catalog { exact: HashMap::new(), patterns: Vec::new() };
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let Some((from, to)) = line.split_once('\t') else { continue };
        let (from, to) = (unescape(from), unescape(to));
        if from.is_empty() || to.is_empty() {
            continue;
        }
        if from.contains("{}") {
            let parts: Vec<String> = from.split("{}").map(String::from).collect();
            // Só valores, sem texto fixo: casaria com qualquer coisa.
            if parts.iter().map(|p| p.trim().chars().count()).sum::<usize>() >= 2 {
                c.patterns.push(Pattern { parts, to });
            }
        } else {
            c.exact.insert(from, to);
        }
    }
    // O mais específico primeiro (mais texto fixo).
    c.patterns.sort_by_key(|p| std::cmp::Reverse(p.parts.iter().map(|x| x.len()).sum::<usize>()));
    c
}

fn catalog(l: Lang) -> Option<&'static Catalog> {
    static ALL: OnceLock<[Catalog; 4]> = OnceLock::new();
    let all = ALL.get_or_init(|| [parse(include_str!("../i18n/en.tsv")), parse(include_str!("../i18n/es.tsv")), parse(include_str!("../i18n/fr.tsv")), parse(include_str!("../i18n/de.tsv"))]);
    match l {
        Lang::Pt => None,
        Lang::En => Some(&all[0]),
        Lang::Es => Some(&all[1]),
        Lang::Fr => Some(&all[2]),
        Lang::De => Some(&all[3]),
    }
}

/// Casa `text` com os pedaços fixos e devolve os valores do meio.
fn capture<'a>(parts: &[String], text: &'a str) -> Option<Vec<&'a str>> {
    let (first, last) = (parts.first()?, parts.last()?);
    if parts.len() < 2 || text.len() < first.len() + last.len() || !text.starts_with(first.as_str()) || !text.ends_with(last.as_str()) {
        return None;
    }
    let end = text.len() - last.len();
    let mut pos = first.len();
    let mut out = Vec::with_capacity(parts.len() - 1);
    for mid in &parts[1..parts.len() - 1] {
        let i = text.get(pos..end)?.find(mid.as_str())? + pos;
        out.push(&text[pos..i]);
        pos = i + mid.len();
    }
    out.push(text.get(pos..end)?);
    // O primeiro valor não pode ser vazio: "{} itens" não casa com " itens".
    // Os seguintes podem ("modo {}{}" casa com "modo livre").
    out.first().is_some_and(|a| !a.is_empty() || !first.is_empty()).then_some(out)
}

/// Põe os valores na tradução: `{}` em ordem, ou `{0}`, `{1}` por posição.
fn fill(to: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(to.len() + 16);
    let mut next = 0;
    let mut rest = to;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('}') {
            Some(j) if after[..j].bytes().all(|b| b.is_ascii_digit()) => {
                let k = if j == 0 {
                    next += 1;
                    next - 1
                } else {
                    after[..j].parse().unwrap_or(usize::MAX)
                };
                out.push_str(args.get(k).map(String::as_str).unwrap_or(""));
                rest = &after[j + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Catálogos a consultar, em ordem: o do idioma e, depois, o inglês.
type Chain<'a> = &'a [&'a Catalog];

/// Texto exato ou com valores, no primeiro catálogo da cadeia que o tiver.
fn one(cats: Chain, text: &str, depth: u8) -> Option<String> {
    for c in cats {
        if let Some(t) = c.exact.get(text) {
            return Some(t.clone());
        }
    }
    if depth >= 3 || text.len() > 4000 {
        return None;
    }
    // "zonas ativas: " chega aqui sem o espaço do fim: tenta também com ele.
    let spaced = format!("{text} ");
    for c in cats {
        for p in &c.patterns {
            let direct = capture(&p.parts, text);
            let padded = direct.is_none();
            if let Some(args) = direct.or_else(|| capture(&p.parts, &spaced)) {
                // Um valor pode ser, ele mesmo, um texto traduzível.
                let args: Vec<String> = args.iter().map(|a| piece(cats, a, depth + 1)).collect();
                let out = fill(&p.to, &args);
                return Some(if padded { out.trim_end().to_string() } else { out });
            }
        }
    }
    None
}

/// Traduz um trecho de uma linha, guardando os espaços das pontas.
fn piece(cats: Chain, text: &str, depth: u8) -> String {
    try_piece(cats, text, depth).unwrap_or_else(|| text.to_string())
}

/// Como `piece`, mas diz quando nenhum catálogo tinha o texto (`None`). Uma
/// tradução igual à origem ("Internet") conta como encontrada.
fn try_piece(cats: Chain, text: &str, depth: u8) -> Option<String> {
    let core = text.trim();
    // Vazio, só símbolos/números, ou JSON: não é texto para traduzir.
    if core.is_empty() || core.starts_with('{') || !core.chars().any(char::is_alphabetic) {
        return None;
    }
    let lead = &text[..text.len() - text.trim_start().len()];
    let trail = &text[text.trim_end().len()..];
    let done = one(cats, core, depth).or_else(|| {
        // Marcador de linha do terminal ("> o que fazer") e junções com " · ".
        if let Some(rest) = core.strip_prefix("> ") {
            return Some(format!("> {}", piece(cats, rest, depth + 1)));
        }
        if depth < 3 && core.contains(" · ") {
            return Some(core.split(" · ").map(|x| piece(cats, x, depth + 1)).collect::<Vec<_>>().join(" · "));
        }
        // "Nome: explicação" e "valor — explicação": cada lado pode estar no catálogo.
        if depth < 3 {
            for sep in [" — ", ": "] {
                if let Some((a, b)) = core.split_once(sep) {
                    let (ta, tb) = (piece(cats, a, depth + 1), piece(cats, b, depth + 1));
                    if ta != a || tb != b {
                        return Some(format!("{ta}{sep}{tb}"));
                    }
                }
            }
        }
        None
    });
    match done {
        Some(t) => Some(format!("{lead}{t}{trail}")),
        None => {
            #[cfg(debug_assertions)]
            if depth == 0 {
                missed(core);
            }
            None
        }
    }
}

/// Só em compilação de desenvolvimento: anota o que ficou sem tradução no
/// arquivo indicado por MORTALBOW_I18N_LOG (para achar textos esquecidos).
#[cfg(debug_assertions)]
fn missed(text: &str) {
    use std::io::Write;
    if let Ok(path) = std::env::var("MORTALBOW_I18N_LOG") {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{}", text.replace('\n', "\\n"));
        }
    }
}

/// Escolhe o idioma: a preferência gravada ("en", "pt"...; "auto" ou vazio
/// segue o sistema) e, sem ela, a localidade do sistema ("pt-BR").
pub fn choose(saved: &str, system_locale: &str) -> Lang {
    Lang::from_code(saved).unwrap_or_else(|| Lang::from_locale(system_locale))
}

/// Lê a preferência `idioma=` do arquivo de aparência da interface.
/// Devolve "auto" se não houver.
pub fn saved_in(look_file: &str) -> String {
    look_file.lines().take(16).find_map(|l| l.strip_prefix("idioma=")).map(|v| v.trim().to_string()).filter(|v| Lang::from_code(v).is_some()).unwrap_or_else(|| "auto".to_string())
}

fn memo() -> &'static Mutex<HashMap<(u8, String), String>> {
    static M: OnceLock<Mutex<HashMap<(u8, String), String>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Traduz `text` para o idioma em uso. Linha por linha; o que não está no
/// catálogo fica como veio.
pub fn tr(text: &str) -> Cow<'_, str> {
    let l = lang();
    let Some(c) = catalog(l) else { return Cow::Borrowed(text) };
    // O que o idioma escolhido não tem sai em inglês (e só então na origem).
    let both;
    let only = [c];
    let cats: Chain = match catalog(Lang::En) {
        Some(en) if l != Lang::En => {
            both = [c, en];
            &both
        }
        _ => &only,
    };
    if text.is_empty() {
        return Cow::Borrowed(text);
    }
    let key = (l.index() as u8, text.to_string());
    if let Some(hit) = memo().lock().ok().and_then(|m| m.get(&key).cloned()) {
        return Cow::Owned(hit);
    }
    let out = if text.contains('\n') { text.split('\n').map(|x| piece(cats, x, 0)).collect::<Vec<_>>().join("\n") } else { piece(cats, text, 0) };
    if let Ok(mut m) = memo().lock() {
        // Textos com valores (caminhos, contadores) não podem crescer sem fim.
        if m.len() > 8000 {
            m.clear();
        }
        m.insert(key, out.clone());
    }
    Cow::Owned(out)
}

/// Como `tr`, devolvendo um `String`.
pub fn trs(text: &str) -> String {
    tr(text).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(lines: &str) -> Catalog {
        parse(lines)
    }

    #[test]
    fn exato_com_valores_e_ordem_trocada() {
        let c = cat("Protegido\tProtected\n{} itens para você ver\t{} items to review\n{} de {} arquivos\t{1} files, {0} done\nAmeaça: {}\tThreat: {}\n# comentário\nlinha sem tab\n");
        assert_eq!(piece(&[&c], "Protegido", 0), "Protected");
        assert_eq!(piece(&[&c], "  Protegido ", 0), "  Protected ");
        assert_eq!(piece(&[&c], "3 itens para você ver", 0), "3 items to review");
        assert_eq!(piece(&[&c], "2 de 9 arquivos", 0), "9 files, 2 done");
        // O valor também é traduzido quando está no catálogo.
        assert_eq!(piece(&[&c], "Ameaça: Protegido", 0), "Threat: Protected");
        assert_eq!(piece(&[&c], "Ameaça: Trojan:JS/X", 0), "Threat: Trojan:JS/X");
        // Sem entrada: fica como veio. Valor vazio não casa.
        assert_eq!(piece(&[&c], "Outra coisa", 0), "Outra coisa");
        assert_eq!(piece(&[&c], " itens para você ver", 0), " itens para você ver");
        // Valores seguintes podem ser vazios; e o espaço final que o corte tirou.
        let c = cat("modo {}{}\tmode {}{}\nzonas ativas: {}\tactive zones: {}\n9.9.9.9\tx\nprovedor não reconhecido\tunrecognized provider\n");
        assert_eq!(piece(&[&c], "modo livre", 0), "mode livre");
        assert_eq!(piece(&[&c], "zonas ativas: ", 0), "active zones: ");
        assert_eq!(piece(&[&c], "1.2.3.4 — provedor não reconhecido", 0), "1.2.3.4 — unrecognized provider");
    }

    #[test]
    fn mais_especifico_ganha_e_juncoes() {
        let c = cat("{}: {}\tX\n{}: usa o DNS do Windows\t{}: uses the Windows DNS\nChrome\tChromium\nperfil {}\tprofile {}\nacesso limitado\tlimited access\n");
        assert_eq!(piece(&[&c], "Edge: usa o DNS do Windows", 0), "Edge: uses the Windows DNS");
        assert_eq!(piece(&[&c], "Chrome · perfil Default · acesso limitado", 0), "Chromium · profile Default · limited access");
        assert_eq!(piece(&[&c], "> acesso limitado", 0), "> limited access");
    }

    #[test]
    fn nao_mexe_em_json_numeros_nem_caminhos() {
        let c = cat("arquivo\tfile\n{} arquivos\t{} files\n");
        assert_eq!(piece(&[&c], "{\"arquivo\":\"x\"}", 0), "{\"arquivo\":\"x\"}");
        assert_eq!(piece(&[&c], "12:30 · 4,5 GB", 0), "12:30 · 4,5 GB");
        assert_eq!(piece(&[&c], "C:\\Users\\a\\arquivo", 0), "C:\\Users\\a\\arquivo");
    }

    #[test]
    fn escapes_e_chaves_literais() {
        let c = cat("linha 1\\nlinha 2\tline 1\\nline 2\nuse {x} e {}\tuse {x} and {}\n");
        assert_eq!(c.exact.get("linha 1\nlinha 2").map(String::as_str), Some("line 1\nline 2"));
        assert_eq!(fill("a {} b {0} c {9} {x}", &["V".into()]), "a V b V c  {x}");
    }

    #[test]
    fn nome_e_explicacao_e_preferencia_gravada() {
        let c = cat("acesso limitado\tlimited access\n[ALTO] {}\t[HIGH] {}\n");
        assert_eq!(piece(&[&c], "[ALTO] AdBlock: acesso limitado", 0), "[HIGH] AdBlock: limited access");
        assert_eq!(piece(&[&c], "Chave: valor", 0), "Chave: valor");
        assert_eq!(saved_in("tema=ocean\nidioma=de\n"), "de");
        assert_eq!(saved_in("tema=ocean\nidioma=xx\n"), "auto");
        assert_eq!(saved_in(""), "auto");
        assert_eq!(choose("auto", "pt-BR"), Lang::Pt);
        assert_eq!(choose("fr", "pt-BR"), Lang::Fr);
        assert_eq!(choose("auto", "zh-CN"), Lang::En);
    }

    #[test]
    fn idioma_pela_localidade() {
        assert_eq!(Lang::from_locale("pt-BR"), Lang::Pt);
        assert_eq!(Lang::from_locale("de_DE.UTF-8"), Lang::De);
        assert_eq!(Lang::from_locale("ja-JP"), Lang::En);
        assert_eq!(Lang::from_locale(""), Lang::En);
        assert_eq!(Lang::from_code("fr"), Some(Lang::Fr));
        assert_eq!(Lang::from_code("xx"), None);
    }

    /// Todo catálogo embutido tem de ser bem formado: uma tradução por linha
    /// e o mesmo número de valores dos dois lados.
    #[test]
    fn catalogos_embutidos_sao_coerentes() {
        for (name, text) in [("en", include_str!("../i18n/en.tsv")), ("es", include_str!("../i18n/es.tsv")), ("fr", include_str!("../i18n/fr.tsv")), ("de", include_str!("../i18n/de.tsv"))] {
            let mut seen = std::collections::HashSet::new();
            for (n, line) in text.lines().enumerate() {
                if line.starts_with('#') || line.trim().is_empty() {
                    continue;
                }
                let (from, to) = line.split_once('\t').unwrap_or_else(|| panic!("{name}.tsv linha {}: falta o TAB", n + 1));
                assert!(!to.contains('\t'), "{name}.tsv linha {}: TAB a mais", n + 1);
                assert!(!to.trim().is_empty(), "{name}.tsv linha {}: tradução vazia", n + 1);
                assert!(seen.insert(from), "{name}.tsv linha {}: origem repetida: {from}", n + 1);
                let holes = from.matches("{}").count();
                let used = to.matches("{}").count() + (0..holes).filter(|k| to.contains(&format!("{{{k}}}"))).count();
                assert!(used <= holes.max(to.matches("{}").count()) && (to.matches("{}").count() == holes || to.matches("{}").count() == 0), "{name}.tsv linha {}: valores não batem: {from} => {to}", n + 1);
            }
        }
    }
}
