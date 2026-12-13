//! Auditoria dos navegadores: extensões instaladas e o DNS que cada um usa.
//!
//! Tudo aqui lê arquivos que o usuário (ou um programa dele) controla:
//! manifestos de extensão, `Local State`, `prefs.js`. São tratados como dados
//! hostis — tamanho limitado, nada é executado, só texto é extraído.

use crate::report::{Finding, Level};
use std::path::{Path, PathBuf};

const MAX_JSON: u64 = 8 * 1024 * 1024;
const MAX_EXTS: usize = 2000;

fn read_small(p: &Path, max: u64) -> Option<String> {
    let md = std::fs::metadata(p).ok()?;
    if !md.is_file() || md.len() > max {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

fn subdirs(p: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).take(500).collect();
    v.sort();
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    /// Pode ler e alterar o conteúdo de todos os sites.
    pub all_sites: bool,
    /// Permissões sensíveis declaradas (cookies, proxy, debugger...).
    pub sensitive: Vec<String>,
    /// Veio da loja oficial do navegador (ou está assinada, no Firefox).
    pub from_store: bool,
}

fn is_all_sites(pattern: &str) -> bool {
    matches!(pattern, "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" | "*://*/" | "file:///*")
}

const SENSITIVE: [&str; 9] = ["nativeMessaging", "debugger", "proxy", "management", "cookies", "webRequest", "clipboardRead", "history", "downloads"];

fn strings<'a>(v: &'a serde_json::Value, key: &str) -> Vec<&'a str> {
    v.get(key).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str()).take(500).collect()).unwrap_or_default()
}

/// Lê um `manifest.json` de extensão Chromium. `message` resolve nomes do
/// tipo `__MSG_chave__` (texto traduzido guardado em outro arquivo).
pub fn parse_chromium_manifest(json: &str, message: &dyn Fn(&str) -> Option<String>) -> Option<Ext> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let raw = v.get("name")?.as_str()?;
    let name = match raw.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) {
        Some(key) => message(key).unwrap_or_else(|| raw.to_string()),
        None => raw.to_string(),
    };
    let mut pats: Vec<&str> = strings(&v, "permissions");
    pats.extend(strings(&v, "host_permissions"));
    for cs in v.get("content_scripts").and_then(|x| x.as_array()).into_iter().flatten().take(200) {
        pats.extend(strings(cs, "matches"));
    }
    let all_sites = pats.iter().any(|p| is_all_sites(p));
    let sensitive = SENSITIVE.iter().filter(|s| pats.contains(*s)).map(|s| s.to_string()).collect();
    let update = v.get("update_url").and_then(|x| x.as_str()).unwrap_or("");
    let from_store = ["https://clients2.google.com/service/update2/crx", "https://edge.microsoft.com/extensionwebstorebase/v1/crx", "https://extension-updates.opera.com/api/omaha/update/"].iter().any(|u| update.starts_with(u));
    Some(Ext { browser: String::new(), profile: String::new(), id: String::new(), name: clean(&name, 80), version: clean(v.get("version").and_then(|x| x.as_str()).unwrap_or("?"), 30), all_sites, sensitive, from_store })
}

fn locale_message(ext_dir: &Path, default_locale: &str, key: &str) -> Option<String> {
    for loc in [default_locale, "en", "en_US"] {
        if loc.is_empty() || !loc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            continue;
        }
        let Some(text) = read_small(&ext_dir.join("_locales").join(loc).join("messages.json"), MAX_JSON) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        // As chaves não diferenciam maiúsculas de minúsculas.
        let hit = v.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, m)| m.get("message")).and_then(|m| m.as_str());
        if let Some(m) = hit {
            return Some(m.to_string());
        }
    }
    None
}

/// Extensões de um perfil Chromium (pasta que contém `Extensions`).
fn chromium_profile(profile_dir: &Path, browser: &str, profile: &str, out: &mut Vec<Ext>) {
    for id_dir in subdirs(&profile_dir.join("Extensions")) {
        // Várias versões podem coexistir: vale a última (ordem alfabética).
        let Some(ver_dir) = subdirs(&id_dir).pop() else { continue };
        let Some(text) = read_small(&ver_dir.join("manifest.json"), MAX_JSON) else { continue };
        let default_locale = serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v.get("default_locale").and_then(|x| x.as_str()).map(String::from)).unwrap_or_default();
        let Some(mut e) = parse_chromium_manifest(&text, &|key| locale_message(&ver_dir, &default_locale, key)) else { continue };
        e.browser = browser.to_string();
        e.profile = profile.to_string();
        e.id = clean(&id_dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), 40);
        if out.len() < MAX_EXTS {
            out.push(e);
        }
    }
}

/// Extensões de um navegador Chromium (`User Data` com `Default`, `Profile 1`...).
pub fn chromium_extensions(user_data: &Path, browser: &str) -> Vec<Ext> {
    let mut out = Vec::new();
    // Opera guarda o perfil direto na pasta.
    chromium_profile(user_data, browser, "principal", &mut out);
    for p in subdirs(user_data) {
        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if name == "Default" || name.starts_with("Profile ") {
            chromium_profile(&p, browser, &name, &mut out);
        }
    }
    out
}

/// Extensões do Firefox (`Profiles/<perfil>/extensions.json`), só as que o
/// usuário instalou.
pub fn firefox_extensions(profiles: &Path) -> Vec<Ext> {
    let mut out = Vec::new();
    for p in subdirs(profiles) {
        let Some(text) = read_small(&p.join("extensions.json"), 32 * 1024 * 1024) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let profile = clean(&p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), 40);
        for a in v.get("addons").and_then(|x| x.as_array()).into_iter().flatten().take(MAX_EXTS) {
            let s = |k: &str| a.get(k).and_then(|x| x.as_str()).unwrap_or("");
            if s("type") != "extension" || s("location") != "app-profile" {
                continue;
            }
            let perms = a.get("userPermissions").cloned().unwrap_or_default();
            let mut pats = strings(&perms, "permissions");
            let origins = strings(&perms, "origins");
            let all_sites = origins.iter().chain(pats.iter()).any(|p| is_all_sites(p));
            pats.retain(|p| SENSITIVE.contains(p));
            let name = a.get("defaultLocale").and_then(|l| l.get("name")).and_then(|x| x.as_str()).unwrap_or(s("id"));
            // signedState > 0 = assinada pela Mozilla.
            let from_store = a.get("signedState").and_then(|x| x.as_i64()).unwrap_or(0) > 0;
            if out.len() < MAX_EXTS {
                out.push(Ext { browser: "Firefox".into(), profile: profile.clone(), id: clean(s("id"), 60), name: clean(name, 80), version: clean(s("version"), 30), all_sites, sensitive: pats.iter().map(|p| p.to_string()).collect(), from_store });
            }
        }
    }
    out
}

/// Extensões que já vêm com o navegador: não aparecem na auditoria.
const BUILTIN: [&str; 3] = ["nmmhkkegccagdldgiimedpiccmgmieda", "ghbmnnjooekpmoecnnnilnnbdlolhkhi", "jmjflgjpcpepeafmmgdpfkogkghcpiha"];

fn is_builtin(e: &Ext) -> bool {
    e.from_store && !e.all_sites && BUILTIN.contains(&e.id.as_str())
}

fn is_wallet(e: &Ext) -> bool {
    let n = e.name.to_lowercase();
    ["wallet", "carteira", "metamask", "phantom", "keplr", "rabby", "solflare", "exodus", "xverse", "ledger", "trezor"].iter().any(|w| n.contains(w))
}

/// Uma linha da auditoria de extensões: uma extensão (em um ou mais perfis)
/// ou um aviso sobre um perfil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtItem {
    pub level: Level,
    pub code: String,
    pub title: String,
    pub browser: String,
    /// Vazio nos avisos sobre o perfil inteiro.
    pub id: String,
    pub profiles: Vec<String>,
    /// Uma frase curta, para a lista.
    pub summary: String,
    pub detail: String,
    pub fix: String,
}

impl ExtItem {
    pub fn to_json(&self) -> String {
        use crate::report::json_str;
        let profiles: Vec<String> = self.profiles.iter().map(|p| json_str(p)).collect();
        format!(
            "{{\"nivel\":{},\"codigo\":{},\"titulo\":{},\"navegador\":{},\"id\":{},\"perfis\":[{}],\"resumo\":{},\"detalhe\":{},\"correcao\":{}}}",
            json_str(self.level.label()),
            json_str(&self.code),
            json_str(&self.title),
            json_str(&self.browser),
            json_str(&self.id),
            profiles.join(","),
            json_str(&self.summary),
            json_str(&self.detail),
            json_str(&self.fix)
        )
    }

    pub fn parse(line: &str) -> Option<ExtItem> {
        let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let profiles = v.get("perfis")?.as_array()?.iter().filter_map(|p| p.as_str().map(String::from)).collect();
        Some(ExtItem { level: Level::parse(&s("nivel"))?, code: s("codigo"), title: s("titulo"), browser: s("navegador"), id: s("id"), profiles, summary: s("resumo"), detail: s("detalhe"), fix: s("correcao") })
    }

    /// Texto para o terminal e para copiar.
    pub fn to_text(&self) -> String {
        let mut t = format!("  [{}] {}: {}\n        {} · {}", self.level.label(), self.title, self.summary, self.browser, self.profiles.join(", "));
        for l in self.detail.lines() {
            t.push_str(&format!("\n        {l}"));
        }
        if !self.fix.is_empty() {
            t.push_str(&format!("\n        > {}", self.fix));
        }
        t
    }
}

const REMOVE: &str = "Para remover: abra a página de extensões do navegador, ache esta extensão e clique em Remover.";

fn item_of(e: &Ext, profiles: Vec<String>) -> ExtItem {
    let has = |p: &str| e.sensitive.iter().any(|s| s == p);
    let (level, code, summary, fix): (Level, &str, &str, String) = if !e.from_store && e.all_sites {
        (Level::High, "ext.fora-da-loja", "veio de fora da loja oficial e pode ler todos os sites", format!("Extensão de fora da loja não passa pela revisão do navegador. Se não foi você que instalou, remova. {REMOVE}"))
    } else if !e.from_store {
        (Level::Medium, "ext.fora-da-loja", "veio de fora da loja oficial", format!("Extensão de fora da loja não passa pela revisão do navegador. Se não foi você que instalou, remova. {REMOVE}"))
    } else if is_wallet(e) {
        (Level::Low, "ext.carteira", "carteira de criptomoedas", "Confirme que é a oficial: abra a extensão a partir do site do projeto e compare o endereço da loja. Deixe no mesmo perfil só as carteiras.".to_string())
    } else if has("proxy") {
        (Level::Low, "ext.proxy", "VPN ou proxy: controla por onde a navegação passa", format!("Com ela ligada, os sites e o DNS deste navegador passam pelo servidor da extensão, e bloqueios feitos no DNS do Windows deixam de valer ali. Mantenha só se você usa. {REMOVE}"))
    } else if e.all_sites && ["adblock", "ad block", "ublock", "adguard"].iter().any(|w| e.name.to_lowercase().contains(w)) {
        (Level::Low, "ext.todos-os-sites", "bloqueador de anúncios: lê todos os sites para funcionar", format!("É o esperado para esse tipo. Um bloqueador só já basta; dois fazem o mesmo trabalho. {REMOVE}"))
    } else if e.all_sites {
        (Level::Low, "ext.todos-os-sites", "pode ler e alterar todos os sites que você abre", format!("Mantenha só se você reconhece e usa. {REMOVE}"))
    } else {
        (Level::Info, "ext.ok", "acesso limitado", String::new())
    };
    let mut detail = format!("versão {} · id {}", e.version, e.id);
    if !e.sensitive.is_empty() {
        detail.push_str(&format!("\nPermissões sensíveis: {}", e.sensitive.join(", ")));
    }
    ExtItem { level, code: code.into(), title: e.name.clone(), browser: e.browser.clone(), id: e.id.clone(), profiles, summary: summary.into(), detail, fix }
}

/// Agrupa por extensão, esconde as de fábrica e acrescenta os avisos de
/// perfil. Devolve os itens (do mais grave ao mais leve) e quantas de fábrica
/// foram ocultadas.
pub fn build_items(exts: &[Ext]) -> (Vec<ExtItem>, usize) {
    let shown: Vec<&Ext> = exts.iter().filter(|e| !is_builtin(e)).collect();
    let hidden = exts.len() - shown.len();
    let mut items: Vec<ExtItem> = Vec::new();
    // Uma linha por (navegador, extensão), com a lista de perfis.
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for e in &shown {
        let key = (e.browser.as_str(), e.id.as_str());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let same: Vec<&&Ext> = shown.iter().filter(|x| (x.browser.as_str(), x.id.as_str()) == key).collect();
        let profiles: Vec<String> = same.iter().map(|x| x.profile.clone()).collect();
        // Vale a cópia mais arriscada (uma versão antiga pode pedir mais).
        let worst = same.iter().max_by_key(|x| (!x.from_store, x.all_sites, x.sensitive.len())).map(|x| **x).unwrap_or(*e);
        items.push(item_of(worst, profiles));
    }
    // Carteira no mesmo perfil de outras extensões que leem todos os sites.
    let mut profiles_seen: Vec<(&str, &str)> = Vec::new();
    for e in &shown {
        let key = (e.browser.as_str(), e.profile.as_str());
        if profiles_seen.contains(&key) {
            continue;
        }
        profiles_seen.push(key);
        let here: Vec<&&Ext> = shown.iter().filter(|x| (x.browser.as_str(), x.profile.as_str()) == key).collect();
        let wallets: Vec<&str> = here.iter().filter(|x| is_wallet(x)).map(|x| x.name.as_str()).collect();
        let others: Vec<&str> = here.iter().filter(|x| !is_wallet(x) && x.all_sites).map(|x| x.name.as_str()).collect();
        if !wallets.is_empty() && !others.is_empty() {
            items.push(ExtItem {
                level: Level::Medium,
                code: "ext.carteira-acompanhada".into(),
                title: "Carteira cripto junto de outras extensões".into(),
                browser: e.browser.clone(),
                id: String::new(),
                profiles: vec![e.profile.clone()],
                summary: format!("{} divide o perfil com {} extensão(ões) que leem todos os sites", wallets.join(", "), others.len()),
                detail: format!("Carteiras: {}\nTambém leem todos os sites neste perfil: {}", wallets.join(", "), others.join(", ")),
                fix: "Uma extensão que lê todos os sites consegue alterar o que uma página de cripto mostra, inclusive um endereço de destino. Remova as outras deste perfil, ou crie um perfil só para as carteiras.".into(),
            });
        }
    }
    items.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())).then_with(|| a.browser.cmp(&b.browser)));
    (items, hidden)
}

/// Página de extensões de um navegador: (executável, argumentos). `None` se
/// o navegador não é conhecido. O id e o perfil vêm de nomes de pasta, então
/// só entram na linha de comando se tiverem exatamente o formato esperado.
pub fn extension_page(browser: &str, profile: &str, id: &str) -> Option<(&'static str, Vec<String>)> {
    let (exe, scheme) = match browser {
        "Chrome" => ("chrome.exe", "chrome"),
        "Edge" => ("msedge.exe", "edge"),
        "Brave" => ("brave.exe", "brave"),
        "Vivaldi" => ("vivaldi.exe", "vivaldi"),
        "Firefox" => return Some(("firefox.exe", vec!["about:addons".to_string()])),
        _ => return None,
    };
    let mut args = Vec::new();
    let digits = profile.strip_prefix("Profile ").is_some_and(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()));
    if profile == "Default" || digits {
        args.push(format!("--profile-directory={profile}"));
    }
    let valid_id = id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b));
    args.push(if valid_id { format!("{scheme}://extensions/?id={id}") } else { format!("{scheme}://extensions/") });
    Some((exe, args))
}

/// Onde cada navegador guarda os dados, a partir da pasta do usuário no Windows.
fn chromium_roots(home: &Path) -> Vec<(&'static str, PathBuf)> {
    let (local, roaming) = (home.join("AppData").join("Local"), home.join("AppData").join("Roaming"));
    vec![
        ("Chrome", local.join("Google").join("Chrome").join("User Data")),
        ("Edge", local.join("Microsoft").join("Edge").join("User Data")),
        ("Brave", local.join("BraveSoftware").join("Brave-Browser").join("User Data")),
        ("Vivaldi", local.join("Vivaldi").join("User Data")),
        ("Opera", roaming.join("Opera Software").join("Opera Stable")),
    ]
}

fn firefox_root(home: &Path) -> PathBuf {
    home.join("AppData").join("Roaming").join("Mozilla").join("Firefox").join("Profiles")
}

/// Auditoria das extensões de todos os navegadores do usuário.
pub fn audit_extensions(home: &Path) -> (Vec<ExtItem>, usize) {
    let mut exts: Vec<Ext> = chromium_roots(home).iter().flat_map(|(b, p)| chromium_extensions(p, b)).collect();
    exts.extend(firefox_extensions(&firefox_root(home)));
    build_items(&exts)
}

// ---------------------------------------------------------------- DNS

/// Como um navegador resolve nomes de sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserDns {
    /// Usa o DNS do Windows (padrão).
    System,
    /// "DNS seguro" desligado: também usa o do Windows.
    Off,
    /// Usa um provedor próprio, ignorando o DNS do Windows e do roteador.
    Own(String),
}

/// `Local State` do Chrome/Edge/Brave.
pub fn chromium_dns(local_state: &str) -> BrowserDns {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(local_state) else { return BrowserDns::System };
    let d = v.get("dns_over_https");
    let s = |k: &str| d.and_then(|d| d.get(k)).and_then(|x| x.as_str()).unwrap_or("");
    match (s("mode"), s("templates").trim()) {
        ("off", _) => BrowserDns::Off,
        ("secure", t) if !t.is_empty() => BrowserDns::Own(clean(t, 200)),
        _ => BrowserDns::System,
    }
}

fn pref<'a>(prefs: &'a str, key: &str) -> Option<&'a str> {
    let i = prefs.find(&format!("user_pref(\"{key}\","))?;
    let rest = &prefs[i..];
    let val = rest[rest.find(',')? + 1..rest.find(");")?].trim();
    Some(val.trim_matches('"'))
}

/// `prefs.js` do Firefox.
pub fn firefox_dns(prefs: &str) -> BrowserDns {
    let uri = || clean(pref(prefs, "network.trr.uri").filter(|u| !u.is_empty()).unwrap_or("https://mozilla.cloudflare-dns.com/dns-query"), 200);
    match pref(prefs, "network.trr.mode") {
        Some("2") | Some("3") => BrowserDns::Own(uri()),
        Some("5") => BrowserDns::Off,
        // Sem escolha do usuário: vale a ativação automática da Mozilla.
        _ if pref(prefs, "doh-rollout.mode") == Some("2") => BrowserDns::Own(uri()),
        _ => BrowserDns::System,
    }
}

/// Nome do provedor de um servidor DNS conhecido.
pub fn dns_provider(server: &str) -> &'static str {
    let s = server.trim().to_lowercase();
    let has = |xs: &[&str]| xs.iter().any(|x| s.contains(x));
    if has(&["quad9", "9.9.9.", "149.112.112.", "2620:fe::"]) {
        "Quad9 (bloqueia sites maliciosos)"
    } else if has(&["cloudflare", "1.1.1.", "1.0.0.", "2606:4700:4700"]) {
        "Cloudflare"
    } else if has(&["dns.google", "8.8.8.8", "8.8.4.4", "2001:4860:4860"]) {
        "Google"
    } else if has(&["opendns", "208.67.222.", "208.67.220."]) {
        "OpenDNS"
    } else if has(&["adguard", "94.140.14.", "94.140.15."]) {
        "AdGuard"
    } else if has(&["nextdns", "45.90.28.", "45.90.30."]) {
        "NextDNS"
    } else if has(&["mullvad"]) {
        "Mullvad"
    } else if s.starts_with("192.168.") || s.starts_with("10.") || s.starts_with("fe80:") || s.starts_with("fd") || (s.starts_with("172.") && s.split('.').nth(1).and_then(|o| o.parse::<u8>().ok()).is_some_and(|o| (16..=31).contains(&o))) {
        "roteador ou rede local"
    } else {
        "provedor não reconhecido"
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsFacts {
    /// Servidores DNS do Windows (adaptadores com endereço).
    pub servers: Vec<String>,
    /// O Windows está com DNS criptografado em algum servidor. `None` = não deu para ler.
    pub system_doh: Option<bool>,
    /// (navegador, perfil, modo).
    pub browsers: Vec<(String, String, BrowserDns)>,
}

/// Lê o DNS de cada navegador na pasta do usuário.
pub fn browser_dns(home: &Path) -> Vec<(String, String, BrowserDns)> {
    let mut out = Vec::new();
    for (b, root) in chromium_roots(home) {
        if let Some(t) = read_small(&root.join("Local State"), 64 * 1024 * 1024) {
            out.push((b.to_string(), "todos".to_string(), chromium_dns(&t)));
        }
    }
    for p in subdirs(&firefox_root(home)) {
        if let Some(t) = read_small(&p.join("prefs.js"), 16 * 1024 * 1024) {
            out.push(("Firefox".to_string(), clean(&p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), 40), firefox_dns(&t)));
        }
    }
    out
}

pub fn dns_findings(f: &DnsFacts) -> Vec<Finding> {
    let mut out = Vec::new();
    let system: Vec<&'static str> = f.servers.iter().map(|s| dns_provider(s)).collect();
    if f.servers.is_empty() {
        out.push(Finding::new(Level::Info, "dns.sistema", "DNS do Windows: não consegui ler").detail("Sem essa informação, só dá para conferir os navegadores."));
    } else {
        let list: Vec<String> = f.servers.iter().zip(&system).map(|(s, p)| format!("{s} — {p}")).collect();
        let mut fd = Finding::new(Level::Info, "dns.sistema", "DNS que o Windows usa").detail(list.join("\n"));
        if system.contains(&"roteador ou rede local") {
            fd = fd.fix("O Windows pergunta ao roteador; quem responde de verdade é o DNS configurado no roteador.");
        }
        out.push(fd);
    }
    match f.system_doh {
        Some(true) => out.push(Finding::new(Level::Info, "dns.criptografado", "DNS criptografado ligado no Windows")),
        Some(false) => out.push(
            Finding::new(Level::Low, "dns.aberto", "As consultas de DNS do Windows saem sem criptografia")
                .detail("O provedor de internet e quem estiver na mesma rede conseguem ver e alterar os endereços consultados.")
                .fix("Opcional: em Configurações > Rede e Internet > (sua rede) > Servidor DNS, escolha Manual, um servidor como 9.9.9.9 e 'DNS sobre HTTPS: Ativado'."),
        ),
        None => {}
    }
    for (browser, profile, mode) in &f.browsers {
        let who = if profile == "todos" { browser.clone() } else { format!("{browser} (perfil {profile})") };
        match mode {
            BrowserDns::System => out.push(Finding::new(Level::Info, "dns.navegador", format!("{who}: usa o DNS do Windows"))),
            BrowserDns::Off => out.push(Finding::new(Level::Info, "dns.navegador", format!("{who}: DNS seguro desligado, usa o DNS do Windows"))),
            BrowserDns::Own(t) => {
                let p = dns_provider(t);
                // Mesmo provedor do sistema: o filtro continua valendo.
                if system.contains(&p) && p != "provedor não reconhecido" {
                    out.push(Finding::new(Level::Info, "dns.navegador", format!("{who}: usa {p}, o mesmo do Windows")).detail(t.clone()));
                } else {
                    out.push(
                        Finding::new(Level::Medium, "dns.contorna", format!("{who}: usa DNS próprio ({p}) e ignora o do Windows e do roteador"))
                            .detail(format!("{t}\nBloqueios de sites feitos no DNS do roteador ou do Windows não valem neste navegador."))
                            .fix("Nas configurações de privacidade e segurança do navegador, mude o DNS seguro para o padrão do sistema, ou escolha o mesmo provedor do roteador."),
                    );
                }
            }
        }
    }
    out.sort_by_key(|b| std::cmp::Reverse(b.level));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mb-nav-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(p: &Path, text: &str) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    #[test]
    fn manifesto_chromium_permissoes_e_origem() {
        let none = |_: &str| None;
        let e = parse_chromium_manifest(r#"{"name":"Bloqueador","version":"1.2","permissions":["storage","cookies","<all_urls>"],"update_url":"https://clients2.google.com/service/update2/crx"}"#, &none).unwrap();
        assert!(e.all_sites && e.from_store && e.sensitive == vec!["cookies"]);
        // Manifest V3 + content_scripts; sem update_url = fora da loja.
        let e = parse_chromium_manifest(r#"{"name":"X","version":"1","host_permissions":["https://banco.example/*"],"content_scripts":[{"matches":["*://*/*"]}]}"#, &none).unwrap();
        assert!(e.all_sites && !e.from_store);
        // URL parecida com a da loja não engana.
        let e = parse_chromium_manifest(r#"{"name":"X","version":"1","update_url":"https://evil.example/?https://clients2.google.com/service/update2/crx"}"#, &none).unwrap();
        assert!(!e.from_store && !e.all_sites);
        assert_eq!(item_of(&e, vec![]).level, Level::Medium);
        assert!(parse_chromium_manifest("lixo", &none).is_none());
        assert!(parse_chromium_manifest(r#"{"version":"1"}"#, &none).is_none());
    }

    #[test]
    fn varre_perfis_chromium_e_traduz_o_nome() {
        let home = tmp("chromium");
        let ud = home.join("AppData/Local/Google/Chrome/User Data");
        let store = "https://clients2.google.com/service/update2/crx";
        put(&ud.join("Default/Extensions/aaaa/1.0_0/manifest.json"), &format!(r#"{{"name":"velha","version":"1.0","update_url":"{store}"}}"#));
        put(&ud.join("Default/Extensions/aaaa/2.0_0/manifest.json"), &format!(r#"{{"name":"__MSG_appName__","default_locale":"pt_BR","version":"2.0","permissions":["<all_urls>"],"update_url":"{store}"}}"#));
        put(&ud.join("Default/Extensions/aaaa/2.0_0/_locales/pt_BR/messages.json"), r#"{"APPNAME":{"message":"Tradutor\nLegal"}}"#);
        put(&ud.join("Profile 2/Extensions/bbbb/1_0/manifest.json"), r#"{"name":"Solta","version":"1","permissions":["<all_urls>","proxy"]}"#);
        put(&ud.join("System Profile/Extensions/cccc/1_0/manifest.json"), r#"{"name":"Ignorada","version":"1"}"#);
        let (f, hidden) = audit_extensions(&home);
        fs::remove_dir_all(&home).unwrap();
        assert_eq!((f.len(), hidden), (2, 0));
        assert_eq!((f[0].level, f[0].code.as_str(), f[0].title.as_str()), (Level::High, "ext.fora-da-loja", "Solta"));
        assert!(f[0].profiles == vec!["Profile 2"] && f[0].detail.contains("proxy"));
        assert_eq!((f[1].level, f[1].title.as_str(), f[1].summary.as_str()), (Level::Low, "TradutorLegal", "pode ler e alterar todos os sites que você abre"));
        assert!(f[1].detail.contains("versão 2.0"));
    }

    #[test]
    fn firefox_so_as_do_usuario() {
        let home = tmp("firefox");
        put(
            &home.join("AppData/Roaming/Mozilla/Firefox/Profiles/abc.default/extensions.json"),
            r#"{"addons":[
              {"id":"a@x","type":"extension","location":"app-profile","version":"3","signedState":2,"defaultLocale":{"name":"uBlock"},"userPermissions":{"permissions":["cookies"],"origins":["<all_urls>"]}},
              {"id":"b@x","type":"extension","location":"app-builtin","version":"1","signedState":3,"defaultLocale":{"name":"Interna"}},
              {"id":"c@x","type":"theme","location":"app-profile","version":"1","signedState":2},
              {"id":"d@x","type":"extension","location":"app-profile","version":"1","signedState":0}
            ]}"#,
        );
        let (f, _) = audit_extensions(&home);
        fs::remove_dir_all(&home).unwrap();
        assert_eq!(f.iter().map(|x| (x.level, x.title.as_str())).collect::<Vec<_>>(), vec![(Level::Medium, "d@x"), (Level::Low, "uBlock")]);
    }

    #[test]
    fn dns_dos_navegadores() {
        assert_eq!(chromium_dns(r#"{"dns_over_https":{"mode":"secure","templates":"https://chrome.cloudflare-dns.com/dns-query"}}"#), BrowserDns::Own("https://chrome.cloudflare-dns.com/dns-query".into()));
        assert_eq!(chromium_dns(r#"{"dns_over_https":{"mode":"automatic","templates":""}}"#), BrowserDns::System);
        assert_eq!(chromium_dns(r#"{"dns_over_https":{"mode":"off"}}"#), BrowserDns::Off);
        assert_eq!(chromium_dns("{}"), BrowserDns::System);
        assert_eq!(chromium_dns("lixo"), BrowserDns::System);
        assert_eq!(firefox_dns("user_pref(\"network.trr.mode\", 3);\nuser_pref(\"network.trr.uri\", \"https://dns.quad9.net/dns-query\");\n"), BrowserDns::Own("https://dns.quad9.net/dns-query".into()));
        assert_eq!(firefox_dns("user_pref(\"doh-rollout.mode\", 2);\n"), BrowserDns::Own("https://mozilla.cloudflare-dns.com/dns-query".into()));
        assert_eq!(firefox_dns("user_pref(\"network.trr.mode\", 5);\nuser_pref(\"doh-rollout.mode\", 2);\n"), BrowserDns::Off);
        assert_eq!(firefox_dns(""), BrowserDns::System);
    }

    #[test]
    fn provedores_e_relatorio() {
        assert_eq!(dns_provider("9.9.9.9"), "Quad9 (bloqueia sites maliciosos)");
        assert_eq!(dns_provider("192.168.1.1"), "roteador ou rede local");
        assert_eq!(dns_provider("172.20.0.1"), "roteador ou rede local");
        assert_eq!(dns_provider("172.40.0.1"), "provedor não reconhecido");
        assert_eq!(dns_provider("https://dns.google/dns-query"), "Google");
        let own = |t: &str| BrowserDns::Own(t.into());
        let f = dns_findings(&DnsFacts {
            servers: vec!["192.168.1.1".into()],
            system_doh: Some(false),
            browsers: vec![("Chrome".into(), "todos".into(), BrowserDns::System), ("Edge".into(), "todos".into(), own("https://chrome.cloudflare-dns.com/dns-query"))],
        });
        assert_eq!(f.iter().map(|x| x.code).collect::<Vec<_>>(), vec!["dns.contorna", "dns.aberto", "dns.sistema", "dns.navegador"]);
        assert!(f[0].title.starts_with("Edge: usa DNS próprio (Cloudflare)"));
        // Mesmo provedor do sistema: não é contorno.
        let f = dns_findings(&DnsFacts { servers: vec!["9.9.9.9".into()], system_doh: Some(true), browsers: vec![("Firefox".into(), "p".into(), own("https://dns.quad9.net/dns-query"))] });
        assert!(f.iter().all(|x| x.level == Level::Info));
        assert!(f.iter().any(|x| x.title.contains("Firefox (perfil p): usa Quad9")));
    }
    fn ext(browser: &str, profile: &str, id: &str, name: &str, all_sites: bool, sensitive: &[&str]) -> Ext {
        Ext { browser: browser.into(), profile: profile.into(), id: id.into(), name: name.into(), version: "1".into(), all_sites, sensitive: sensitive.iter().map(|s| s.to_string()).collect(), from_store: true }
    }

    #[test]
    fn agrupa_esconde_as_de_fabrica_e_avisa_da_carteira() {
        let exts = vec![
            ext("Chrome", "Default", "vpn", "VPN X", true, &["proxy"]),
            ext("Chrome", "Profile 11", "vpn", "VPN X", true, &["proxy"]),
            ext("Chrome", "Profile 11", "mm", "MetaMask", true, &[]),
            ext("Chrome", "Profile 11", "us", "UniSat Wallet", true, &[]),
            ext("Chrome", "Default", "ghbmnnjooekpmoecnnnilnnbdlolhkhi", "Google Docs Offline", false, &[]),
            ext("Brave", "Default", "vpn", "VPN X", true, &["proxy"]),
            ext("Brave", "Default", "ab", "AdBlock", true, &[]),
        ];
        let (items, hidden) = build_items(&exts);
        assert_eq!(hidden, 1);
        let got: Vec<(Level, &str, &str, usize)> = items.iter().map(|i| (i.level, i.code.as_str(), i.browser.as_str(), i.profiles.len())).collect();
        assert_eq!(
            got,
            vec![
                (Level::Medium, "ext.carteira-acompanhada", "Chrome", 1),
                (Level::Low, "ext.todos-os-sites", "Brave", 1),
                (Level::Low, "ext.carteira", "Chrome", 1),
                (Level::Low, "ext.carteira", "Chrome", 1),
                (Level::Low, "ext.proxy", "Brave", 1),
                (Level::Low, "ext.proxy", "Chrome", 2),
            ]
        );
        assert!(items[0].summary.starts_with("MetaMask, UniSat Wallet divide o perfil com 1 ") && items[0].profiles == vec!["Profile 11"]);
        assert!(items[1].summary.starts_with("bloqueador de anúncios"));
        // Ida e volta do formato usado pela interface.
        for i in &items {
            assert_eq!(ExtItem::parse(&i.to_json()).as_ref(), Some(i));
        }
        assert!(items[0].to_text().contains("[MEDIO] Carteira cripto junto de outras extensões"));
    }

    #[test]
    fn pagina_de_extensoes_so_aceita_formato_esperado() {
        let id = "nkbihfbeogaeaoehlefnkodbefgpgknn";
        assert_eq!(extension_page("Chrome", "Profile 11", id), Some(("chrome.exe", vec!["--profile-directory=Profile 11".to_string(), format!("chrome://extensions/?id={id}")])));
        assert_eq!(extension_page("Edge", "Default", ""), Some(("msedge.exe", vec!["--profile-directory=Default".to_string(), "edge://extensions/".to_string()])));
        // Perfil ou id fora do formato não entram na linha de comando.
        assert_eq!(extension_page("Brave", "Default --no-sandbox", "abc --load-extension=x"), Some(("brave.exe", vec!["brave://extensions/".to_string()])));
        assert_eq!(extension_page("Chrome", "Profile 1x", &id.to_uppercase()), Some(("chrome.exe", vec!["chrome://extensions/".to_string()])));
        assert_eq!(extension_page("Firefox", "abc.default", "a@x"), Some(("firefox.exe", vec!["about:addons".to_string()])));
        assert_eq!(extension_page("Outro", "Default", id), None);
    }
}
