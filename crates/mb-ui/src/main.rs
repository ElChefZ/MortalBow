//! MortalBow — interface.
//!
//! Roda como usuário comum e só LÊ o estado (pasta de dados). Toda mudança
//! é feita chamando `mortalbow.exe` elevado: quem autoriza é o aviso do UAC,
//! que um malware sem privilégio não consegue clicar.
//!
//! As telas falam a língua de quem não é técnico; o que é técnico (regras de
//! firewall, auditorias) fica em "Avançado".
#![forbid(unsafe_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]

mod theme;

use eframe::egui::{self, RichText};
use mb_core::eventlog::{fmt_time, Entry};
use mb_core::fw::Mode;
use mb_core::release;
use mb_core::report::Level;
use mb_core::browsers::ExtItem;
use mb_core::scan::{parse_scan_line, JsonFinding, ScanLine, Summary};
use mb_core::store::{now, read_events, Dirs, State};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use theme::*;

const LOGO_256: &[u8] = include_bytes!("../../../assets/logo-256.rgba");
/// Fundo desfocado (320x200), nas versões clara e escura.
const ZONE_BAD_IPS: &str = "ips-maliciosos";
const ZONE_TELEMETRY: &str = "telemetria-windows";

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Inicio,
    Verificar,
    Protecao,
    Quarentena,
    Historico,
    Avancado,
}

#[derive(PartialEq, Clone, Copy)]
enum Adv {
    Firewall,
    Auditoria,
}

/// Alturas mínimas de cada tela (abaixo disso aparece a rolagem).
fn min_height(page: Page, two: bool) -> f32 {
    match (page, two) {
        (Page::Inicio, true) => 505.0,
        (Page::Inicio, false) => 1050.0,
        (Page::Verificar, true) => 400.0,
        (Page::Verificar, false) => 760.0,
        (Page::Protecao, true) => 390.0,
        (Page::Protecao, false) => 770.0,
        (Page::Avancado, true) => 400.0,
        (Page::Avancado, false) => 760.0,
        (Page::Quarentena | Page::Historico, _) => 340.0,
    }
}

struct Snapshot {
    state: State,
    events: Vec<Entry>,
    quarantine: Vec<mb_core::quarantine::Meta>,
    zones_available: Vec<String>,
    service: Option<bool>,
}

fn service_running() -> Option<bool> {
    #[cfg(windows)]
    {
        use windows_service::service::{ServiceAccess, ServiceState};
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
        let s = m.open_service("MortalBow", ServiceAccess::QUERY_STATUS).ok()?;
        Some(s.query_status().ok()?.current_state == ServiceState::Running)
    }
    #[cfg(not(windows))]
    {
        // Fora do Windows não há serviço; a variável serve para ver as telas.
        std::env::var("MORTALBOW_UI_SERVICO").ok().map(|v| v == "1")
    }
}

fn snapshot(d: &Dirs) -> Snapshot {
    let state = State::load(d);
    let mut zones_available: Vec<String> = std::fs::read_dir(d.zones_available()).map(|rd| rd.filter_map(|e| e.ok()).filter_map(|e| e.path().file_stem().map(|s| s.to_string_lossy().to_string())).collect()).unwrap_or_default();
    zones_available.sort();
    // O serviço pode gravar fatos antigos (ex.: detecções do Defender): ordena por hora.
    let mut events = read_events(d, 300);
    events.sort_by_key(|e| e.time);
    Snapshot { events, quarantine: mb_core::quarantine::list(&d.quarantine()), zones_available, service: service_running(), state }
}

/// `mortalbow.exe` ao lado deste executável. Nunca procura no PATH.
fn cli_path() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    [dir.join("mortalbow.exe"), dir.join("mortalbow")].into_iter().find(|p| p.is_file())
}

/// Executa um comando que muda a proteção (pede elevação no Windows).
fn run_admin(args: &[&str]) -> Result<(), String> {
    let exe = cli_path().ok_or("não achei o programa mortalbow.exe ao lado da interface")?;
    #[cfg(windows)]
    {
        mb_win::util::run_elevated(&exe.display().to_string(), &mb_core::cmdline::join_args(args))
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new(exe).args(args).status().map(|_| ()).map_err(|e| e.to_string())
    }
}

/// Abre a lista de programas instalados do Windows (para desinstalar).
fn open_installed_apps() {
    #[cfg(windows)]
    if let Ok(win) = mb_win::shell::folder(mb_win::shell::Folder::Windows) {
        let explorer = std::path::Path::new(&win).join("explorer.exe");
        let _ = std::process::Command::new(explorer).arg("ms-settings:appsfeatures").spawn();
    }
}

fn quiet_command(exe: &PathBuf) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = std::process::Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // sem janela de console
    }
    c
}

/// Executa uma auditoria (sem elevação) e devolve a saída.
fn run_read(args: &[&str]) -> String {
    let Some(exe) = cli_path() else { return "não achei mortalbow.exe ao lado da interface".into() };
    match quiet_command(&exe).args(args).output() {
        Ok(o) => format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        Err(e) => format!("falhou: {e}"),
    }
}

/// Cor de texto do nível.
fn level_color(l: Level) -> egui::Color32 {
    match l {
        Level::Critical | Level::High => c().red_text,
        Level::Medium => c().orange_text,
        Level::Low => c().tint,
        Level::Info => c().label3,
    }
}

/// Nome do nível para quem não é técnico.
fn level_word(l: Level) -> &'static str {
    match l {
        Level::Critical => "Perigo",
        Level::High => "Importante",
        Level::Medium => "Atenção",
        Level::Low => "Aviso",
        Level::Info => "Informação",
    }
}

/// "há 5 min", "há 3 h", "há 2 dias".
fn ago(now: u64, t: u64) -> String {
    let s = now.saturating_sub(t);
    match s {
        0..=59 => "agora há pouco".to_string(),
        60..=3599 => format!("há {} min", s / 60),
        3600..=86_399 => format!("há {} h", s / 3600),
        86_400..=172_799 => "ontem".to_string(),
        _ => format!("há {} dias", s / 86_400),
    }
}

/// Pastas do usuário que existem, na ordem pedida.
fn user_dirs(names: &[&str]) -> Vec<String> {
    let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
    if home.is_empty() {
        return Vec::new();
    }
    names.iter().map(|n| PathBuf::from(&home).join(n)).filter(|p| p.is_dir()).map(|p| p.display().to_string()).collect()
}

/// Grava um resultado em arquivo de texto na Área de Trabalho (ou em
/// Documentos) e devolve o caminho.
fn save_report(name: &str, text: &str) -> Result<String, String> {
    let dir = user_dirs(&["Desktop", "OneDrive\\Desktop", "Documents"]).into_iter().next().map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let path = dir.join(format!("MortalBow-{name}-{}.txt", now()));
    std::fs::write(&path, text.replace('\n', "\r\n")).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

/// Onde a interface guarda "até quando o usuário já viu os alertas". É só
/// conveniência de tela: não muda a proteção.
fn seen_path() -> PathBuf {
    match std::env::var("LOCALAPPDATA") {
        Ok(d) if !d.is_empty() => PathBuf::from(d).join("MortalBow").join("visto.txt"),
        _ => std::env::temp_dir().join("mortalbow-visto.txt"),
    }
}

fn look_path() -> PathBuf {
    seen_path().with_file_name("aparencia.txt")
}

/// Idioma do sistema, como "pt-BR".
fn system_locale() -> String {
    #[cfg(windows)]
    {
        mb_win::util::user_locale()
    }
    #[cfg(not(windows))]
    {
        std::env::var("MORTALBOW_LANG").or_else(|_| std::env::var("LANG")).unwrap_or_default()
    }
}

/// Aplica o idioma: a escolha gravada ("auto" segue o Windows).
fn apply_lang(pref: &str) {
    mb_core::i18n::set_lang(mb_core::i18n::choose(pref, &system_locale()));
    #[cfg(windows)]
    mb_win::tray::set_texts(&t("Abrir o MortalBow"), &t("Sair"), &t("MortalBow — protegendo este computador"));
}

/// Lê a aparência gravada (tema, fundo em movimento, idioma, aviso de versão)
/// e aplica. Devolve (o fundo se move?, idioma escolhido, procurar versão nova?).
/// Arquivo ausente ou estranho: padrão (aviso de versão desligado).
fn load_look() -> (bool, String, bool) {
    let text = std::fs::read_to_string(look_path()).unwrap_or_default();
    let lang = mb_core::i18n::saved_in(&text);
    apply_lang(&lang);
    let (mut animate, mut updates) = (true, false);
    for line in text.lines().take(8) {
        match line.split_once('=') {
            Some(("tema", id)) => {
                // Fora do Windows o tema pode ter sido forçado para conferir telas.
                if cfg!(windows) || std::env::var("MORTALBOW_UI_TEMA").is_err() {
                    if let Some(i) = theme::index_of(id) {
                        theme::set_theme(i);
                    }
                }
            }
            Some(("fundo_animado", v)) => animate = v.trim() != "nao",
            Some(("atualizacoes", v)) => updates = v.trim() == "sim",
            _ => {}
        }
    }
    (animate, lang, updates)
}

fn save_look(animate: bool, lang: &str, updates: bool) {
    let p = look_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(p, format!("tema={}\nfundo_animado={}\nidioma={}\natualizacoes={}\n", THEMES[theme::current()].id, if animate { "sim" } else { "nao" }, lang, if updates { "sim" } else { "nao" }));
}

/// Repositório usado pelo aviso de versão nova. Vazio: a opção não aparece.
fn repo() -> &'static str {
    // Fora do Windows (só para conferir as telas) dá para simular um.
    #[cfg(not(windows))]
    if let Ok(r) = std::env::var("MORTALBOW_UI_REPO") {
        return Box::leak(r.into_boxed_str());
    }
    mb_core::release::REPO
}

fn release_state_path() -> PathBuf {
    seen_path().with_file_name("atualizacao.txt")
}

/// Pergunta ao GitHub qual é a última versão (no máximo uma vez por dia,
/// salvo `force`) e põe em `newer` se for mais nova que esta. Roda numa
/// linha separada, sem privilégio; só lê o número da versão e o link.
fn check_updates(newer: Arc<Mutex<Option<release::Latest>>>, force: bool, ctx: egui::Context) {
    let repo = repo();
    let Some(api) = release::api_path(repo) else { return };
    std::thread::spawn(move || {
        let path = release_state_path();
        let mut state = release::State::parse(&std::fs::read_to_string(&path).unwrap_or_default(), repo);
        let now = now();
        if force || release::due(state.last_check, now) {
            #[cfg(windows)]
            let got = mb_win::net::https_get(release::API_HOST, &api, &format!("MortalBow/{}", release::CURRENT), "application/vnd.github+json", release::MAX_BODY).and_then(|b| release::parse_latest(&b, repo));
            #[cfg(not(windows))]
            let got: Result<release::Latest, String> = {
                let _ = &api;
                std::env::var("MORTALBOW_UI_NOVA_VERSAO").map(|v| release::Latest { url: format!("https://github.com/{repo}/releases/tag/v{v}"), version: v }).map_err(|_| "sem rede".to_string())
            };
            state.last_check = Some(now);
            if let Ok(l) = got {
                state.latest = Some(l);
            }
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&path, state.to_text());
        }
        if let Some(l) = state.latest.filter(|l| l.is_newer_than(release::CURRENT)) {
            *lock(&newer) = Some(l);
            ctx.request_repaint();
        }
    });
}

fn speed_path() -> PathBuf {
    seen_path().with_file_name("velocidade.txt")
}

/// Bytes por segundo da última verificação grande neste computador; sem
/// medida ainda, um chute conservador (60 MB/s).
fn scan_speed() -> f64 {
    std::fs::read_to_string(speed_path()).ok().and_then(|s| s.trim().parse::<f64>().ok()).filter(|v| *v > 1e6).unwrap_or(60e6)
}

/// Discos fixos: (raiz, bytes em uso). Fora do Windows, só a raiz, sem tamanho.
fn fixed_drives() -> Vec<(String, Option<u64>)> {
    #[cfg(windows)]
    {
        mb_win::util::fixed_drives().into_iter().map(|(r, used)| (r, Some(used))).collect()
    }
    #[cfg(not(windows))]
    {
        vec![("/".to_string(), None)]
    }
}

/// "menos de 1 min", "12 min", "1 h 20 min".
fn human_time(secs: f64) -> String {
    let m = (secs / 60.0).round() as u64;
    match m {
        0 => "menos de 1 min".to_string(),
        1..=59 => format!("{m} min"),
        _ if m.is_multiple_of(60) => format!("{} h", m / 60),
        _ => format!("{} h {} min", m / 60, m % 60),
    }
}

fn human_size(bytes: u64) -> String {
    let gb = bytes as f64 / (1u64 << 30) as f64;
    if gb >= 10.0 {
        format!("{gb:.0} GB")
    } else if gb >= 1.0 {
        format!("{gb:.1} GB")
    } else {
        format!("{:.0} MB", bytes as f64 / (1u64 << 20) as f64)
    }
}

/// Opção de verificação: ícone, cor, nome, explicação, pastas e tamanho total.
type ScanOption<'a> = (Icon, egui::Color32, &'a str, &'a str, Vec<String>, Option<u64>);

#[derive(Default)]
struct ScanState {
    running: bool,
    started: Option<Instant>,
    label: String,
    findings: Vec<(String, JsonFinding)>,
    /// Andamento: arquivos e bytes já vistos; total esperado, se conhecido.
    files: u64,
    bytes: u64,
    total_bytes: Option<u64>,
    summary: Option<Summary>,
    error: Option<String>,
    cancelled: bool,
    child: Option<std::process::Child>,
}

fn lock<T>(s: &Mutex<T>) -> MutexGuard<'_, T> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// Roda `mortalbow scan --json` em segundo plano e vai enchendo `state`.
fn start_scan(state: &Arc<Mutex<ScanState>>, label: &str, paths: Vec<String>, total_bytes: Option<u64>, ctx: egui::Context) {
    use std::io::BufRead;
    use std::process::Stdio;
    let mut st = lock(state);
    *st = ScanState { label: label.to_string(), total_bytes, ..Default::default() };
    let Some(exe) = cli_path() else {
        st.error = Some("Não achei o programa mortalbow.exe ao lado da interface. Reinstale o MortalBow.".into());
        return;
    };
    let mut cmd = quiet_command(&exe);
    cmd.arg("scan").arg("--json").arg("--").args(&paths).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            st.error = Some(format!("Não consegui iniciar a verificação: {e}"));
            return;
        }
    };
    let Some(out) = child.stdout.take() else { return };
    st.running = true;
    st.started = Some(Instant::now());
    st.child = Some(child);
    drop(st);
    let state = state.clone();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let mut st = lock(&state);
            match parse_scan_line(&line) {
                Some(ScanLine::File { path, findings }) => st.findings.extend(findings.into_iter().map(|f| (path.clone(), f))),
                Some(ScanLine::Progress { files, bytes }) => {
                    st.files = files;
                    st.bytes = bytes;
                }
                Some(ScanLine::Summary(s)) => st.summary = Some(s),
                None => {}
            }
            drop(st);
            ctx.request_repaint();
        }
        let mut st = lock(&state);
        if let Some(mut c) = st.child.take() {
            let _ = c.wait();
        }
        st.running = false;
        // Guarda a velocidade medida, para a próxima estimativa ser melhor.
        if let (Some(t0), true) = (st.started, st.bytes > (1 << 30) && st.summary.is_some()) {
            let secs = t0.elapsed().as_secs_f64().max(1.0);
            let _ = std::fs::write(speed_path(), format!("{:.0}", st.bytes as f64 / secs));
        }
        if st.summary.is_none() && !st.cancelled && st.error.is_none() {
            st.error = Some("A verificação parou antes de terminar. Tente de novo.".into());
        }
        drop(st);
        ctx.request_repaint();
    });
}

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Good,
    Warn,
    Bad,
}

impl Tone {
    fn fill(self) -> egui::Color32 {
        match self {
            Tone::Good => c().green,
            Tone::Warn => c().orange,
            Tone::Bad => c().red,
        }
    }
    fn text(self) -> egui::Color32 {
        match self {
            Tone::Good => c().green_text,
            Tone::Warn => c().orange_text,
            Tone::Bad => c().red_text,
        }
    }
}

/// Estado geral, na ordem do mais grave para o menos.
struct Health {
    tone: Tone,
    /// Uma ou duas palavras, para a etiqueta do cabeçalho.
    short: &'static str,
    headline: String,
    sub: String,
    /// Botão que resolve: (texto, comando).
    fix: Option<(&'static str, Vec<&'static str>)>,
}

/// Pergunta de confirmação aberta.
enum Ask {
    /// Tentaram fechar a janela com uma verificação em andamento.
    CloseWhileScanning,
    /// Corrigir a configuração do Windows: a lista do que será feito.
    FixAll(Vec<String>),
    CutInternet,
    DeleteQuarantined { id: String, name: String },
    /// Prender de uma vez tudo o que é ameaça confirmada.
    QuarantineConfirmed(Vec<String>),
    /// Quarentena de arquivo de programa instalado ou do Windows.
    QuarantineInstalled(String),
    /// Driver vulnerável que pertence a um programa instalado.
    DriverAdvice(String),
}

/// Ameaça confirmada: o arquivo é idêntico a um malware conhecido.
fn confirmed(f: &JsonFinding) -> bool {
    f.code == "malware.hash"
}

/// Pastas de programas instalados e do Windows (ex.: `C:\Program Files (x86)\...`).
fn installed_area(path: &str) -> bool {
    let p = path.to_lowercase().replace('/', "\\");
    let rest = p.get(2..).unwrap_or("");
    p.as_bytes().get(1) == Some(&b':') && ["\\program files\\", "\\program files (x86)\\", "\\windows\\", "\\programdata\\"].iter().any(|d| rest.starts_with(d))
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[derive(Clone, Copy, PartialEq)]
enum Filter {
    Alerts,
    All,
}

/// Ícone e cor do nível de um alerta.
fn level_icon(l: Level) -> (Icon, egui::Color32) {
    match l {
        Level::Critical | Level::High => (Icon::Alert, c().red),
        Level::Medium => (Icon::Alert, c().orange),
        Level::Low => (Icon::Info, c().blue),
        Level::Info => (Icon::Info, c().gray),
    }
}

struct App {
    dirs: Dirs,
    snap: Snapshot,
    last: Instant,
    page: Page,
    adv: Adv,
    logo: egui::TextureHandle,
    bg: Backdrop,
    /// Fundo em movimento ligado (escolha do usuário).
    animate: bool,
    /// Folha de aparência aberta.
    appearance: bool,
    /// Idioma escolhido: "auto" ou o código ("en", "pt"...).
    lang_pref: String,
    /// Procurar versão nova no GitHub (desligado por padrão).
    updates: bool,
    /// Versão nova encontrada (o aviso aparece no topo).
    newer: Arc<Mutex<Option<release::Latest>>>,
    seen: u64,
    filter: Filter,
    scan: Arc<Mutex<ScanState>>,
    scan_path: String,
    scan_custom: bool,
    new_rule: String,
    audit_out: String,
    message: String,
    message_at: Instant,
    ask: Option<Ask>,
    /// Alerta aberto na folha de detalhes.
    detail: Option<Entry>,
    /// Interruptor aguardando o Windows aplicar (nome, quando).
    waiting: Option<(String, Instant)>,
    /// Página atual de cada lista: histórico, quarentena, achados, regras.
    pages: [usize; 5],
    /// Resultado da auditoria de extensões (lista com ações).
    exts: Vec<ExtItem>,
    exts_view: bool,
    ext_detail: Option<ExtItem>,
    /// A pessoa já confirmou que quer fechar mesmo cancelando a verificação.
    close_ok: bool,
    /// O ícone da bandeja está ativo: fechar a janela só a esconde.
    tray: bool,
    /// Já avisamos (uma vez) que o programa continua na bandeja.
    #[cfg_attr(not(windows), allow(dead_code))]
    tray_hinted: bool,
    /// Quando reler a auditoria depois de pedir as correções.
    audit_refresh: Option<Instant>,
    /// Tela que estava à mostra no quadro anterior (para animar a troca).
    shown: Page,
    /// Quando a última verificação terminou (anima o resultado).
    scan_done: Option<Instant>,
    scan_was_running: bool,
    /// Tela de desinstalação (aberta pelo Windows em "Aplicativos instalados").
    uninstall: bool,
    purge: bool,
}

const PG_HIST: usize = 0;
const PG_QUAR: usize = 1;
const PG_SCAN: usize = 2;
const PG_RULES: usize = 3;
const PG_EXT: usize = 4;

impl App {
    fn new(cc: &eframe::CreationContext<'_>, uninstall: bool) -> App {
        theme::apply(&cc.egui_ctx);
        let logo = cc.egui_ctx.load_texture("logo", egui::ColorImage::from_rgba_unmultiplied([256, 256], LOGO_256), egui::TextureOptions { mipmap_mode: Some(egui::TextureFilter::Linear), ..egui::TextureOptions::LINEAR });
        let bg = Backdrop::default();
        let (animate, lang_pref, updates) = load_look();
        let newer = Arc::new(Mutex::new(None));
        if updates && !uninstall {
            check_updates(newer.clone(), false, cc.egui_ctx.clone());
        }
        let dirs = Dirs::detect();
        let seen = std::fs::read_to_string(seen_path()).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        // `--pagina <nome>` abre direto numa tela (útil para atalhos).
        let args: Vec<String> = std::env::args().collect();
        let page = match args.iter().position(|a| a == "--pagina").and_then(|i| args.get(i + 1)).map(|s| s.as_str()) {
            Some("verificar") => Page::Verificar,
            Some("protecoes") => Page::Protecao,
            Some("quarentena") => Page::Quarentena,
            Some("historico") => Page::Historico,
            Some("avancado" | "auditorias") => Page::Avancado,
            _ => Page::Inicio,
        };
        let adv = if args.iter().any(|a| a == "auditorias") { Adv::Auditoria } else { Adv::Firewall };
        let scan = Arc::new(Mutex::new(ScanState::default()));
        // Fora do Windows (só para conferir as telas): começa uma verificação
        // ao abrir. Formato: "<pasta>[;<pasta>...]" ou "...|<bytes totais>".
        #[cfg(not(windows))]
        if let Ok(v) = std::env::var("MORTALBOW_UI_SCAN") {
            let (paths, total) = match v.split_once('|') {
                Some((p, t)) => (p.to_string(), t.parse().ok()),
                None => (v, None),
            };
            start_scan(&scan, "Computador inteiro", paths.split(';').map(str::to_string).collect(), total, cc.egui_ctx.clone());
        }
        // Fora do Windows (só para conferir as telas): abre a auditoria de
        // extensões já carregada; "detalhe" abre também a folha do 1º item.
        #[allow(unused_mut)]
        let (mut exts, mut ext_detail): (Vec<ExtItem>, Option<ExtItem>) = (Vec::new(), None);
        #[cfg(not(windows))]
        if let Ok(v) = std::env::var("MORTALBOW_UI_EXT") {
            exts = run_read(&["extensions", "--json"]).lines().filter_map(ExtItem::parse).collect();
            if v == "detalhe" {
                ext_detail = exts.first().cloned();
            }
        }
        let exts_view = !exts.is_empty();
        // Bandeja: só na janela principal, no Windows.
        #[cfg(windows)]
        let tray = !uninstall && {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            let hwnd = match cc.window_handle().map(|h| h.as_raw()) {
                Ok(RawWindowHandle::Win32(w)) => w.hwnd.get(),
                _ => 0,
            };
            let ctx = cc.egui_ctx.clone();
            let ok = mb_win::tray::start(hwnd, Box::new(move || ctx.request_repaint())).is_ok();
            apply_lang(&lang_pref);
            ok
        };
        #[cfg(not(windows))]
        let tray = false;
        let appearance = cfg!(not(windows)) && std::env::var("MORTALBOW_UI_APARENCIA").is_ok();
        App { snap: snapshot(&dirs), dirs, last: Instant::now(), page, adv, logo, bg, animate, appearance, lang_pref, updates, newer, seen, filter: Filter::Alerts, scan, scan_path: String::new(), scan_custom: false, new_rule: String::new(), audit_out: String::new(), message: String::new(), message_at: Instant::now(), ask: None, detail: None, waiting: None, pages: [0; 5], exts, exts_view, ext_detail, close_ok: false, tray, tray_hinted: false, audit_refresh: None, shown: page, scan_done: None, scan_was_running: false, uninstall, purge: false }
    }

    fn say(&mut self, text: String) {
        self.message = text;
        self.message_at = Instant::now();
    }

    fn act(&mut self, args: &[&str]) {
        match run_admin(args) {
            Ok(()) => self.say("Pedido enviado. Se o Windows perguntar, confirme.".to_string()),
            Err(e) => self.say(format!("Não foi feito: {e}")),
        }
        // Força releitura logo.
        self.last = Instant::now() - Duration::from_millis(1500);
    }

    fn mark_seen(&mut self) {
        self.seen = now();
        let p = seen_path();
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(p, self.seen.to_string());
    }

    /// Alertas importantes que o usuário ainda não marcou como vistos.
    /// "Isolamento" é ação do próprio usuário, não ameaça.
    fn pending(&self) -> Vec<Entry> {
        self.snap.events.iter().rev().filter(|e| e.level >= Level::High && e.time > self.seen && e.code != "isolamento").cloned().collect()
    }

    fn zone_on(&self, name: &str) -> bool {
        self.snap.state.zones.iter().any(|z| z.0 == name)
    }

    fn health(&self) -> Health {
        let cfg = &self.snap.state.config;
        let pend = self.pending();
        match self.snap.service {
            None => Health { tone: Tone::Bad, short: "Não instalado", headline: "O MortalBow não está instalado por completo".into(), sub: "A proteção em tempo real não existe neste computador. Abra o instalador de novo.".into(), fix: None },
            Some(false) => Health { tone: Tone::Bad, short: "Desligado", headline: "A proteção está desligada".into(), sub: "Ninguém está vigiando o computador agora. Os bloqueios da internet continuam valendo.".into(), fix: Some(("Ligar a proteção", vec!["start"])) },
            Some(true) if cfg.isolate => Health { tone: Tone::Warn, short: "Internet cortada", headline: "A internet está cortada".into(), sub: "Toda a rede deste computador foi cortada. Nada entra nem sai.".into(), fix: Some(("Religar a internet", vec!["isolate", "off"])) },
            Some(true) if !pend.is_empty() => {
                let worst = pend.iter().map(|e| e.level).max().unwrap_or(Level::High);
                let n = pend.len();
                Health { tone: if worst == Level::Critical { Tone::Bad } else { Tone::Warn }, short: "Atenção", headline: if n == 1 { "1 alerta precisa da sua atenção".into() } else { format!("{n} alertas precisam da sua atenção") }, sub: "Clique em um alerta ao lado para ver o que foi encontrado e o que fazer.".into(), fix: None }
            }
            Some(true) => Health { tone: Tone::Good, short: "Protegido", headline: "Você está protegido".into(), sub: "O MortalBow está vigiando o computador. Nenhum problema encontrado.".into(), fix: None },
        }
    }

    /// Linha de alerta (clicar abre os detalhes).
    fn alert_row(&mut self, ui: &mut egui::Ui, rect: egui::Rect, e: &Entry, last: bool) {
        let (icon, color) = level_icon(e.level);
        let sub = e.detail.lines().next().unwrap_or("");
        let when = ago(now(), e.time);
        let r = row(ui, rect, RowSpec::new(&e.title, sub).icon(icon, color).trailing(74.0).clickable().last(last), |ui| {
            chevron(ui);
            ui.label(caption(&when));
        });
        if r.clicked() {
            self.detail = Some(e.clone());
        }
    }

    fn inicio(&mut self, ui: &mut egui::Ui, area: egui::Rect, two: bool) {
        let h = self.health();
        let pend = self.pending();
        let (hero, rest) = top(area, 192.0);
        let (prot, quick, act) = if two {
            let [a, b, d] = cols(rest, [0.9, 1.12, 1.2]);
            (a, b, d)
        } else {
            let (a, r) = top(rest, 300.0);
            let (b, d) = top(r, 230.0);
            (a, b, d)
        };
        let mut go: Option<Page> = None;
        let mut run: Option<Vec<&'static str>> = None;
        let mut seen = false;
        let mut scan: Option<(&'static str, Vec<String>)> = None;

        // Estado geral: emblema da marca com anel e selo na cor do estado, ao
        // lado da palavra grande. O grupo inteiro fica centralizado.
        let p = ui.painter().clone();
        let word = p.layout_no_wrap(t(h.short), f_light(54.0), if h.tone == Tone::Good { c().label } else { h.tone.text() });
        let line = if h.tone == Tone::Good { &h.sub } else { &h.headline };
        const EM: f32 = 84.0;
        const GAP_X: f32 = 22.0;
        let max_text = (hero.width() - EM - GAP_X - 20.0).max(120.0);
        let sub = one_line(&p, line, f_regular(14.5), c().label2, max_text);
        let text_w = word.size().x.max(sub.size().x).min(max_text);
        let group_w = EM + GAP_X + text_w;
        let block_h = hero.height() - 76.0; // o resto é da barra de ação
        let cy = hero.top() + block_h / 2.0;
        let x0 = hero.center().x - group_w / 2.0;
        let em = egui::Rect::from_center_size(egui::pos2(x0 + EM / 2.0, cy), egui::Vec2::splat(EM));
        // Onda suave saindo do anel enquanto está tudo bem e a janela em uso.
        let pulse = if h.tone == Tone::Good && ui.ctx().input(|i| i.focused) {
            ui.ctx().request_repaint_after(Duration::from_millis(33));
            ((ui.input(|i| i.time) as f32) / 2.6).fract()
        } else {
            0.0
        };
        emblem_at(&p, &self.logo, em, h.tone.fill(), Some(if h.tone == Tone::Good { Icon::Check } else { Icon::Alert }), pulse);
        let tx = em.right() + GAP_X;
        let (wh, sh) = (word.size().y, sub.size().y);
        let top_y = cy - (wh + sh) / 2.0 + 2.0;
        p.galley(egui::pos2(tx, top_y.round()), word, c().label);
        p.galley(egui::pos2(tx + 2.0, (top_y + wh - 2.0).round()), sub, c().label2);
        let bar_w = hero.width().min(600.0);
        let bar = egui::Rect::from_center_size(egui::pos2(hero.center().x, hero.bottom() - 34.0), egui::vec2(bar_w, 50.0));
        match &h.fix {
            Some((label, cmd)) => {
                if action_bar(ui, bar, Icon::Shield, label, "Resolver agora") {
                    run = Some(cmd.clone());
                }
            }
            None => {
                if action_bar(ui, bar, Icon::Search, "Verificar o computador agora", "Verificação rápida") {
                    scan = Some(("Verificação rápida", user_dirs(&["Downloads", "Desktop"])));
                }
            }
        }

        // Proteções, em resumo.
        let cfg = self.snap.state.config.clone();
        let on = self.snap.service == Some(true);
        let bad_ips = self.zone_on(ZONE_BAD_IPS);
        let rows: [(Icon, egui::Color32, &str, bool, String); 4] = [
            (Icon::Shield, c().green, "Tempo real", on, if on { "Ligada".into() } else { "Desligada".into() }),
            (Icon::Globe, c().blue, "Internet", bad_ips, if bad_ips { "Bloqueando".into() } else { "Desligado".into() }),
            (Icon::Folder, c().purple, "Downloads", on && !cfg.watch_dirs.is_empty(), if cfg.watch_dirs.is_empty() { "Sem pasta".into() } else if on { "Vigiando".into() } else { "Parado".into() }),
            (Icon::Lock, c().orange, "Anti-sequestro", !cfg.protect_dirs.is_empty(), if cfg.protect_dirs.is_empty() { "Desligada".into() } else { "Protegendo".into() }),
        ];
        let inner = pane(ui, prot, "Sua proteção");
        if pane_action(ui, prot, "Ajustar") {
            go = Some(Page::Protecao);
        }
        let rh = (inner.height() / 4.0).clamp(40.0, 66.0);
        for (i, (icon, color, name, ok, state)) in rows.iter().enumerate() {
            // Em cartão estreito fica só a bolinha (o estado vai na dica).
            let roomy = inner.width() >= 300.0;
            row(ui, slot(inner, i, rh), RowSpec::new(name, "").icon(*icon, if *ok { *color } else { c().gray }).trailing(if roomy { 96.0 } else { 16.0 }), |ui| {
                if roomy {
                    ui.label(RichText::new(t(state)).font(f_medium(12.5)).color(if *ok { c().label2 } else { c().label3 }));
                }
                dot(ui, if *ok { c().green } else { c().label3 });
            })
            .on_hover_text(t(state));
        }

        // Ações rápidas.
        let inner = pane(ui, quick, "Ações rápidas");
        let tiles: [(Icon, egui::Color32, &str, bool); 6] = [
            (Icon::Bolt, c().green, "Verificar", false),
            (Icon::Doc, c().blue, "Documentos", false),
            (Icon::Wifi, c().purple, "Wi-Fi público", cfg.stealth),
            (Icon::Box, c().orange, "Quarentena", false),
            (Icon::Clock, c().gray, "Histórico", false),
            (Icon::Alert, c().red, if cfg.isolate { "Religar rede" } else { "Cortar rede" }, cfg.isolate),
        ];
        const TG: f32 = 8.0;
        let (tw, th) = ((inner.width() - 2.0 * TG) / 3.0, ((inner.height() - TG) / 2.0).min(190.0));
        let mut clicked: Option<usize> = None;
        for (i, (icon, color, label, active)) in tiles.iter().enumerate() {
            let r = egui::Rect::from_min_size(egui::pos2(inner.left() + (i % 3) as f32 * (tw + TG), inner.top() + (i / 3) as f32 * (th + TG)), egui::vec2(tw, th));
            if tile(ui, r, *icon, *color, label, *active).clicked() {
                clicked = Some(i);
            }
        }
        match clicked {
            Some(0) => scan = Some(("Verificação rápida", user_dirs(&["Downloads", "Desktop"]))),
            Some(1) => scan = Some(("Meus documentos", user_dirs(&["Documents", "Pictures", "Videos"]))),
            Some(2) => run = Some(if cfg.stealth { vec!["stealth", "off"] } else { vec!["stealth", "on"] }),
            Some(3) => go = Some(Page::Quarentena),
            Some(4) => go = Some(Page::Historico),
            Some(5) if cfg.isolate => run = Some(vec!["isolate", "off"]),
            Some(5) => self.ask = Some(Ask::CutInternet),
            _ => {}
        }

        // Atividade.
        let shown: Vec<Entry> = if pend.is_empty() { self.snap.events.iter().rev().filter(|e| e.level >= Level::Medium).cloned().collect() } else { pend.clone() };
        let inner = pane(ui, act, if pend.is_empty() { "Atividade recente" } else { "Precisa da sua atenção" });
        if pend.is_empty() {
            if pane_action(ui, act, "Ver tudo") {
                go = Some(Page::Historico);
            }
        } else if pane_action(ui, act, "Já vi") {
            seen = true;
        }
        if shown.is_empty() {
            empty(ui, inner, Icon::Check, "Tudo tranquilo", "Nenhum alerta até agora.");
        } else {
            let n = ((inner.height() / ROW).floor().max(1.0) as usize).min(shown.len());
            for (i, e) in shown.iter().take(n).enumerate() {
                self.alert_row(ui, slot(inner, i, ROW), e, i + 1 == n);
            }
        }

        if seen {
            self.mark_seen();
        }
        if let Some(cmd) = run {
            self.act(&cmd);
        }
        if let Some((name, paths)) = scan {
            if paths.is_empty() {
                self.say("Não achei essas pastas neste computador.".into());
            } else if !lock(&self.scan).running {
                self.pages[PG_SCAN] = 0;
                start_scan(&self.scan, name, paths, None, ui.ctx().clone());
            }
            go = Some(Page::Verificar);
        }
        if let Some(p) = go {
            self.page = p;
        }
    }

    fn verificar(&mut self, ui: &mut egui::Ui, area: egui::Rect, two: bool) {
        let (left, right) = if two {
            let [l, r] = cols(area, [1.0, 1.2]);
            (l, r)
        } else {
            top(area, 370.0)
        };
        let st = lock(&self.scan);
        let running = st.running;
        let elapsed = st.started.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        let label = st.label.clone();
        // Mais grave primeiro; a ordem de chegada desempata.
        let mut findings = st.findings.clone();
        findings.sort_by_key(|(_, f)| std::cmp::Reverse(f.level));
        let summary = st.summary.clone();
        let error = st.error.clone();
        let cancelled = st.cancelled;
        drop(st);

        let (bytes, files, total_bytes) = {
            let st = lock(&self.scan);
            (st.bytes, st.files, st.total_bytes)
        };
        let mut start: Option<(&str, Vec<String>, Option<u64>)> = None;
        let mut cancel = false;
        let mut ask: Option<Ask> = None;
        let mut copied: Option<String> = None;
        // Computador inteiro: todos os discos fixos, com o tamanho em uso e uma
        // estimativa de tempo pela velocidade medida da última vez.
        let drives = fixed_drives();
        let used: Option<u64> = drives.iter().map(|d| d.1).sum::<Option<u64>>().filter(|v| *v > 0);
        let whole = match used {
            Some(u) => format!("{} em {} disco(s) · cerca de {}", human_size(u), drives.len(), human_time(u as f64 / scan_speed())),
            None => "Todos os discos. Pode levar mais de uma hora.".to_string(),
        };
        let opts: [ScanOption<'_>; 3] = [
            (Icon::Bolt, c().green, "Verificação rápida", "Arquivos baixados e área de trabalho. Poucos minutos.", user_dirs(&["Downloads", "Desktop"]), None),
            (Icon::Doc, c().blue, "Meus documentos", "Documentos, imagens e vídeos.", user_dirs(&["Documents", "Pictures", "Videos"]), None),
            (Icon::Drive, c().purple, "Computador inteiro", &whole, drives.iter().map(|d| d.0.clone()).collect(), used),
        ];
        let inner = pane(ui, left, "O que verificar");
        let vh = ((inner.height() - 70.0) / 4.0).clamp(ROW, 78.0);
        ui.add_enabled_ui(!running, |ui| {
            for (i, (icon, color, name, desc, paths, total)) in opts.into_iter().enumerate() {
                if row(ui, slot(inner, i, vh), RowSpec::new(name, desc).icon(icon, color).trailing(20.0).clickable(), chevron).clicked() && !paths.is_empty() && !running {
                    start = Some((name, paths, total));
                }
            }
            if row(ui, slot(inner, 3, vh), RowSpec::new("Outra pasta", "Escolha uma pasta específica.").icon(Icon::Folder, c().gold).trailing(20.0).clickable().last(true), chevron).clicked() {
                self.scan_custom = !self.scan_custom;
            }
            if self.scan_custom {
                let field = egui::Rect::from_min_size(egui::pos2(inner.left(), inner.top() + 4.0 * vh + 6.0), egui::vec2(inner.width(), 36.0));
                at(ui, field, egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let p = self.scan_path.trim().to_string();
                    if ui.add_enabled_ui(!p.is_empty(), |ui| gray(ui, "Verificar")).inner.clicked() {
                        if PathBuf::from(&p).exists() {
                            start = Some(("pasta escolhida", vec![p], None));
                        } else {
                            self.message = "Essa pasta não existe. Confira o caminho.".into();
                            self.message_at = Instant::now();
                        }
                    }
                    ui.add(egui::TextEdit::singleline(&mut self.scan_path).hint_text(t("C:\\caminho\\da\\pasta")).desired_width(ui.available_width()).margin(egui::Margin::symmetric(12, 9)));
                });
            }
        });
        let note = egui::Rect::from_min_max(egui::pos2(inner.left(), inner.bottom() - 18.0), inner.max);
        at(ui, note, egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.add(egui::Label::new(caption("Você pode continuar usando o computador durante a verificação.")).truncate());
        });

        let mut quarantine: Option<usize> = None;
        let inner = pane(ui, right, "Resultado");
        if !running && !findings.is_empty() {
            let text = || {
                let v = &findings;
                let lines: Vec<String> = v.iter().map(|(p, f)| format!("[{}] {}\n    {}", f.level.label(), f.title, p)).collect();
                format!("MortalBow {} — resultado da verificação: {} item(ns)\n\n{}\n", mb_core::VERSION, v.len(), lines.join("\n"))
            };
            if pane_action(ui, right, "Copiar") {
                ui.ctx().copy_text(t(text()));
                copied = Some("Resultado copiado. Cole onde quiser com Ctrl+V.".to_string());
            }
            let left = egui::Rect::from_min_max(right.min, egui::pos2(right.right() - 76.0, right.bottom()));
            if pane_action(ui, left, "Salvar") {
                copied = Some(match save_report("verificacao", &t(text())) {
                    Ok(p) => format!("Salvo em {p}"),
                    Err(e) => format!("Não salvei: {e}"),
                });
            }
        }
        if running != self.scan_was_running {
            self.scan_was_running = running;
            self.scan_done = (!running).then(Instant::now);
        }
        if running {
            let mid = egui::Rect::from_center_size(inner.center(), egui::vec2(inner.width().min(420.0), 190.0));
            at(ui, mid, egui::Layout::top_down(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                spinner_ring(ui, 46.0);
                ui.add_space(14.0);
                ui.label(sb(&format!("Verificando: {label}"), 16.0));
                ui.add_space(4.0);
                // Com o tamanho total conhecido: porcentagem e tempo restante
                // pela velocidade real desta verificação (a partir de 5 s).
                let frac = total_bytes.filter(|t| *t > 0).map(|t| (bytes as f64 / t as f64).min(0.99) as f32);
                let line = match (total_bytes, elapsed >= 5 && bytes > 0) {
                    (Some(t), true) => {
                        let rate = bytes as f64 / elapsed as f64;
                        let left = t.saturating_sub(bytes) as f64 / rate;
                        format!("{:.0}% · {} de {} · faltam cerca de {}", frac.unwrap_or(0.0) * 100.0, human_size(bytes), human_size(t), human_time(left))
                    }
                    (Some(t), false) => format!("Calculando o tempo... {} para verificar.", human_size(t)),
                    (None, _) => format!("{files} arquivos verificados em {} min {:02} s.", elapsed / 60, elapsed % 60),
                };
                ui.label(secondary(&line));
                ui.add_space(14.0);
                match frac {
                    Some(f) => progress(ui, 260.0, f),
                    None => shimmer(ui, 220.0),
                }
                ui.add_space(16.0);
                if gray(ui, "Parar a verificação").clicked() {
                    cancel = true;
                }
            });
        } else if let Some(e) = &error {
            empty(ui, inner, Icon::Alert, "A verificação não terminou", e);
        } else if cancelled {
            empty(ui, inner, Icon::Info, "Verificação interrompida", "Você parou a verificação antes do fim.");
        } else if let Some(s) = &summary {
            if findings.is_empty() {
                let mut text = format!("{} arquivos verificados em {label}.", s.files);
                if s.errors > 0 {
                    text.push_str(&format!(" {} não puderam ser lidos.", s.errors));
                }
                let center = inner.center() - egui::vec2(0.0, 26.0);
                let t = self.scan_done.map(|d| d.elapsed().as_secs_f32() / 0.7).unwrap_or(1.0).min(1.0);
                if t < 1.0 {
                    ui.ctx().request_repaint();
                }
                check_pop(ui.painter(), center, t);
                ui.painter().text(center + egui::vec2(0.0, 50.0), egui::Align2::CENTER_CENTER, theme::t("Nenhuma ameaça encontrada"), f_semibold(16.0), c().green_text);
                at(ui, egui::Rect::from_center_size(center + egui::vec2(0.0, 84.0), egui::vec2((inner.width() - 40.0).min(420.0), 44.0)), egui::Layout::top_down(egui::Align::Center), |ui| {
                    ui.label(secondary(&text));
                });
            } else {
                // "Prender os graves": vírus confirmado em qualquer lugar e alerta
                // alto fora das pastas do Windows e de programas instalados
                // (prender arquivo dali pode quebrar o programa dono).
                let sure: Vec<String> = {
                    let mut v: Vec<String> = findings.iter().filter(|(p, f)| confirmed(f) || (f.level >= Level::High && f.code != "driver.hash" && !installed_area(p))).map(|(p, _)| p.clone()).collect();
                    v.dedup();
                    v.truncate(100); // cabe em uma linha de comando
                    v
                };
                let (head, list) = top(inner, 38.0);
                at(ui, head, egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let serious = findings.iter().filter(|(_, f)| f.level >= Level::Medium).count();
                    dot(ui, if serious == 0 { c().green } else { c().orange });
                    let minor = findings.len() - serious;
                    let head = match serious {
                        0 => "Nada grave".to_string(),
                        1 => "1 item para você ver".to_string(),
                        n => format!("{n} itens para você ver"),
                    };
                    ui.label(sb(&head, 16.0).color(if serious == 0 { c().green_text } else { c().orange_text }));
                    let tail = if minor > 0 { format!("· {minor} leve(s) · {} arquivos", s.files) } else { format!("· {} arquivos verificados", s.files) };
                    if sure.is_empty() {
                        ui.label(caption(&tail));
                    } else {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if filled(ui, &format!("Prender os graves ({})", sure.len())).on_hover_text(t("Manda de uma vez para a quarentena os vírus confirmados e os alertas altos. Arquivos do Windows e de programas instalados ficam de fora. Dá para devolver depois.")).clicked() {
                                ask = Some(Ask::QuarantineConfirmed(sure.clone()));
                            }
                        });
                    }
                });
                let (first, n) = paginate(ui, list, findings.len(), ROW, &mut self.pages[PG_SCAN]);
                for (k, (path, f)) in findings.iter().enumerate().skip(first).take(n) {
                    let (icon, color) = level_icon(f.level);
                    let installed = installed_area(path);
                    let r = row(ui, slot(list, k - first, ROW), RowSpec::new(&f.title, path).icon(icon, color).trailing(118.0).last(k + 1 == first + n), |ui| {
                        if f.code == "driver.hash" && installed {
                            // Prender o .sys quebraria o programa dono dele.
                            if gray(ui, "O que fazer").clicked() {
                                ask = Some(Ask::DriverAdvice(path.clone()));
                            }
                        } else if gray(ui, "Quarentena").on_hover_text(t("O arquivo fica preso e não consegue rodar. Dá para devolver depois.")).clicked() {
                            if installed && !confirmed(f) {
                                ask = Some(Ask::QuarantineInstalled(path.clone()));
                            } else {
                                quarantine = Some(k);
                            }
                        }
                    });
                    if !f.fix.is_empty() {
                        r.on_hover_text(t(&f.fix));
                    }
                }
            }
        } else {
            empty(ui, inner, Icon::Search, "Nenhuma verificação ainda", "Escolha o que verificar. O resultado aparece aqui.");
        }

        if cancel {
            let mut st = lock(&self.scan);
            st.cancelled = true;
            if let Some(ch) = st.child.as_mut() {
                let _ = ch.kill();
            }
        }
        if let Some((name, paths, total)) = start {
            self.pages[PG_SCAN] = 0;
            start_scan(&self.scan, name, paths, total, ui.ctx().clone());
        }
        if ask.is_some() {
            self.ask = ask;
        }
        if let Some(m) = copied {
            self.say(m);
        }
        if let Some(i) = quarantine {
            let path = findings[i].0.clone();
            self.act(&["quarantine", "add", &path]);
            lock(&self.scan).findings.retain(|(p, _)| *p != path);
        }
    }

    fn protecao(&mut self, ui: &mut egui::Ui, area: egui::Rect, two: bool) {
        let cfg = self.snap.state.config.clone();
        let service = self.snap.service == Some(true);
        let docs = user_dirs(&["Documents"]).into_iter().next();
        let docs_on = docs.as_ref().is_some_and(|d| cfg.protect_dirs.iter().any(|p| p.eq_ignore_ascii_case(d)));
        let (bad_ips, telemetry) = (self.zone_on(ZONE_BAD_IPS), self.zone_on(ZONE_TELEMETRY));
        // As linhas crescem para ocupar a altura da janela (até um limite).
        const HEAD: f32 = 34.0 + 2.0 * PAD;
        let rh = if two { ((area.height() - 2.0 * HEAD - GAP) / 4.0).clamp(ROW, 84.0) } else { ROW };
        let h3 = 3.0 * rh + HEAD;
        let h2 = 2.0 * rh + HEAD;
        let h1 = rh + HEAD;
        let (p_prot, p_net, p_priv, p_em) = if two {
            let [l, r] = cols(area, [1.0, 1.0]);
            let (a, rest) = top(l, h3);
            let (d, _) = top(rest, h1);
            let (b, rest) = top(r, h2);
            let (cc, _) = top(rest, h2);
            (a, b, cc, d)
        } else {
            let (a, rest) = top(area, h3);
            let (b, rest) = top(rest, h2);
            let (cc, rest) = top(rest, h2);
            let (d, _) = top(rest, h1);
            (a, b, cc, d)
        };
        // Depois de um clique o estado leva alguns segundos para mudar: nesse
        // intervalo a linha mostra "aguardando" em vez de um estado inventado.
        if self.waiting.as_ref().is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(8)) {
            self.waiting = None;
        }
        let waiting = self.waiting.as_ref().map(|w| w.0.clone());
        let mut cmd: Option<(String, Vec<String>)> = None;
        let mut sw = |ui: &mut egui::Ui, rect: egui::Rect, last: bool, icon: Icon, color: egui::Color32, name: &str, desc: &str, on: bool, turn_on: &[&str], turn_off: &[&str]| {
            row(ui, rect, RowSpec::new(name, desc).icon(icon, if on { color } else { c().gray }).trailing(56.0).last(last), |ui| {
                if waiting.as_deref() == Some(name) {
                    ui.spinner();
                } else if switch(ui, on, name) {
                    cmd = Some((name.to_string(), if on { turn_off } else { turn_on }.iter().map(|s| s.to_string()).collect()));
                }
            });
        };
        let mut start = false;
        let inner = pane(ui, p_prot, "Proteção");
        row(ui, slot(inner, 0, rh), RowSpec::new("Proteção em tempo real", "Vigia arquivos novos, programas suspeitos e drivers perigosos.").icon(Icon::Shield, if service { c().green } else { c().red }).trailing(110.0), |ui| {
            if service {
                ui.label(RichText::new(t("Ligada")).size(14.0).color(c().green_text));
                dot(ui, c().green);
            } else if gray(ui, "Ligar").clicked() {
                start = true;
            }
        });
        sw(ui, slot(inner, 1, rh), docs.is_none(), Icon::Box, c().blue, "Prender ameaças automaticamente", "Vírus confirmado vai direto para a quarentena, sem perguntar.", cfg.auto_quarantine, &["set", "quarentena_automatica", "sim"], &["set", "quarentena_automatica", "nao"]);
        if let Some(d) = &docs {
            sw(ui, slot(inner, 2, rh), true, Icon::Lock, c().orange, "Proteção contra sequestro de arquivos", "Avisa na hora se um vírus de resgate (ransomware) mexer nos seus Documentos.", docs_on, &["protect", "add", d], &["protect", "remove", d]);
        }
        let inner = pane(ui, p_net, "Internet");
        sw(ui, slot(inner, 0, rh), false, Icon::Globe, c().blue, "Bloquear ameaças conhecidas", "Impede contato com milhares de endereços usados por golpistas e vírus.", bad_ips, &["fw", "zona", "ativar", ZONE_BAD_IPS], &["fw", "zona", "desativar", ZONE_BAD_IPS]);
        sw(ui, slot(inner, 1, rh), true, Icon::Wifi, c().green, "Modo Wi-Fi público", "Em cafés, hotéis e aeroportos: ninguém na rede se conecta ao seu computador.", cfg.stealth, &["stealth", "on"], &["stealth", "off"]);
        let inner = pane(ui, p_priv, "Privacidade");
        sw(ui, slot(inner, 0, rh), false, Icon::Camera, c().purple, "Avisar uso da câmera e do microfone", "Mostra um aviso quando um programa começar a usá-los.", cfg.monitor_camera, &["set", "avisar_camera", "sim"], &["set", "avisar_camera", "nao"]);
        sw(ui, slot(inner, 1, rh), true, Icon::EyeOff, c().orange, "Menos coleta de dados pelo Windows", "Bloqueia o envio de dados de uso (telemetria) à Microsoft.", telemetry, &["fw", "zona", "ativar", ZONE_TELEMETRY], &["fw", "zona", "desativar", ZONE_TELEMETRY]);
        let mut reconnect = false;
        let mut ask_cut = false;
        let inner = pane(ui, p_em, "Emergência");
        row(ui, slot(inner, 0, rh), RowSpec::new("Cortar a internet", "Isola este computador na hora, se achar que está sendo invadido.").icon(Icon::Bolt, c().red).trailing(170.0).last(true), |ui| {
            if cfg.isolate {
                reconnect = filled(ui, "Religar a internet").clicked();
            } else if danger(ui, "Cortar agora").clicked() {
                ask_cut = true;
            }
        });
        if start {
            self.act(&["start"]);
        }
        if reconnect {
            self.act(&["isolate", "off"]);
        }
        if ask_cut {
            self.ask = Some(Ask::CutInternet);
        }
        if let Some((name, args)) = cmd {
            let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            self.act(&a);
            self.waiting = Some((name, Instant::now()));
        }
    }

    fn quarentena(&mut self, ui: &mut egui::Ui, area: egui::Rect) {
        let items = self.snap.quarantine.clone();
        let inner = pane(ui, area, "Arquivos presos");
        if items.is_empty() {
            empty(ui, inner, Icon::Box, "A quarentena está vazia", "Quando o MortalBow prender um arquivo, ele aparece aqui para você decidir o que fazer.");
            return;
        }
        let mut restore: Option<String> = None;
        let mut delete: Option<(String, String)> = None;
        let (first, n) = paginate(ui, inner, items.len(), ROW, &mut self.pages[PG_QUAR]);
        for (k, m) in items.iter().enumerate().skip(first).take(n) {
            let name = std::path::Path::new(&m.original).file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_else(|| m.original.clone());
            let sub = format!("{} · preso {} · {}", m.original, ago(now(), m.time), m.reason);
            row(ui, slot(inner, k - first, ROW), RowSpec::new(&name, &sub).icon(Icon::Lock, c().orange).trailing(200.0).last(k + 1 == first + n), |ui| {
                if plain(ui, "Apagar", c().red_text).on_hover_text(t("Apaga para sempre.")).clicked() {
                    delete = Some((m.sha256.clone(), name.clone()));
                }
                if gray(ui, "Devolver").on_hover_text(t("Só devolva se tiver certeza de que o arquivo é seguro.")).clicked() {
                    restore = Some(m.sha256.clone());
                }
            });
        }
        if let Some(id) = restore {
            self.act(&["quarantine", "restore", &id]);
        }
        if let Some((id, name)) = delete {
            self.ask = Some(Ask::DeleteQuarantined { id, name });
        }
    }

    fn historico(&mut self, ui: &mut egui::Ui, area: egui::Rect) {
        let (bar, rest) = top(area, 32.0);
        let before = self.filter;
        at(ui, bar, egui::Layout::left_to_right(egui::Align::Center), |ui| {
            segmented(ui, &mut self.filter, &[(Filter::Alerts, "Alertas"), (Filter::All, "Tudo")]);
            ui.label(caption("Clique em uma linha para ver os detalhes."));
        });
        if before != self.filter {
            self.pages[PG_HIST] = 0;
        }
        let all = self.filter == Filter::All;
        let events: Vec<Entry> = self.snap.events.iter().rev().filter(|e| all || e.level >= Level::Medium).cloned().collect();
        let inner = pane(ui, rest, "");
        if events.is_empty() {
            empty(ui, inner, Icon::Check, "Nada por aqui", "Nenhum alerta até agora. Isso é bom.");
            return;
        }
        let (first, n) = paginate(ui, inner, events.len(), ROW, &mut self.pages[PG_HIST]);
        for (k, e) in events.iter().enumerate().skip(first).take(n) {
            self.alert_row(ui, slot(inner, k - first, ROW), e, k + 1 == first + n);
        }
    }

    fn avancado(&mut self, ui: &mut egui::Ui, area: egui::Rect, two: bool) {
        let (bar, rest) = top(area, 32.0);
        at(ui, bar, egui::Layout::left_to_right(egui::Align::Center), |ui| {
            segmented(ui, &mut self.adv, &[(Adv::Firewall, "Firewall"), (Adv::Auditoria, "Auditorias")]);
            ui.label(caption(&format!("Para quem conhece redes e Windows · versão {} · dados em {}", mb_core::VERSION, self.dirs.data.display())));
        });
        let (left, right) = if two {
            let [l, r] = cols(rest, [1.25, 1.0]);
            (l, r)
        } else {
            top(rest, (rest.height() - GAP) * 0.55)
        };
        match self.adv {
            Adv::Firewall => self.firewall(ui, left, right),
            Adv::Auditoria => self.auditoria(ui, right, left),
        }
    }

    fn firewall(&mut self, ui: &mut egui::Ui, left: egui::Rect, right: egui::Rect) {
        let mode = self.snap.state.config.mode;
        let inner = pane(ui, left, "Regras");
        let (controls, list) = top(inner, 78.0);
        let mut new_mode = mode;
        let mut add: Option<(&'static str, String)> = None;
        at(ui, controls, egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.horizontal(|ui| {
                segmented(ui, &mut new_mode, &[(Mode::Livre, "Livre"), (Mode::Restrito, "Restrito")]);
                ui.add(egui::Label::new(caption(if mode == Mode::Livre { "Tudo sai, menos o bloqueado." } else { "Nada sai, menos o permitido." })).truncate());
            });
            ui.add_space(4.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let alvo = self.new_rule.trim().to_string();
                ui.add_enabled_ui(!alvo.is_empty(), |ui| {
                    if danger(ui, "Bloquear").clicked() {
                        add = Some(("bloquear", alvo.clone()));
                    }
                    if gray(ui, "Permitir").clicked() {
                        add = Some(("permitir", alvo.clone()));
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.new_rule).hint_text(t("C:\\pasta\\app.exe  ou  1.2.3.0/24")).desired_width(ui.available_width()).margin(egui::Margin::symmetric(12, 9)));
            });
        });
        let rules: Vec<String> = self.snap.state.rules.iter().map(|r| r.to_line()).collect();
        let mut remove: Option<usize> = None;
        if rules.is_empty() {
            empty(ui, list, Icon::Doc, "Nenhuma regra", "Digite um programa ou endereço acima para permitir ou bloquear.");
        } else {
            const RH: f32 = 40.0;
            let (first, n) = paginate(ui, list, rules.len(), RH, &mut self.pages[PG_RULES]);
            for (k, r) in rules.iter().enumerate().skip(first).take(n) {
                row(ui, slot(list, k - first, RH), RowSpec::new(r, "").trailing(86.0).last(k + 1 == first + n), |ui| {
                    if plain(ui, "Remover", c().red_text).clicked() {
                        remove = Some(k + 1);
                    }
                });
            }
        }
        let zones_all = self.snap.zones_available.clone();
        let mut zone: Option<(bool, String)> = None;
        let inner = pane(ui, right, "Listas de bloqueio");
        for (i, z) in zones_all.iter().enumerate() {
            let on = self.zone_on(z);
            let size = self.snap.state.zones.iter().find(|x| x.0 == *z).map(|x| format!("{} endereços bloqueados", x.1.len())).unwrap_or_else(|| "Desligada".to_string());
            row(ui, slot(inner, i, ROW), RowSpec::new(z, &size).icon(Icon::Globe, if on { c().blue } else { c().gray }).trailing(56.0).last(i + 1 == zones_all.len()), |ui| {
                if switch(ui, on, z) {
                    zone = Some((!on, z.clone()));
                }
            });
        }
        if new_mode != mode {
            self.act(&["fw", "modo", if new_mode == Mode::Livre { "livre" } else { "restrito" }]);
        }
        if let Some((verb, alvo)) = add {
            self.act(&["fw", verb, &alvo]);
            self.new_rule.clear();
        }
        if let Some(n) = remove {
            self.act(&["fw", "remover", &n.to_string()]);
        }
        if let Some((on, z)) = zone {
            self.act(&["fw", "zona", if on { "ativar" } else { "desativar" }, &z]);
        }
    }

    fn auditoria(&mut self, ui: &mut egui::Ui, out: egui::Rect, menu: egui::Rect) {
        let inner = pane(ui, menu, "Auditorias");
        let items: [(Icon, egui::Color32, &str, &str, &str); 6] = [
            (Icon::Shield, c().green, "Drivers e proteções", "Drivers vulneráveis e proteções do Windows.", "drivers"),
            (Icon::Gear, c().blue, "Configuração do Windows", "Nota de segurança e o que corrigir.", "harden"),
            (Icon::Lock, c().orange, "Senhas e chaves expostas", "Segredos guardados em texto puro.", "secrets"),
            (Icon::Camera, c().purple, "Câmera e microfone", "Quem usou e quando.", "privacy"),
            (Icon::Box, c().red, "Extensões dos navegadores", "As que leem todos os sites ou vieram de fora da loja.", "extensions"),
            (Icon::Globe, c().gray, "DNS em uso", "Qual DNS o Windows e cada navegador usam.", "dns"),
        ];
        // Seis linhas mais o rodapé: em janela baixa as linhas encolhem um pouco.
        let rh = ((inner.height() - BTN - 26.0 - 10.0) / items.len() as f32).clamp(44.0, ROW);
        for (i, (icon, color, name, desc, cmd)) in items.into_iter().enumerate() {
            if row(ui, slot(inner, i, rh), RowSpec::new(name, desc).icon(icon, color).trailing(20.0).clickable().last(i == 5), chevron).clicked() {
                self.exts_view = cmd == "extensions";
                if self.exts_view {
                    // Lista com ações; o texto fica pronto para Copiar/Salvar.
                    self.exts = run_read(&["extensions", "--json"]).lines().filter_map(ExtItem::parse).collect();
                    self.pages[PG_EXT] = 0;
                    let body: Vec<String> = self.exts.iter().map(|i| i.to_text()).collect();
                    self.audit_out = format!("MortalBow {} — extensões dos navegadores: {} item(ns)\n\n{}\n", mb_core::VERSION, self.exts.len(), body.join("\n\n"));
                    continue;
                }
                self.audit_out = run_read(&[cmd]);
            }
        }
        // Um botão corrige o que dá para corrigir com segurança. A lista do
        // que será feito aparece antes, para a pessoa confirmar.
        let foot = egui::Rect::from_min_max(egui::pos2(inner.left(), inner.bottom() - BTN - 26.0), inner.max);
        at(ui, foot, egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            if filled(ui, "Corrigir tudo").clicked() {
                let plan: Vec<String> = run_read(&["harden", "--plan"]).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
                if plan.is_empty() {
                    self.say("Nada para corrigir automaticamente. O que sobra na auditoria precisa da sua decisão.".into());
                } else {
                    self.ask = Some(Ask::FixAll(plan));
                }
            }
            ui.add(egui::Label::new(caption("Ajusta a configuração do Windows. Mostra a lista antes de fazer.")).truncate());
        });
        if self.audit_refresh.is_some_and(|t| Instant::now() >= t) {
            self.audit_refresh = None;
            self.exts_view = false;
            self.audit_out = run_read(&["harden"]);
        }
        let inner = pane(ui, out, "Resultado");
        if !self.audit_out.is_empty() {
            if pane_action(ui, out, "Copiar") {
                ui.ctx().copy_text(t(&self.audit_out));
                self.say("Resultado copiado. Cole onde quiser com Ctrl+V.".into());
            }
            let left = egui::Rect::from_min_max(out.min, egui::pos2(out.right() - 76.0, out.bottom()));
            if pane_action(ui, left, "Salvar") {
                match save_report("auditoria", &t(&self.audit_out)) {
                    Ok(p) => self.say(format!("Salvo em {p}")),
                    Err(e) => self.say(format!("Não salvei: {e}")),
                }
            }
        }
        if self.exts_view {
            if self.exts.is_empty() {
                empty(ui, inner, Icon::Check, "Nenhuma extensão instalada por você", "Procurei no Chrome, Edge, Brave, Vivaldi, Opera e Firefox.");
                return;
            }
            let (head, list) = top(inner, 30.0);
            let check = self.exts.iter().filter(|i| i.level >= Level::Medium).count();
            at(ui, head, egui::Layout::left_to_right(egui::Align::Center), |ui| {
                dot(ui, if check == 0 { c().green } else { c().orange });
                let t = match check {
                    0 => "Nada fora do comum".to_string(),
                    1 => "1 item para conferir".to_string(),
                    n => format!("{n} itens para conferir"),
                };
                ui.label(sb(&t, 16.0).color(if check == 0 { c().green_text } else { c().orange_text }));
                ui.label(caption(&format!("· {} no total", self.exts.len())));
            });
            let (first, n) = paginate(ui, list, self.exts.len(), ROW, &mut self.pages[PG_EXT]);
            let mut open: Option<ExtItem> = None;
            for (k, i) in self.exts.iter().enumerate().skip(first).take(n) {
                let (icon, color) = level_icon(i.level);
                let sub = format!("{} · {}", i.browser, i.summary);
                if row(ui, slot(list, k - first, ROW), RowSpec::new(&i.title, &sub).icon(icon, color).trailing(20.0).clickable().last(k + 1 == first + n), chevron).clicked() {
                    open = Some(i.clone());
                }
            }
            if open.is_some() {
                self.ext_detail = open;
            }
            return;
        }
        if self.audit_out.is_empty() {
            empty(ui, inner, Icon::Doc, "Escolha uma auditoria", "Nenhuma delas muda nada no sistema.");
        } else {
            // Texto técnico longo: aqui a rolagem fica dentro do cartão.
            at(ui, inner, egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.label(RichText::new(t(&self.audit_out)).monospace().size(12.5).color(c().label));
                });
            });
        }
    }

    fn uninstall_screen(&mut self, ui: &mut egui::Ui) {
        let mut go = false;
        let mut close = false;
        column(ui, 440.0, |ui| {
            ui.add_space(48.0);
            ui.vertical_centered(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                emblem(ui, &self.logo, 88.0, c().orange);
                ui.add_space(16.0);
                ui.label(sb("Desinstalar o MortalBow?", 21.0));
                ui.add_space(6.0);
                ui.label(secondary("A proteção em tempo real e todos os bloqueios de internet serão removidos."));
            });
            ui.add_space(14.0);
            let mut purge = self.purge;
            card(ui, |ui| {
                flow_row(ui, RowSpec::new("Apagar também meus dados", "Configurações, histórico e quarentena.").icon(Icon::Box, c().red).trailing(56.0).last(true), |ui| {
                    if switch(ui, purge, "Apagar também meus dados") {
                        purge = !purge;
                    }
                });
            });
            self.purge = purge;
            ui.add_space(16.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                if destructive(ui, "Desinstalar").clicked() {
                    go = true;
                }
                if gray(ui, "Manter instalado").clicked() {
                    close = true;
                }
            });
            if !self.message.is_empty() {
                ui.add_space(8.0);
                ui.colored_label(c().orange_text, t(&self.message));
            }
        });
        if go {
            // A janela principal pode estar aberta na bandeja, segurando os arquivos.
            #[cfg(windows)]
            if mb_win::tray::ask_running_to_quit() {
                std::thread::sleep(Duration::from_millis(1200));
            }
            let r = if self.purge { run_admin(&["uninstall", "--purge"]) } else { run_admin(&["uninstall"]) };
            match r {
                Ok(()) => close = true,
                Err(e) => self.message = format!("Não foi desinstalado: {e}"),
            }
        }
        if close {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Folhas abertas: confirmação e detalhes de um alerta.
    fn sheets(&mut self, ctx: &egui::Context) {
        if self.appearance {
            let mut close = false;
            let mut pick: Option<usize> = None;
            let mut toggle = false;
            let mut lang: Option<String> = None;
            let mut toggle_updates = false;
            let dismissed = sheet(ctx, "aparencia", 560.0, |ui| {
                ui.label(sb("Aparência", 17.0));
                ui.add_space(2.0);
                ui.label(secondary("Escolha as cores do MortalBow. A proteção é a mesma em todos os temas."));
                ui.add_space(12.0);
                // Duas fileiras de cinco amostras.
                let (gap, cols) = (10.0, 5);
                let w = (ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32;
                let (grid, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 2.0 * 84.0 + gap), egui::Sense::hover());
                for i in 0..THEMES.len() {
                    let (cx, cy) = ((i % cols) as f32, (i / cols) as f32);
                    let r = egui::Rect::from_min_size(egui::pos2(grid.left() + cx * (w + gap), grid.top() + cy * (84.0 + gap)), egui::vec2(w, 84.0));
                    if theme_swatch(ui, r, i, i == theme::current()) {
                        pick = Some(i);
                    }
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if switch(ui, self.animate, "Fundo em movimento") {
                        toggle = true;
                    }
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(md("Fundo em movimento", 13.5));
                        ui.label(caption("As cores do fundo se movem devagar. Para sozinho quando a janela não está em uso."));
                    });
                });
                ui.add_space(14.0);
                ui.label(md("Idioma", 13.5));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    let mut opts: Vec<(String, &str)> = vec![("auto".to_string(), "Automático")];
                    opts.extend(mb_core::i18n::LANGS.iter().map(|l| (l.code().to_string(), l.name())));
                    for (code, name) in opts {
                        let chosen = code == self.lang_pref;
                        let clicked = if chosen { filled(ui, name).clicked() } else { gray(ui, name).clicked() };
                        if clicked && !chosen {
                            lang = Some(code);
                        }
                    }
                });
                ui.add_space(2.0);
                ui.label(caption("Automático usa o idioma do Windows. O que o MortalBow não tiver aparece em inglês."));
                if !repo().is_empty() {
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if switch(ui, self.updates, "Avisar quando houver versão nova") {
                            toggle_updates = true;
                        }
                        ui.add_space(4.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.label(md("Avisar quando houver versão nova", 13.5));
                            ui.label(caption("Uma vez por dia, pergunta ao GitHub qual é a versão mais nova. Não envia nada do seu computador e não baixa nada sozinho."));
                        });
                    });
                }
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if filled(ui, "Pronto").clicked() {
                        close = true;
                    }
                });
            });
            if let Some(i) = pick {
                theme::set_theme(i);
                save_look(self.animate, &self.lang_pref, self.updates);
            }
            if toggle {
                self.animate = !self.animate;
                save_look(self.animate, &self.lang_pref, self.updates);
            }
            if toggle_updates {
                self.updates = !self.updates;
                save_look(self.animate, &self.lang_pref, self.updates);
                if self.updates {
                    check_updates(self.newer.clone(), true, ctx.clone());
                } else {
                    *lock(&self.newer) = None;
                }
            }
            if let Some(code) = lang {
                apply_lang(&code);
                self.lang_pref = code;
                save_look(self.animate, &self.lang_pref, self.updates);
            }
            if close || dismissed {
                self.appearance = false;
            }
            return;
        }
        if let Some(e) = self.ext_detail.clone() {
            let mut close = false;
            let mut go: Option<String> = None;
            let (icon, color) = level_icon(e.level);
            let can_open = mb_core::browsers::extension_page(&e.browser, "", "").is_some();
            let dismissed = sheet(ctx, "extensao", 520.0, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::Vec2::splat(36.0), egui::Sense::hover());
                    icon_tile(ui.painter(), r.center(), 36.0, icon, color);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(t(format!("{} · {}", level_word(e.level), e.browser))).size(12.5).color(level_color(e.level)));
                        ui.label(sb(&e.title, 17.0));
                    });
                });
                ui.add_space(6.0);
                ui.label(secondary(&e.summary));
                ui.add_space(8.0);
                egui::Frame::NONE.fill(c().fill).corner_radius(egui::CornerRadius::same(R_CONTROL)).inner_margin(egui::Margin::same(12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(t(format!("Perfil: {}\n{}", e.profiles.join(", "), e.detail))).monospace().size(12.5).color(c().label));
                });
                if !e.fix.is_empty() {
                    ui.add_space(10.0);
                    ui.label(sb("O que fazer", 13.5));
                    ui.add_space(2.0);
                    ui.label(secondary(&e.fix));
                }
                if can_open {
                    ui.add_space(8.0);
                    ui.label(caption("O MortalBow não mexe no navegador: ele abre a página certa e você decide lá."));
                }
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if filled(ui, "Fechar").clicked() {
                        close = true;
                    }
                    if can_open {
                        // Um botão por perfil (no máximo três cabem na folha).
                        for p in e.profiles.iter().take(3).rev() {
                            let label = if e.profiles.len() == 1 { format!("Abrir no {}", e.browser) } else { format!("Abrir em {p}") };
                            if gray(ui, &label).clicked() {
                                go = Some(p.clone());
                            }
                        }
                    }
                });
            });
            if let Some(profile) = go {
                let ok = cli_path().is_some_and(|exe| quiet_command(&exe).args(["open-extension", &e.browser, &profile, &e.id]).spawn().is_ok());
                self.say(if ok { format!("Abrindo o {}. Na página que abrir, clique em Remover na extensão que quiser tirar.", e.browser) } else { "Não consegui abrir o navegador. Abra o menu dele e entre em Extensões.".to_string() });
            }
            if close || dismissed {
                self.ext_detail = None;
            }
            return;
        }
        if let Some(e) = self.detail.clone() {
            let mut close = false;
            let mut action: Option<(&'static str, String)> = None;
            let (icon, color) = level_icon(e.level);
            let dismissed = sheet(ctx, "detalhe", 520.0, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::Vec2::splat(36.0), egui::Sense::hover());
                    icon_tile(ui.painter(), r.center(), 36.0, icon, color);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(t(level_word(e.level))).size(12.5).color(level_color(e.level)));
                        ui.label(sb(&e.title, 17.0));
                    });
                });
                ui.add_space(6.0);
                ui.label(caption(&format!("{} · {}", ago(now(), e.time), fmt_time(e.time))));
                ui.add_space(8.0);
                egui::Frame::NONE.fill(c().fill).corner_radius(egui::CornerRadius::same(R_CONTROL)).inner_margin(egui::Margin::same(12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                        ui.label(RichText::new(t(if e.detail.is_empty() { "Sem mais detalhes." } else { &e.detail })).monospace().size(12.5).color(c().label));
                    });
                });
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if filled(ui, "Fechar").clicked() {
                        close = true;
                    }
                    if e.code == "fw.bloqueado" {
                        // A 1ª linha do detalhe é o caminho do aplicativo.
                        let app = e.detail.lines().next().unwrap_or("").to_string();
                        if gray(ui, "Bloquear sempre").clicked() {
                            action = Some(("bloquear", app.clone()));
                        }
                        if gray(ui, "Permitir este programa").clicked() {
                            action = Some(("permitir", app));
                        }
                    }
                });
            });
            if let Some((verb, app)) = action {
                self.act(&["fw", verb, &app]);
                close = true;
            }
            if close || dismissed {
                self.detail = None;
            }
            return;
        }
        if matches!(self.ask, Some(Ask::CloseWhileScanning)) {
            // 0 = continuar, 1 = minimizar, 2 = fechar e cancelar.
            let mut choice: Option<u8> = None;
            let dismissed = sheet(ctx, "fechar", 440.0, |ui| {
                ui.label(sb("Há uma verificação em andamento", 17.0));
                ui.add_space(4.0);
                ui.label(secondary("Se você sair do MortalBow agora, a verificação é cancelada e o que já foi verificado se perde. Minimizando, ela continua."));
                ui.add_space(18.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if filled(ui, "Continuar verificando").clicked() {
                        choice = Some(0);
                    }
                    if gray(ui, "Minimizar").clicked() {
                        choice = Some(1);
                    }
                    if danger(ui, "Sair e cancelar").clicked() {
                        choice = Some(2);
                    }
                });
            });
            if dismissed && choice.is_none() {
                choice = Some(0);
            }
            if let Some(c) = choice {
                self.ask = None;
                match c {
                    1 => ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)),
                    2 => {
                        let mut st = lock(&self.scan);
                        st.cancelled = true;
                        if let Some(ch) = st.child.as_mut() {
                            let _ = ch.kill();
                        }
                        drop(st);
                        self.close_ok = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    _ => {}
                }
            }
            return;
        }
        if let Some(Ask::FixAll(plan)) = &self.ask {
            let mut choice: Option<bool> = None;
            let dismissed = sheet(ctx, "corrigir", 480.0, |ui| {
                ui.label(sb("Corrigir a configuração do Windows?", 17.0));
                ui.add_space(4.0);
                ui.label(secondary("O MortalBow vai fazer estes ajustes. São seguros e podem ser desfeitos nas configurações do Windows."));
                ui.add_space(10.0);
                egui::Frame::NONE.fill(c().fill).corner_radius(egui::CornerRadius::same(R_CONTROL)).inner_margin(egui::Margin::same(12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                        for line in plan {
                            ui.horizontal_top(|ui| {
                                ui.add_space(1.0);
                                dot(ui, c().green);
                                ui.label(body(line));
                            });
                        }
                    });
                });
                ui.add_space(8.0);
                ui.label(caption("O que pode atrapalhar algum programa fica de fora e continua na auditoria, com o passo a passo."));
                ui.add_space(16.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if filled(ui, "Corrigir tudo").clicked() {
                        choice = Some(true);
                    }
                    if gray(ui, "Cancelar").clicked() {
                        choice = Some(false);
                    }
                });
            });
            if dismissed && choice.is_none() {
                choice = Some(false);
            }
            if let Some(yes) = choice {
                self.ask = None;
                if yes {
                    self.act(&["harden", "--fix"]);
                    self.audit_out = "Correções pedidas. O resultado aparece aqui em alguns segundos.".into();
                    self.audit_refresh = Some(Instant::now() + Duration::from_secs(5));
                    self.adv = Adv::Auditoria;
                }
            }
            return;
        }
        let answer = match &self.ask {
            None => return,
            Some(Ask::FixAll(_) | Ask::CloseWhileScanning) => return,
            Some(Ask::CutInternet) => confirm(ctx, "cortar", "Cortar a internet?", "Nada entra nem sai deste computador até você religar em Proteções.", "Cortar a internet", true),
            Some(Ask::DeleteQuarantined { name, .. }) => confirm(ctx, "apagar", "Apagar para sempre?", &format!("\"{name}\" será apagado da quarentena. Não dá para desfazer."), "Apagar", true),            Some(Ask::QuarantineConfirmed(paths)) => {
                let mut names: Vec<&str> = paths.iter().take(4).map(|p| file_name(p)).collect();
                if paths.len() > 4 {
                    names.push("e outros");
                }
                confirm(ctx, "prender", "Prender os alertas graves?", &format!("{} arquivo(s) vão para a quarentena: {}. Arquivos do Windows e de programas instalados ficam de fora. Dá para devolver depois, na aba Quarentena.", paths.len(), names.join(", ")), "Prender", false)
            }
            Some(Ask::QuarantineInstalled(path)) => confirm(ctx, "prender-instalado", "Este arquivo é de um programa instalado", &format!("\"{}\" faz parte de um programa instalado ou do Windows. Não é um vírus confirmado, só uma suspeita. Prender pode fazer o programa parar de funcionar.", file_name(path)), "Prender mesmo assim", true),
            Some(Ask::DriverAdvice(path)) => confirm(ctx, "driver", "Driver com falha conhecida", &format!("\"{}\" é de um programa legítimo instalado, mas tem uma falha que vírus podem aproveitar. Se você usa o programa, pode manter. Se não usa, desinstale o programa pelo Windows. Não prenda o arquivo: o programa quebraria.", file_name(path)), "Abrir a lista de programas", false),
        };
        let Some(yes) = answer else { return };
        let ask = self.ask.take();
        if !yes {
            return;
        }
        match ask {
            Some(Ask::CutInternet) => self.act(&["isolate", "on"]),
            Some(Ask::DeleteQuarantined { id, .. }) => self.act(&["quarantine", "delete", &id]),
            Some(Ask::QuarantineConfirmed(paths)) => {
                let mut args = vec!["quarantine", "add"];
                args.extend(paths.iter().map(String::as_str));
                self.act(&args);
                lock(&self.scan).findings.retain(|(p, _)| !paths.contains(p));
            }
            Some(Ask::QuarantineInstalled(path)) => {
                self.act(&["quarantine", "add", &path]);
                lock(&self.scan).findings.retain(|(p, _)| *p != path);
            }
            Some(Ask::DriverAdvice(_)) => open_installed_apps(),
            Some(Ask::FixAll(_) | Ask::CloseWhileScanning) | None => {}
        }
    }
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        #[cfg(windows)]
        mb_win::tray::stop();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        theme::sync(ui.ctx());
        if self.uninstall {
            let screen = ui.ctx().content_rect();
            self.bg.paint(ui, screen, self.animate);
            chrome_small(ui);
            egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| self.uninstall_screen(ui));
            window_edges(ui, false);
            return;
        }
        if self.last.elapsed() >= Duration::from_secs(2) {
            self.snap = snapshot(&self.dirs);
            self.last = Instant::now();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(700));

        let (scanning, scan_bytes, scan_files, scan_total) = {
            let st = lock(&self.scan);
            (st.running, st.bytes, st.files, st.total_bytes)
        };
        if ui.ctx().input(|i| i.viewport().close_requested()) && !self.close_ok {
            #[cfg(windows)]
            let (quit, forced) = (mb_win::tray::quit_requested(), mb_win::tray::forced());
            #[cfg(not(windows))]
            let (quit, forced) = (false, false);
            if self.tray && !quit {
                // Fechar a janela só esconde: o MortalBow continua na bandeja
                // (e uma verificação em andamento continua rodando).
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                #[cfg(windows)]
                {
                    mb_win::tray::hide_main();
                    if !self.tray_hinted {
                        self.tray_hinted = true;
                        mb_win::tray::balloon(&t("O MortalBow continua aberto"), &t("Ele fica aqui, perto do relógio. Clique no ícone para abrir; botão direito para sair."));
                    }
                }
            } else if scanning && !forced {
                // Sair de verdade mata a verificação em andamento: antes, pergunta.
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.ask = Some(Ask::CloseWhileScanning);
                #[cfg(windows)]
                mb_win::tray::clear_quit();
            }
        }

        // Fundo do tema, em movimento lento.
        let screen = ui.ctx().content_rect();
        self.bg.paint(ui, screen, self.animate);

        // Faixa do topo arrasta a janela (os controles vêm depois, por cima).
        drag_zone(ui, egui::Rect::from_min_max(screen.min, egui::pos2(screen.right(), screen.top() + PAGE as f32 + 44.0)), true);

        // Barra lateral flutuante.
        let pending = self.pending().len();
        let quarantined = self.snap.quarantine.len();
        const ORDER: [Page; 6] = [Page::Inicio, Page::Verificar, Page::Protecao, Page::Quarentena, Page::Historico, Page::Avancado];
        egui::Panel::left("lado").exact_size(NAV_W + 22.0 + 6.0).resizable(false).show_separator_line(false).frame(egui::Frame::NONE).show(ui, |ui| {
            let items = [(Icon::Home, "Início", pending), (Icon::Search, "Verificar", 0), (Icon::Shield, "Proteções", 0), (Icon::Box, "Quarentena", quarantined), (Icon::Clock, "Histórico", 0), (Icon::Gear, "Avançado", 0)];
            let origin = egui::pos2(ui.max_rect().left() + 22.0, ui.max_rect().top() + PAGE as f32);
            let selected = ORDER.iter().position(|p| *p == self.page).unwrap_or(0);
            if let Some(i) = nav_bar(ui, origin, &items, selected) {
                self.page = ORDER[i];
            }
        });

        let health = self.health();
        egui::CentralPanel::default().frame(egui::Frame::NONE.inner_margin(egui::Margin::same(PAGE))).show(ui, |ui| {
            // Topo: marca à esquerda; à direita, o estado geral e os botões
            // da janela (minimizar, maximizar, fechar).
            let (bar, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 40.0), egui::Sense::hover());
            // Sem recorte, para a sombra das pílulas não ser cortada.
            ui.scope_builder(egui::UiBuilder::new().max_rect(bar).layout(egui::Layout::left_to_right(egui::Align::Center)), |ui| {
                pill(ui, |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.add(egui::Image::new(&self.logo).fit_to_exact_size(egui::Vec2::splat(22.0)));
                    ui.label(RichText::new("MortalBow").font(f_semibold(13.5)).extra_letter_spacing(0.2).color(c().label));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    window_controls(ui, true);
                    pill(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        ui.label(md(health.short, 13.0));
                        dot(ui, health.tone.fill());
                    });
                    // Versão nova no GitHub: um clique abre a página da release.
                    let newer = lock(&self.newer).clone();
                    if let Some(l) = newer {
                        let r = ui
                            .scope(|ui| {
                                pill(ui, |ui| {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    ui.label(md(&format!("Versão {} disponível", l.version), 13.0));
                                    dot(ui, c().accent);
                                });
                            })
                            .response
                            .rect;
                        let resp = ui.interact(r, ui.scope_id().with("versao-nova"), egui::Sense::click());
                        resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Link, true, "Versão nova"));
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(t("Abre a página da versão nova no GitHub. Nada é baixado sozinho.")).clicked() {
                            #[cfg(windows)]
                            if release::valid_release_url(&l.url, repo()) {
                                if let Err(e) = mb_win::net::open_https(&l.url) {
                                    self.say(e);
                                }
                            }
                        }
                    }
                    // Aparência: escolher o tema de cores.
                    let r = ui
                        .scope(|ui| {
                            pill(ui, |ui| {
                                let (q, _) = ui.allocate_exact_size(egui::Vec2::splat(18.0), egui::Sense::hover());
                                paint_icon(ui.painter(), q, Icon::Palette, c().tint);
                            });
                        })
                        .response
                        .rect;
                    let resp = ui.interact(r, ui.scope_id().with("aparencia"), egui::Sense::click());
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, "Aparência"));
                    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(t("Aparência: cores do aplicativo")).clicked() {
                        self.appearance = true;
                    }
                    // Verificação em andamento: aparece em todas as telas, e
                    // um clique leva até ela.
                    if scanning {
                        let text = match scan_total.filter(|t| *t > 0) {
                            Some(t) => format!("Verificando {:.0}%", (scan_bytes as f64 / t as f64).min(0.99) * 100.0),
                            None => format!("Verificando · {scan_files} arquivos"),
                        };
                        let r = ui
                            .scope(|ui| {
                                pill(ui, |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.label(md(&text, 13.0));
                                    spinner_ring(ui, 18.0);
                                });
                            })
                            .response
                            .rect;
                        let resp = ui.interact(r, ui.scope_id().with("ir-verificacao"), egui::Sense::click());
                        resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, "Ver a verificação em andamento"));
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(t("Ver a verificação em andamento")).clicked() {
                            self.page = Page::Verificar;
                        }
                    }
                });
            });
            ui.add_space(8.0);

            // Título da tela (o Início tem o estado em destaque no lugar).
            if self.page != Page::Inicio {
                let (title, sub) = match self.page {
                    Page::Verificar => ("Verificar", "Procura arquivos perigosos ou disfarçados."),
                    Page::Protecao => ("Proteções", "Toda mudança pede a confirmação do Windows."),
                    Page::Quarentena => ("Quarentena", "Arquivos presos não conseguem rodar nem fazer mal."),
                    Page::Historico => ("Histórico", "Tudo o que o MortalBow encontrou ou fez."),
                    _ => ("Avançado", "Regras de firewall e auditorias."),
                };
                let (head, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 62.0), egui::Sense::hover());
                at(ui, head, egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.label(display(title, 30.0));
                    ui.label(secondary(sub));
                });
                ui.add_space(8.0);
            }

            // A tela ocupa exatamente o que sobra da janela. Só rola se a
            // janela for menor que o mínimo da tela.
            let avail = ui.available_size();
            // Em janela estreita (metade da tela num gerenciador de janelas lado a
            // lado, por exemplo) os cartões ficam empilhados em uma coluna.
            let two = avail.x >= 900.0;
            let need = min_height(self.page, two);
            let page = self.page;
            // Troca de tela: o conteúdo sobe um pouco e os cartões aparecem em
            // sequência.
            let enter = begin_page(ui.ctx(), self.page != self.shown);
            self.shown = self.page;
            let draw = |app: &mut App, ui: &mut egui::Ui, size: egui::Vec2| {
                let (area, _) = ui.allocate_exact_size(size, egui::Sense::hover());
                let area = area.translate(egui::vec2(0.0, 12.0 * (1.0 - enter)));
                match page {
                    Page::Inicio => app.inicio(ui, area, two),
                    Page::Verificar => app.verificar(ui, area, two),
                    Page::Protecao => app.protecao(ui, area, two),
                    Page::Quarentena => app.quarentena(ui, area),
                    Page::Historico => app.historico(ui, area),
                    Page::Avancado => app.avancado(ui, area, two),
                }
            };
            if avail.y >= need {
                draw(self, ui, avail);
            } else {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    draw(self, ui, egui::vec2(avail.x - 16.0, need));
                });
            }
            end_page(ui);
        });

        self.sheets(ui.ctx());
        if !self.message.is_empty() && (self.message_at.elapsed() > Duration::from_secs(7) || toast(ui.ctx(), &self.message, self.message_at.elapsed().as_secs_f32())) {
            self.message.clear();
        }
        // Por último: contorno da janela e bordas que redimensionam.
        window_edges(ui, true);
    }
}

/// Janela pequena (desinstalação): arrastar por cima e botões da janela.
fn chrome_small(ui: &mut egui::Ui) {
    let screen = ui.ctx().content_rect();
    let strip = egui::Rect::from_min_max(screen.min, egui::pos2(screen.right(), screen.top() + 52.0));
    drag_zone(ui, strip, false);
    ui.scope_builder(egui::UiBuilder::new().max_rect(strip.shrink2(egui::vec2(14.0, 8.0))).layout(egui::Layout::right_to_left(egui::Align::Center)), |ui| {
        window_controls(ui, false);
    });
}

fn main() -> eframe::Result {
    #[cfg(windows)]
    {
        mb_win::util::harden_dll_search();
        let (root, data) = mb_win::shell::trusted_paths();
        mb_core::store::set_trusted_paths(root, data);
    }
    let uninstall = std::env::args().any(|a| a == "--uninstall");
    // Já aberto (talvez só na bandeja)? Mostra aquela janela e sai.
    #[cfg(windows)]
    if !uninstall && mb_win::tray::show_running() {
        return Ok(());
    }
    let icon = egui::IconData { rgba: LOGO_256.to_vec(), width: 256, height: 256 };
    #[allow(unused_mut)]
    let mut size = if uninstall { [560.0, 470.0] } else { [1120.0, 720.0] };
    // Fora do Windows (só para conferir as telas): tamanho inicial "LARGURAxALTURA".
    #[cfg(not(windows))]
    if let Some((w, h)) = std::env::var("MORTALBOW_UI_TAMANHO").ok().and_then(|v| v.split_once('x').and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))) {
        size = [w, h];
    }
    let options = eframe::NativeOptions { viewport: egui::ViewportBuilder::default().with_inner_size(size).with_resizable(!uninstall).with_min_inner_size(if uninstall { [560.0, 470.0] } else { [520.0, 440.0] }).with_title("MortalBow").with_icon(icon).with_decorations(false), ..Default::default() };
    eframe::run_native("MortalBow", options, Box::new(move |cc| Ok(Box::new(App::new(cc, uninstall)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn area_instalada() {
        for p in ["C:\\Program Files (x86)\\MSI Afterburner\\Legacy\\RTCore64.sys", "c:/program files/x/a.exe", "D:\\Windows\\System32\\drivers\\a.sys", "C:\\ProgramData\\x\\a.dll"] {
            assert!(installed_area(p), "{p}");
        }
        for p in ["C:\\Users\\a\\Downloads\\Program Files\\a.exe", "C:\\Program Filesx\\a.exe", "/tmp/a", "C:\\Windows.old\\a.sys", ""] {
            assert!(!installed_area(p), "{p}");
        }
        assert_eq!(file_name("C:\\a\\b.sys"), "b.sys");
        assert_eq!(file_name("/tmp/x/eicar.com"), "eicar.com");
    }
}
