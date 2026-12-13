//! Onde o MortalBow guarda as coisas, e leitura/gravação do estado.
//!
//! Pasta de dados (Windows): `%ProgramData%\MortalBow`. Só administradores e
//! o sistema gravam; usuários comuns só leem (a permissão é aplicada na
//! instalação). Em outros sistemas: variável `MORTALBOW_DATA` ou
//! `./mortalbow-dados`, só para desenvolvimento.

use crate::ban::BanTracker;
use crate::config::Config;
use crate::eventlog::Entry;
use crate::fw::{parse_rules, parse_zone, plan, Cidr, FilterSpec, PlanInput, Rule};
use crate::report::Level;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const ZONES_BUILTIN: [(&str, &str); 3] = [
    ("ips-maliciosos", include_str!("../data/zonas/ips-maliciosos.txt")),
    ("telemetria-windows", include_str!("../data/zonas/telemetria-windows.txt")),
    ("telemetria-windows-extra", include_str!("../data/zonas/telemetria-windows-extra.txt")),
];

/// Chave pública que assina as listas (64 dígitos hex). Vazia = updates desligados.
pub const UPDATE_PUBLIC_KEY: &str = include_str!("../../../update.pub");

#[derive(Debug, Clone)]
pub struct Dirs {
    pub data: PathBuf,
}

impl Dirs {
    /// Pasta de dados. No Windows NUNCA vem de variável de ambiente: um
    /// programa sem privilégio grava variáveis do usuário, e um comando de
    /// administrador as herdaria e passaria a ler dados falsos. O caminho vem
    /// de `set_trusted_paths`, que cada executável chama ao iniciar.
    pub fn detect() -> Dirs {
        #[cfg(windows)]
        {
            Dirs { data: TRUSTED.get().map(|t| t.1.clone()).unwrap_or_else(|| PathBuf::from("C:\\ProgramData\\MortalBow")) }
        }
        #[cfg(not(windows))]
        {
            // Fora do Windows não há instalação: a variável serve a testes.
            match std::env::var("MORTALBOW_DATA") {
                Ok(d) if !d.is_empty() => Dirs { data: PathBuf::from(d) },
                _ => Dirs { data: PathBuf::from("mortalbow-dados") },
            }
        }
    }
    pub fn config(&self) -> PathBuf {
        self.data.join("config.txt")
    }
    pub fn rules(&self) -> PathBuf {
        self.data.join("regras.txt")
    }
    pub fn zones(&self) -> PathBuf {
        self.data.join("zonas")
    }
    pub fn zones_available(&self) -> PathBuf {
        self.data.join("zonas-disponiveis")
    }
    pub fn bans(&self) -> PathBuf {
        self.data.join("banidos.txt")
    }
    pub fn events(&self) -> PathBuf {
        self.data.join("eventos.jsonl")
    }
    pub fn quarantine(&self) -> PathBuf {
        self.data.join("quarentena")
    }
    pub fn lists(&self) -> PathBuf {
        self.data.join("listas")
    }
    pub fn yara_rules(&self) -> PathBuf {
        self.data.join("regras")
    }
    pub fn canaries(&self) -> PathBuf {
        self.data.join("iscas.txt")
    }
    pub fn cache(&self) -> PathBuf {
        self.data.join("cache-limpos.bin")
    }
    pub fn defender_pos(&self) -> PathBuf {
        self.data.join("defender.pos")
    }
    pub fn versions(&self) -> PathBuf {
        self.data.join("versoes.txt")
    }
}

/// (pasta do Windows, pasta de dados), informadas pelo executável a partir da
/// API do Windows.
static TRUSTED: std::sync::OnceLock<(String, PathBuf)> = std::sync::OnceLock::new();

/// Registra os caminhos do sistema obtidos de fonte confiável. Vale a
/// primeira chamada.
pub fn set_trusted_paths(system_root: String, data_dir: PathBuf) {
    let _ = TRUSTED.set((system_root, data_dir));
}

/// Pasta do Windows. Nunca lida de variável de ambiente (ver `Dirs::detect`).
pub fn system_root() -> String {
    TRUSTED.get().map(|t| t.0.clone()).unwrap_or_else(|| "C:\\Windows".to_string())
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Grava em arquivo temporário e renomeia: quem lê nunca vê arquivo pela metade.
pub fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn read_capped(path: &Path, cap: u64) -> Option<String> {
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() || md.len() > cap {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

pub struct State {
    pub config: Config,
    pub rules: Vec<Rule>,
    /// Zonas ativas (arquivos em `zonas\`).
    pub zones: Vec<(String, Vec<Cidr>)>,
    pub bans: BanTracker,
    /// Problemas de leitura (linhas inválidas etc.), para mostrar ao usuário.
    pub warnings: Vec<String>,
}

impl State {
    pub fn load(d: &Dirs) -> State {
        let mut warnings = Vec::new();
        let (config, w) = Config::parse(&read_capped(&d.config(), 1 << 20).unwrap_or_default());
        warnings.extend(w.into_iter().map(|x| format!("config.txt: {x}")));
        let (rules, bad) = parse_rules(&read_capped(&d.rules(), 8 << 20).unwrap_or_default());
        if !bad.is_empty() {
            warnings.push(format!("regras.txt: linhas inválidas ignoradas: {bad:?}"));
        }
        let mut zones = Vec::new();
        if let Ok(rd) = std::fs::read_dir(d.zones()) {
            let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().and_then(|x| x.to_str()) == Some("txt")).collect();
            files.sort();
            for p in files {
                let name = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                if let Some(text) = read_capped(&p, 16 << 20) {
                    let (nets, bad) = parse_zone(&text);
                    if bad > 0 {
                        warnings.push(format!("zona {name}: {bad} linha(s) que não são endereço IP foram ignoradas"));
                    }
                    zones.push((name, nets));
                }
            }
        }
        let bans = BanTracker::from_text(&read_capped(&d.bans(), 8 << 20).unwrap_or_default());
        State { config, rules, zones, bans, warnings }
    }

    pub fn plan(&self, now: u64) -> Vec<FilterSpec> {
        let bans: Vec<Cidr> = self.bans.active(now).into_iter().map(|(ip, _)| crate::ban::ip_to_cidr(ip)).collect();
        let root = system_root();
        plan(&PlanInput { mode: self.config.mode, isolate: self.config.isolate, stealth: self.config.stealth, rules: &self.rules, zones: &self.zones, bans: &bans, system_root: &root })
    }
}

/// Acrescenta um evento ao registro. Falha de gravação é ignorada de propósito:
/// registrar não pode derrubar a proteção.
pub fn log_event(d: &Dirs, level: Level, code: &str, title: &str, detail: &str) {
    log_event_at(d, now(), level, code, title, detail)
}

/// Regras YARA embutidas. Ficam embaralhadas no executável (ver `build.rs`)
/// para o MortalBow não acusar a si mesmo.
#[cfg(feature = "yara")]
pub fn builtin_rules() -> String {
    let raw: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/regras.bin"));
    let text: Vec<u8> = raw.iter().enumerate().map(|(i, b)| b ^ 0xA7 ^ (i as u8)).collect();
    String::from_utf8(text).unwrap_or_default()
}

/// Como `log_event`, mas com a hora em que o fato aconteceu.
pub fn log_event_at(d: &Dirs, time: u64, level: Level, code: &str, title: &str, detail: &str) {
    let p = d.events();
    // Rotação simples: passou de 5 MB, guarda um arquivo anterior.
    if std::fs::metadata(&p).map(|m| m.len() > 5 * 1024 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&p, p.with_extension("jsonl.1"));
    }
    let e = Entry { time, level, code: code.to_string(), title: title.to_string(), detail: detail.to_string() };
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
        let _ = writeln!(f, "{}", e.to_line());
    }
}

/// Últimos `n` eventos (lê no máximo o último 1 MB do arquivo).
pub fn read_events(d: &Dirs, n: usize) -> Vec<Entry> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(d.events()) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(1 << 20);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.take(1 << 20).read_to_end(&mut buf);
    crate::eventlog::tail(&String::from_utf8_lossy(&buf), n)
}

/// Motor de varredura com as listas instaladas por update (se houver) e as
/// regras YARA embutidas + instaladas.
pub fn engine(d: &Dirs, use_yara: bool, extra_rules: Option<&Path>) -> Result<crate::scan::Engine, String> {
    let mut e = crate::scan::Engine::builtin();
    // As listas instaladas já tiveram a assinatura conferida na importação e a
    // pasta só é gravável por administrador.
    if let Some(t) = read_capped(&d.lists().join("drivers.tsv"), 64 << 20) {
        let (db, _) = crate::hashdb::HashDb::parse(&t);
        if !db.is_empty() {
            e.drivers = db;
        }
    }
    if let Some(t) = read_capped(&d.lists().join("malware.tsv"), 256 << 20) {
        let (db, _) = crate::hashdb::HashDb::parse(&t);
        if !db.is_empty() {
            e.malware = db;
        }
    }
    #[cfg(feature = "yara")]
    if use_yara {
        use crate::yara::{read_rule_dir, RuleSet};
        let mut sources = vec![("embutidas".to_string(), builtin_rules())];
        if d.yara_rules().is_dir() {
            if let Ok(v) = read_rule_dir(&d.yara_rules()) {
                sources.extend(v);
            }
        }
        if let Some(x) = extra_rules {
            sources.extend(read_rule_dir(x)?);
        }
        e.rules = Some(RuleSet::compile(&sources)?);
    }
    #[cfg(not(feature = "yara"))]
    {
        let _ = use_yara;
        if extra_rules.is_some() {
            return Err("este binário foi compilado sem YARA".into());
        }
    }
    Ok(e)
}
