//! MortalBow — linha de comando.
#![forbid(unsafe_code)]

/// Como `println!`, mas no idioma do usuário (o texto de origem é português).
macro_rules! outln {
    () => {
        println!()
    };
    ($($a:tt)*) => {
        println!("{}", mb_core::i18n::tr(&format!($($a)*)))
    };
}
/// Como `eprintln!`, no idioma do usuário.
macro_rules! errln {
    ($($a:tt)*) => {
        eprintln!("{}", mb_core::i18n::tr(&format!($($a)*)))
    };
}

mod cmds;
mod daemon;
mod svc;
mod sys;

use mb_core::drivers::{check_service_location, driver_finding, match_driver, normalize_image_path, posture_findings};
use mb_core::hash::hex;
use mb_core::report::{json_str, Finding, Level};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USO: &str = "\
MortalBow — proteção contra software malicioso

VARREDURA E AUDITORIAS (não precisam de administrador)
  scan <caminho>... [--rules <pasta>] [--no-yara] [--all] [--max-size <MB>] [--json]
  drivers [--dir <pasta>] [--json]   drivers vulneráveis e proteções do Windows
  harden [--plan|--fix]              nota de segurança do Windows; --fix corrige o que é seguro
  secrets [pasta do usuário]         credenciais guardadas em texto puro
  extensions [--json] [pasta]        extensões dos navegadores e o que elas podem ler
  open-extension <nav> <perfil> [id] abre a página de extensões do navegador
  dns [pasta do usuário]             DNS que o Windows e cada navegador usam
  deps <projeto> [--feed <arquivo>]  dependências (Cargo.lock, package-lock, requirements)
  privacy                            quem usou câmera e microfone
  hash <arquivo>                     SHA-256 e Authentihash
  shred <arquivo>... --sim           sobrescreve e apaga sem volta
  status · events [n] · fw · fw zonas · ban · quarantine · watch

PROTEÇÃO (terminal como administrador)
  install [--desktop] · uninstall [--purge] · start
  fw modo <livre|restrito>           livre: tudo sai menos o bloqueado; restrito: o contrário
  fw permitir|bloquear <app ou ip>   fw remover <n>   fw aplicar
  fw zona ativar|desativar <nome>
  isolate on|off                     corta toda a rede
  stealth on|off                     modo furtivo: recusa conexões de entrada e ping
  protect add|remove <pasta>         anti-ransomware: arquivo-isca + detecção de rajada
  trust <programa>                   não avisar quando ele usar câmera/microfone
  watch add|remove <pasta>           pastas vigiadas em tempo real
  quarantine add <arquivo> | restore <id> [destino] | delete <id>
  ban remove <ip>
  set <chave> <valor>                ex.: set quarentena_automatica sim
  update <pacote>                    instala lista assinada (<pacote>.sig ao lado)

DESENVOLVIMENTO
  keygen <arquivo> · sign <chave> <pacote> · service-run --foreground · version

SAÍDA: 0 = nada relevante · 1 = achado MÉDIO ou maior · 2 = erro
";

fn print_finding(f: &Finding) {
    outln!("  [{}] {}", f.level.label(), f.title);
    for l in f.detail.lines() {
        outln!("        {l}");
    }
    if !f.fix.is_empty() {
        outln!("        > {}", f.fix);
    }
}

fn exit_for(worst: Option<Level>) -> ExitCode {
    if worst.map(|l| l >= Level::Medium).unwrap_or(false) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn erro(msg: impl AsRef<str>) -> ExitCode {
    errln!("erro: {}", msg.as_ref());
    ExitCode::from(2)
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut rules_dir: Option<PathBuf> = None;
    let (mut no_yara, mut all, mut json) = (false, false, false);
    let mut max_mb: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rules" => {
                i += 1;
                match args.get(i) {
                    Some(v) => rules_dir = Some(PathBuf::from(v)),
                    None => return erro("--rules precisa de uma pasta"),
                }
            }
            "--max-size" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    Some(v) if v > 0 => max_mb = Some(v),
                    _ => return erro("--max-size precisa de um número de MB maior que zero"),
                }
            }
            "--no-yara" => no_yara = true,
            "--all" => all = true,
            "--json" => json = true,
            "--" => {
                paths.extend(args[i + 1..].iter().map(PathBuf::from));
                break;
            }
            a if a.starts_with("--") => return erro(format!("opção desconhecida: {a}")),
            a => paths.push(PathBuf::from(a)),
        }
        i += 1;
    }
    if paths.is_empty() {
        return erro("informe ao menos um caminho. Ex.: mortalbow scan C:\\Users\\voce\\Downloads");
    }

    let dirs = mb_core::store::Dirs::detect();
    let mut engine = match mb_core::store::engine(&dirs, !no_yara, rules_dir.as_deref()) {
        Ok(e) => e,
        Err(e) => return erro(format!("regras YARA: {e}")),
    };
    if let Some(mb) = max_mb {
        engine.limits.max_file_size = mb.saturating_mul(1024 * 1024);
        engine.limits.full_scan_size = engine.limits.full_scan_size.min(engine.limits.max_file_size);
    }

    if !json {
        #[cfg(feature = "yara")]
        let nrules = engine.rules.as_ref().map(|r| r.count()).unwrap_or(0);
        #[cfg(not(feature = "yara"))]
        let nrules = 0;
        outln!("MortalBow {} — base: {} hashes de driver, {} de malware, {} regras YARA", mb_core::VERSION, engine.drivers.len(), engine.malware.len(), nrules);
    }

    let mut worst: Option<Level> = None;
    let mut total = mb_core::scan::Summary::default();
    let mut session = engine.session();
    // Cache de arquivos limpos (por conteúdo). Só com administrador: a pasta
    // de dados é protegida, então um malware comum não consegue adulterá-lo.
    let use_cache = sys::is_elevated() && dirs.data.is_dir();
    if use_cache {
        let bytes = std::fs::read(dirs.cache()).unwrap_or_default();
        session.cache = Some(mb_core::scan::CleanCache::load(&bytes, engine.fingerprint()));
    }
    // Progresso: só em terminal de verdade, na saída de erro, para não sujar
    // relatórios redirecionados para arquivo.
    let show_progress = !json && !all && std::io::IsTerminal::is_terminal(&std::io::stderr());
    let mut seen: u64 = 0;
    let mut seen_bytes: u64 = 0;
    let mut last_tick = std::time::Instant::now();
    for p in &paths {
        let s = session.scan_tree(
            p,
            &mut |r| {
                seen += 1;
                seen_bytes = seen_bytes.saturating_add(r.size);
                // Em JSON (lido pela interface), uma linha de andamento por segundo.
                if json && last_tick.elapsed().as_millis() >= 900 {
                    last_tick = std::time::Instant::now();
                    outln!("{}", mb_core::scan::progress_json(seen, seen_bytes));
                }
                if show_progress && (!r.findings.is_empty() || last_tick.elapsed().as_millis() >= 500) {
                    last_tick = std::time::Instant::now();
                    eprint!("\r{:<40}\r", if r.findings.is_empty() { mb_core::i18n::trs(&format!("  {seen} arquivos analisados...")) } else { String::new() });
                }
                let w = r.worst();
                if w > worst {
                    worst = w;
                }
                let has = !r.findings.is_empty();
                if json {
                    if has || all {
                        outln!("{}", r.to_json());
                    }
                } else if has {
                    outln!("\n{}", r.path.display());
                    for f in &r.findings {
                        print_finding(f);
                    }
                } else if all {
                    outln!("ok  {}{}", r.path.display(), r.note.as_deref().map(|n| format!("  ({n})")).unwrap_or_default());
                }
            },
            &mut |path, e| {
                if !json {
                    errln!("não li {}: {e}", path.display());
                }
            },
        );
        total.files += s.files;
        total.flagged += s.flagged;
        total.skipped += s.skipped;
        total.errors += s.errors;
        total.truncated |= s.truncated;
    }

    if show_progress {
        eprint!("\r{:<40}\r", "");
    }
    if let Some(c) = session.cache.take().filter(|_| use_cache) {
        let tmp = dirs.cache().with_extension("tmp");
        if std::fs::write(&tmp, c.to_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, dirs.cache());
        }
        if !json && c.hits > 0 {
            outln!("\n({} arquivos já conhecidos como limpos pularam a análise pesada)", c.hits);
        }
    }
    if json {
        outln!("{}", mb_core::scan::progress_json(seen, seen_bytes));
        outln!(
            "{{\"resumo\":{{\"arquivos\":{},\"com_achado\":{},\"pulados\":{},\"erros\":{},\"interrompido\":{}}}}}",
            total.files, total.flagged, total.skipped, total.errors, total.truncated
        );
    } else {
        outln!("\n{} arquivos · {} com achado · {} pulados · {} erros de leitura{}", total.files, total.flagged, total.skipped, total.errors, if total.truncated { " · INTERROMPIDO no limite de arquivos" } else { "" });
    }
    if total.files == 0 && total.errors > 0 {
        return ExitCode::from(2);
    }
    exit_for(worst)
}

/// Lê um arquivo de driver com teto de tamanho.
fn read_capped(path: &Path, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    let f = std::fs::File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > cap {
        return Ok(None);
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    f.take(cap + 1).read_to_end(&mut data)?;
    if data.len() as u64 > cap {
        return Ok(None);
    }
    Ok(Some(data))
}

fn sys_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    v.retain(|p| p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("sys")).unwrap_or(false));
    v.sort();
    v
}

fn cmd_drivers(args: &[String]) -> ExitCode {
    const CAP: u64 = 64 * 1024 * 1024;
    let mut dir: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                match args.get(i) {
                    Some(v) => dir = Some(PathBuf::from(v)),
                    None => return erro("--dir precisa de uma pasta"),
                }
            }
            "--json" => json = true,
            a => return erro(format!("opção desconhecida: {a}")),
        }
        i += 1;
    }

    let db = match mb_core::store::engine(&mb_core::store::Dirs::detect(), false, None) {
        Ok(e) => e.drivers,
        Err(e) => return erro(e),
    };
    let mut findings: Vec<Finding> = Vec::new();
    let mut checked = 0u64;
    let mut unread = 0u64;
    let mut seen: HashSet<String> = HashSet::new();
    let mut nservices = 0usize;

    let extra_dir: PathBuf = match dir {
        Some(d) => {
            if !d.is_dir() {
                return erro(format!("{}: não é uma pasta", d.display()));
            }
            d
        }
        None => {
            let info = match sys::read() {
                Ok(i) => i,
                Err(e) => return erro(e),
            };
            findings.extend(posture_findings(&info.posture));
            for rec in info.services.iter().filter(|r| r.is_driver()) {
                nservices += 1;
                if let Some(f) = check_service_location(rec, &info.system_root) {
                    findings.push(f);
                }
                let path = normalize_image_path(&rec.image_path, &rec.name, &info.system_root);
                if !seen.insert(path.to_lowercase()) {
                    continue;
                }
                match read_capped(Path::new(&path), CAP) {
                    Ok(Some(data)) => {
                        checked += 1;
                        if let Some(m) = match_driver(&db, &data) {
                            let loaded_by = if rec.start != 4 { Some(rec.name.as_str()) } else { None };
                            findings.push(driver_finding(&m, &path, loaded_by));
                        }
                    }
                    // Arquivo ausente é comum (serviço que sobrou de desinstalação).
                    Ok(None) | Err(_) => unread += 1,
                }
            }
            Path::new(&info.system_root).join("System32").join("drivers")
        }
    };

    for p in sys_files(&extra_dir) {
        let key = p.display().to_string().to_lowercase();
        if !seen.insert(key) {
            continue;
        }
        match read_capped(&p, CAP) {
            Ok(Some(data)) => {
                checked += 1;
                if let Some(m) = match_driver(&db, &data) {
                    findings.push(driver_finding(&m, &p.display().to_string(), None));
                }
            }
            Ok(None) | Err(_) => unread += 1,
        }
    }

    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    let worst = findings.iter().map(|f| f.level).max();
    if json {
        let items: Vec<String> = findings.iter().map(|f| f.to_json()).collect();
        outln!(
            "{{\"base\":{},\"servicos_de_driver\":{},\"arquivos_conferidos\":{},\"nao_lidos\":{},\"pior\":{},\"achados\":[{}]}}",
            db.len(),
            nservices,
            checked,
            unread,
            worst.map(|l| json_str(l.label())).unwrap_or_else(|| "null".into()),
            items.join(",")
        );
    } else {
        outln!("MortalBow {} — escudo de drivers (base: {} hashes)", mb_core::VERSION, db.len());
        outln!("{nservices} serviços de driver · {checked} arquivos conferidos · {unread} não lidos\n");
        if findings.is_empty() {
            outln!("Nada encontrado.");
        }
        for f in &findings {
            print_finding(f);
            outln!();
        }
    }
    exit_for(worst)
}

fn cmd_hash(args: &[String]) -> ExitCode {
    let Some(p) = args.first() else { return erro("informe o arquivo") };
    match read_capped(Path::new(p), 512 * 1024 * 1024) {
        Ok(Some(data)) => {
            outln!("sha256        {}", hex(&mb_core::hash::sha256_bytes(&data)));
            match mb_core::pe::authentihash_sha256(&data) {
                Some(a) => outln!("authentihash  {}", hex(&a)),
                None => outln!("authentihash  (não é executável PE)"),
            }
            ExitCode::SUCCESS
        }
        Ok(None) => erro("arquivo grande demais (limite 512 MB) ou não é arquivo comum"),
        Err(e) => erro(format!("{p}: {e}")),
    }
}

fn finish(r: Result<Option<Level>, String>) -> ExitCode {
    match r {
        Ok(worst) => exit_for(worst),
        Err(e) => erro(e),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or(&[]);
    sys::init_process();
    sys::init_lang();
    let d = mb_core::store::Dirs::detect();
    match args.first().map(|s| s.as_str()) {
        Some("scan") => cmd_scan(rest),
        Some("drivers") => cmd_drivers(rest),
        Some("hash") => cmd_hash(rest),
        Some("status") => finish(cmds::status(&d)),
        Some("fw") => finish(cmds::fw(&d, rest)),
        Some("isolate") => finish(cmds::isolate(&d, rest)),
        Some("stealth") => finish(cmds::stealth(&d, rest)),
        Some("protect") => finish(cmds::protect(&d, rest)),
        Some("trust") => finish(cmds::trust(&d, rest)),
        Some("privacy") => finish(cmds::privacy()),
        Some("shred") => finish(cmds::shred(rest)),
        Some("set") => finish(cmds::set(&d, rest)),
        Some("watch") => finish(cmds::watch(&d, rest)),
        Some("quarantine") => finish(cmds::quarantine(&d, rest)),
        Some("ban") => finish(cmds::ban(&d, rest)),
        Some("harden") => finish(cmds::harden(&d, rest)),
        Some("secrets") => finish(cmds::secrets(rest)),
        Some("deps") => finish(cmds::deps(rest)),
        Some("extensions") => finish(cmds::extensions(rest)),
        Some("open-extension") => finish(cmds::open_extension(rest)),
        Some("dns") => finish(cmds::dns(rest)),
        Some("events") => finish(cmds::events(&d, rest)),
        Some("update") => finish(cmds::update(&d, rest)),
        Some("keygen") => finish(cmds::keygen(rest)),
        Some("sign") => finish(cmds::sign(rest)),
        Some("install") => finish(cmds::install(&d, rest)),
        Some("start") => finish(cmds::start()),
        Some("uninstall") => finish(cmds::uninstall(&d, rest)),
        Some("init-data") => finish(cmds::init_data(&d).map(|_| None)),
        Some("service-run") => {
            if rest.iter().any(|a| a == "--foreground") {
                svc::run_foreground();
                ExitCode::SUCCESS
            } else {
                finish(svc::run_as_service().map(|_| None))
            }
        }
        Some("version") | Some("--version") | Some("-V") => {
            outln!("mortalbow {}", mb_core::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            print!("{}", mb_core::i18n::tr(USO));
            ExitCode::SUCCESS
        }
        Some(x) => {
            errln!("comando desconhecido: {x}\n");
            eprint!("{}", mb_core::i18n::tr(USO));
            ExitCode::from(2)
        }
    }
}
