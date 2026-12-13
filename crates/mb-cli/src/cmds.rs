//! Comandos de gerenciamento (firewall, quarentena, banimentos, auditorias,
//! updates, instalação).

use mb_core::store::{log_event, now, read_events, write_atomic, Dirs, State, UPDATE_PUBLIC_KEY, ZONES_BUILTIN};
use crate::sys;
use mb_core::eventlog::fmt_time;
use mb_core::fw::{rules_to_text, Action, Cidr, Mode, Rule, Target};
use mb_core::report::{Finding, Level};
use std::path::{Path, PathBuf};

type R = Result<Option<Level>, String>;

fn need_admin() -> Result<(), String> {
    if sys::is_elevated() {
        Ok(())
    } else {
        Err("este comando muda a proteção: abra o terminal como administrador".to_string())
    }
}

fn print_findings(fs: &[Finding]) -> Option<Level> {
    for f in fs {
        outln!("  [{}] {}", f.level.label(), f.title);
        for l in f.detail.lines() {
            outln!("        {l}");
        }
        if !f.fix.is_empty() {
            outln!("        > {}", f.fix);
        }
        outln!();
    }
    fs.iter().map(|f| f.level).max()
}

fn apply(d: &Dirs) -> Result<(), String> {
    let st = State::load(d);
    outln!("{}", sys::apply_plan(&st.plan(now()))?);
    Ok(())
}

fn valid_zone_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 40 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn status(d: &Dirs) -> R {
    let st = State::load(d);
    let t = now();
    outln!("MortalBow {}", mb_core::VERSION);
    outln!("  dados:        {}", d.data.display());
    outln!("  serviço:      {}", match sys::service_running(crate::svc::SERVICE_NAME) { Some(true) => "rodando", Some(false) => "parado", None => "não instalado" });
    outln!("  firewall:     modo {}{}", st.config.mode.label(), if st.config.isolate { "  *** ISOLAMENTO ATIVO: rede cortada ***" } else { "" });
    outln!("  furtivo:      {}", if st.config.stealth { "ligado (entrada recusada)" } else { "desligado" });
    outln!("  filtros:      {}", match sys::filter_count() { Ok(n) => format!("{n} ativos no Windows"), Err(e) => format!("não consultei ({e})") });
    outln!("  regras:       {}", st.rules.len());
    outln!("  zonas ativas: {}", if st.zones.is_empty() { "nenhuma".to_string() } else { st.zones.iter().map(|(n, v)| format!("{n} ({})", v.len())).collect::<Vec<_>>().join(", ") });
    outln!("  banidos:      {}", st.bans.active(t).len());
    outln!("  quarentena:   {} arquivo(s)", mb_core::quarantine::list(&d.quarantine()).len());
    outln!("  vigiando:     {}", if st.config.watch_dirs.is_empty() { "nenhuma pasta".to_string() } else { st.config.watch_dirs.join("; ") });
    for w in &st.warnings {
        outln!("  aviso: {w}");
    }
    let ev = read_events(d, 5);
    if !ev.is_empty() {
        outln!("\nÚltimos eventos:");
        for e in ev {
            outln!("  {} [{}] {}", fmt_time(e.time), e.level.label(), e.title);
        }
    }
    Ok(if st.config.isolate { Some(Level::High) } else { None })
}

pub fn fw(d: &Dirs, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut st = State::load(d);
    match a.as_slice() {
        [] => {
            outln!("modo: {}{}", st.config.mode.label(), if st.config.isolate { " (ISOLAMENTO ATIVO)" } else { "" });
            if st.rules.is_empty() {
                outln!("sem regras");
            }
            for (i, r) in st.rules.iter().enumerate() {
                outln!("{:3}  {}", i + 1, r.to_line());
            }
            outln!("zonas ativas: {}", st.zones.iter().map(|z| z.0.as_str()).collect::<Vec<_>>().join(", "));
            outln!("filtros no plano: {}", st.plan(now()).len());
            return Ok(None);
        }
        ["zonas"] => {
            let active: Vec<&str> = st.zones.iter().map(|z| z.0.as_str()).collect();
            let mut names: Vec<String> = std::fs::read_dir(d.zones_available()).map(|rd| rd.filter_map(|e| e.ok()).filter_map(|e| e.path().file_stem().map(|s| s.to_string_lossy().to_string())).collect()).unwrap_or_default();
            names.sort();
            for n in names {
                outln!("{} {n}", if active.contains(&n.as_str()) { "[ativa]  " } else { "[inativa]" });
            }
            return Ok(None);
        }
        ["aplicar"] => {
            need_admin()?;
        }
        ["modo", m] => {
            need_admin()?;
            st.config.mode = Mode::parse(m).ok_or("modo deve ser 'livre' ou 'restrito'")?;
            write_atomic(&d.config(), &st.config.to_text()).map_err(|e| e.to_string())?;
            log_event(d, Level::Info, "fw.modo", &format!("Firewall em modo {}", st.config.mode.label()), "");
        }
        [verb @ ("permitir" | "bloquear"), alvo] => {
            need_admin()?;
            let action = if *verb == "permitir" { Action::Allow } else { Action::Block };
            let target = match Cidr::parse(alvo) {
                Some(c) => Target::Ip(c),
                None => {
                    let r = Rule::parse(&format!("{verb} app {alvo}")).ok_or("alvo deve ser um IP/rede ou o caminho completo de um executável (ex.: C:\\pasta\\app.exe)")?;
                    if let Target::App(p) = &r.target {
                        if !Path::new(p).is_file() {
                            outln!("aviso: {p} não existe agora; a regra só vale quando o arquivo existir");
                        }
                    }
                    r.target
                }
            };
            let rule = Rule { action, target };
            st.rules.retain(|x| !x.same_target(&rule));
            log_event(d, Level::Info, "fw.regra", "Regra de firewall adicionada", &rule.to_line());
            st.rules.push(rule);
            write_atomic(&d.rules(), &rules_to_text(&st.rules)).map_err(|e| e.to_string())?;
        }
        ["remover", n] => {
            need_admin()?;
            let i: usize = n.parse().ok().filter(|i| *i >= 1 && *i <= st.rules.len()).ok_or("número de regra inválido (veja 'mortalbow fw')")?;
            let r = st.rules.remove(i - 1);
            write_atomic(&d.rules(), &rules_to_text(&st.rules)).map_err(|e| e.to_string())?;
            log_event(d, Level::Info, "fw.regra", "Regra de firewall removida", &r.to_line());
        }
        ["zona", op @ ("ativar" | "desativar"), nome] => {
            need_admin()?;
            if !valid_zone_name(nome) {
                return Err("nome de zona inválido".into());
            }
            let dest = d.zones().join(format!("{nome}.txt"));
            if *op == "ativar" {
                let src = d.zones_available().join(format!("{nome}.txt"));
                let text = std::fs::read_to_string(&src).map_err(|_| format!("zona '{nome}' não existe (veja 'mortalbow fw zonas')"))?;
                write_atomic(&dest, &text).map_err(|e| e.to_string())?;
            } else {
                std::fs::remove_file(&dest).map_err(|_| format!("zona '{nome}' não está ativa"))?;
            }
            log_event(d, Level::Info, "fw.zona", &format!("Zona {nome}: {op}"), "");
        }
        _ => return Err("uso: fw | fw modo <livre|restrito> | fw permitir|bloquear <app ou ip> | fw remover <n> | fw zonas | fw zona ativar|desativar <nome> | fw aplicar".into()),
    }
    apply(d)?;
    Ok(None)
}

pub fn isolate(d: &Dirs, args: &[String]) -> R {
    need_admin()?;
    let on = match args.first().map(|s| s.as_str()) {
        Some("on") => true,
        Some("off") => false,
        _ => return Err("uso: isolate on|off".into()),
    };
    let mut st = State::load(d);
    st.config.isolate = on;
    write_atomic(&d.config(), &st.config.to_text()).map_err(|e| e.to_string())?;
    log_event(d, if on { Level::High } else { Level::Info }, "isolamento", if on { "Isolamento ativado: rede cortada" } else { "Isolamento desativado" }, "");
    apply(d)?;
    Ok(None)
}

pub fn set(d: &Dirs, args: &[String]) -> R {
    need_admin()?;
    let [k, v] = args else { return Err("uso: set <chave> <valor>   (chaves: veja config.txt)".into()) };
    if matches!(k.as_str(), "vigiar" | "ban_nunca" | "proteger" | "camera_confiavel") {
        return Err("para listas use: watch, protect, trust, ou edite config.txt".into());
    }
    let st = State::load(d);
    let (cfg, warn) = mb_core::config::Config::parse(&format!("{}\n{k} = {v}\n", st.config.to_text()));
    if let Some(w) = warn.last() {
        return Err(format!("valor recusado ({w})"));
    }
    write_atomic(&d.config(), &cfg.to_text()).map_err(|e| e.to_string())?;
    log_event(d, Level::Info, "config", "Configuração alterada", &format!("{k} = {v}"));
    outln!("gravado: {k} = {v}");
    // Só estas chaves mudam os filtros; as outras o serviço relê sozinho.
    if matches!(k.as_str(), "modo" | "isolamento" | "furtivo") {
        apply(d)?;
    }
    Ok(None)
}

pub fn watch(d: &Dirs, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut st = State::load(d);
    match a.as_slice() {
        [] | ["list"] => {
            for w in &st.config.watch_dirs {
                outln!("{w}");
            }
            return Ok(None);
        }
        ["add", dir] => {
            need_admin()?;
            if !Path::new(dir).is_dir() {
                return Err(format!("{dir}: não é uma pasta"));
            }
            if !st.config.watch_dirs.iter().any(|x| x.eq_ignore_ascii_case(dir)) {
                st.config.watch_dirs.push(dir.to_string());
            }
        }
        ["remove", dir] => {
            need_admin()?;
            st.config.watch_dirs.retain(|x| !x.eq_ignore_ascii_case(dir));
        }
        _ => return Err("uso: watch [list] | watch add <pasta> | watch remove <pasta>".into()),
    }
    write_atomic(&d.config(), &st.config.to_text()).map_err(|e| e.to_string())?;
    outln!("pastas vigiadas: {}", st.config.watch_dirs.len());
    Ok(None)
}

pub fn stealth(d: &Dirs, args: &[String]) -> R {
    need_admin()?;
    let on = match args.first().map(|s| s.as_str()) {
        Some("on") => true,
        Some("off") => false,
        _ => return Err("uso: stealth on|off".into()),
    };
    let mut st = State::load(d);
    st.config.stealth = on;
    write_atomic(&d.config(), &st.config.to_text()).map_err(|e| e.to_string())?;
    log_event(d, Level::Info, "furtivo", if on { "Modo furtivo ligado: conexões de entrada recusadas" } else { "Modo furtivo desligado" }, "");
    apply(d)?;
    Ok(None)
}

/// Pastas protegidas contra ransomware (arquivo-isca + detecção de rajada).
pub fn protect(d: &Dirs, args: &[String]) -> R {
    use mb_core::ransom;
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut st = State::load(d);
    let mut reg = ransom::parse_registry(&std::fs::read_to_string(d.canaries()).unwrap_or_default());
    match a.as_slice() {
        [] | ["list"] => {
            if st.config.protect_dirs.is_empty() {
                outln!("nenhuma pasta protegida");
            }
            for p in &st.config.protect_dirs {
                let state = reg.iter().find(|(c, _)| c.starts_with(p)).map(|(c, h)| match ransom::check(c, h) {
                    ransom::CanaryState::Ok => "isca intacta",
                    ransom::CanaryState::Missing => "ISCA SUMIU",
                    ransom::CanaryState::Changed => "ISCA ALTERADA",
                });
                outln!("{p}  ({})", state.unwrap_or("sem isca"));
            }
            return Ok(None);
        }
        ["add", dir] => {
            need_admin()?;
            let full = std::path::absolute(dir).map_err(|e| e.to_string())?;
            if !full.is_dir() {
                return Err(format!("{dir}: não é uma pasta"));
            }
            // Isca antiga (alterada/renomeada) é substituída.
            let old = full.join(ransom::CANARY_NAME);
            if old.exists() && reg.iter().any(|(c, h)| *c == old && ransom::check(c, h) != ransom::CanaryState::Ok) {
                let _ = std::fs::remove_file(&old);
            }
            let (path, sha) = ransom::plant(&full).map_err(|e| format!("não plantei a isca: {e}"))?;
            reg.retain(|(c, _)| *c != path);
            reg.push((path.clone(), sha));
            let s = full.display().to_string();
            if !st.config.protect_dirs.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                st.config.protect_dirs.push(s);
            }
            outln!("protegida: {}\nisca: {} (não apague nem edite)", full.display(), path.display());
        }
        ["remove", dir] => {
            need_admin()?;
            let full = std::path::absolute(dir).map_err(|e| e.to_string())?;
            let s = full.display().to_string();
            st.config.protect_dirs.retain(|x| !x.eq_ignore_ascii_case(&s));
            let canary = full.join(ransom::CANARY_NAME);
            reg.retain(|(c, _)| *c != canary);
            let _ = std::fs::remove_file(&canary);
        }
        _ => return Err("uso: protect [list] | protect add <pasta> | protect remove <pasta>".into()),
    }
    write_atomic(&d.canaries(), &ransom::registry_to_text(&reg)).map_err(|e| e.to_string())?;
    write_atomic(&d.config(), &st.config.to_text()).map_err(|e| e.to_string())?;
    Ok(None)
}

/// Programa de confiança para câmera/microfone (não gera aviso).
pub fn trust(d: &Dirs, args: &[String]) -> R {
    need_admin()?;
    let name = args.first().map(|s| s.trim()).filter(|s| s.len() >= 3 && !s.chars().any(|c| c.is_control())).ok_or("uso: trust <nome ou trecho do caminho do programa>  (ex.: trust zoom.exe)")?;
    let mut st = State::load(d);
    if !st.config.camera_trusted.iter().any(|x| x.eq_ignore_ascii_case(name)) {
        st.config.camera_trusted.push(name.to_string());
    }
    write_atomic(&d.config(), &st.config.to_text()).map_err(|e| e.to_string())?;
    outln!("confiável para câmera e microfone: {name}");
    Ok(None)
}

pub fn privacy() -> R {
    let mut uses = sys::device_uses();
    outln!("MortalBow {} — quem usou câmera e microfone\n", mb_core::VERSION);
    if uses.is_empty() {
        outln!("Sem registros (ou este sistema não é Windows).");
    }
    uses.sort_by_key(|u| std::cmp::Reverse(u.start));
    for u in uses.iter().take(60) {
        let quando = if u.stop == 0 { "EM USO AGORA".to_string() } else { fmt_time(mb_core::privacy::filetime_to_unix(u.start)) };
        outln!("  {:10} {}  {}", u.device.label(), quando, u.app);
    }
    Ok(None)
}

pub fn shred(args: &[String]) -> R {
    let files: Vec<&String> = args.iter().filter(|a| *a != "--sim").collect();
    if files.is_empty() || !args.iter().any(|a| a == "--sim") {
        return Err("uso: shred <arquivo>... --sim\nSobrescreve e apaga sem volta. Em SSD a sobrescrita não garante que o dado antigo sumiu do disco.".into());
    }
    for f in files {
        let n = mb_core::shred::shred(Path::new(f)).map_err(|e| format!("{f}: {e}"))?;
        outln!("triturado: {f} ({n} bytes)");
    }
    Ok(None)
}

pub fn quarantine(d: &Dirs, args: &[String]) -> R {
    use mb_core::quarantine as q;
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let dir = d.quarantine();
    match a.as_slice() {
        [] | ["list"] => {
            let v = q::list(&dir);
            if v.is_empty() {
                outln!("quarentena vazia");
            }
            for m in v {
                outln!("{}\n  {}  ({} bytes, {})\n  motivo: {}", m.sha256, m.original, m.size, fmt_time(m.time), m.reason);
            }
        }
        ["add", files @ ..] if !files.is_empty() => {
            need_admin()?;
            // Vários arquivos de uma vez: um erro não impede os outros.
            let mut failed = Vec::new();
            for file in files {
                match q::quarantine_file(Path::new(file), &dir, "enviado manualmente", now(), None) {
                    Ok(m) => {
                        log_event(d, Level::Info, "quarentena", "Arquivo enviado para a quarentena", &format!("{file}\nid {}", m.sha256));
                        outln!("em quarentena: {}", m.sha256);
                    }
                    Err(e) => failed.push(format!("{file}: {e}")),
                }
            }
            if !failed.is_empty() {
                log_event(d, Level::Medium, "quarentena.erro", "Arquivo não foi para a quarentena", &failed.join("\n"));
                return Err(failed.join("\n"));
            }
        }
        ["restore", id] | ["restore", id, _] => {
            need_admin()?;
            let dest = a.get(2).map(PathBuf::from);
            let p = q::restore(&dir, id, dest.as_deref()).map_err(|e| format!("não restaurei: {e}"))?;
            log_event(d, Level::Medium, "quarentena", "Arquivo restaurado da quarentena", &p.display().to_string());
            outln!("restaurado em {}", p.display());
        }
        ["delete", id] => {
            need_admin()?;
            q::delete(&dir, id).map_err(|e| format!("não apaguei: {e}"))?;
            outln!("apagado");
        }
        _ => return Err("uso: quarantine [list] | add <arquivo>... | restore <id> [destino] | delete <id>".into()),
    }
    Ok(None)
}

pub fn ban(d: &Dirs, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut st = State::load(d);
    match a.as_slice() {
        [] | ["list"] => {
            let v = st.bans.active(now());
            if v.is_empty() {
                outln!("nenhum IP banido");
            }
            for (ip, b) in v {
                outln!("{ip}  até {}  ({}ª vez)", fmt_time(b.until), b.count);
            }
        }
        ["remove", ip] => {
            need_admin()?;
            let addr = ip.parse().map_err(|_| "IP inválido")?;
            if !st.bans.unban(addr) {
                return Err("esse IP não está banido".into());
            }
            write_atomic(&d.bans(), &st.bans.to_text()).map_err(|e| e.to_string())?;
            log_event(d, Level::Info, "ban.removido", &format!("Banimento removido: {ip}"), "");
            apply(d)?;
        }
        _ => return Err("uso: ban [list] | ban remove <ip>".into()),
    }
    Ok(None)
}

pub fn harden(d: &Dirs, args: &[String]) -> R {
    use mb_core::harden::plan_fixes;
    // `--plan`: só lista o que o "corrigir tudo" faria (a interface mostra
    // isso antes de pedir a confirmação).
    if args.iter().any(|a| a == "--plan") {
        for f in plan_fixes(&sys::read_harden()?) {
            outln!("{}", f.describe());
        }
        return Ok(None);
    }
    if args.iter().any(|a| a == "--fix") {
        need_admin()?;
        let plan = plan_fixes(&sys::read_harden()?);
        let (mut done, mut failed) = (Vec::new(), Vec::new());
        for f in &plan {
            match sys::apply_fix(f) {
                Ok(()) => done.push(f.describe()),
                Err(e) => failed.push(format!("NÃO FEITO: {} ({e})", f.describe())),
            }
        }
        if plan.is_empty() {
            outln!("Nada para corrigir automaticamente.\n");
        } else {
            let lines: Vec<String> = done.iter().cloned().chain(failed.iter().cloned()).collect();
            log_event(d, if failed.is_empty() { Level::Info } else { Level::Medium }, "hard.corrigido", &format!("Configuração do Windows corrigida: {} de {} item(ns)", done.len(), plan.len()), &lines.join("\n"));
            outln!("Corrigido: {} de {} item(ns)", done.len(), plan.len());
            for l in &lines {
                outln!("  {l}");
            }
            outln!();
        }
    }
    let (f, nota) = mb_core::harden::audit(&sys::read_harden()?);
    outln!("MortalBow {} — hardening do Windows\nNota: {nota}/100\n", mb_core::VERSION);
    if f.is_empty() {
        outln!("Nada a corrigir.");
    }
    Ok(print_findings(&f))
}

pub fn secrets(args: &[String]) -> R {
    let home = match args.first() {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).map_err(|_| "não achei a pasta do usuário; informe: secrets <pasta>")?),
    };
    if !home.is_dir() {
        return Err(format!("{}: não é uma pasta", home.display()));
    }
    let f = mb_core::secrets::scan_home(&home);
    outln!("MortalBow {} — segredos em texto puro em {}\n", mb_core::VERSION, home.display());
    if f.is_empty() {
        outln!("Nada encontrado nos lugares conhecidos.");
    }
    Ok(print_findings(&f))
}

fn user_home(args: &[String]) -> Result<PathBuf, String> {
    let home = match args.first() {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).map_err(|_| "não achei a pasta do usuário; informe a pasta no comando")?),
    };
    if !home.is_dir() {
        return Err(format!("{}: não é uma pasta", home.display()));
    }
    Ok(home)
}

/// Extensões instaladas nos navegadores do usuário (só leitura).
/// `--json`: uma linha por item, para a interface.
pub fn extensions(args: &[String]) -> R {
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let home = user_home(&rest)?;
    let (items, hidden) = mb_core::browsers::audit_extensions(&home);
    if json {
        for i in &items {
            outln!("{}", i.to_json());
        }
        return Ok(None);
    }
    let check = items.iter().filter(|x| x.level >= Level::Medium).count();
    outln!("MortalBow {} — extensões dos navegadores: {} para conferir, {} no total ({} de fábrica não listadas)\n", mb_core::VERSION, check, items.len(), hidden);
    if items.is_empty() {
        outln!("Nenhuma extensão instalada por você (Chrome, Edge, Brave, Vivaldi, Opera, Firefox).");
    }
    for i in &items {
        outln!("{}\n", i.to_text());
    }
    Ok(items.iter().map(|i| i.level).max())
}

/// Abre a página de extensões do navegador, no perfil e na extensão pedidos.
/// É onde a pessoa remove a extensão: o MortalBow não mexe no navegador.
pub fn open_extension(args: &[String]) -> R {
    let [browser, profile, rest @ ..] = args else { return Err("uso: open-extension <navegador> <perfil> [id]".into()) };
    // O caminho do navegador pode vir de uma chave do próprio usuário: nunca
    // abrir isso com privilégio de administrador.
    if sys::is_elevated() {
        return Err("abra a página de extensões sem ser como administrador".into());
    }
    let id = rest.first().map(String::as_str).unwrap_or("");
    let (exe, a) = mb_core::browsers::extension_page(browser, profile, id).ok_or("este navegador não abre a página por aqui: use o menu do navegador > Extensões")?;
    sys::launch_app(exe, &a)?;
    Ok(None)
}

/// DNS que o Windows e cada navegador usam de fato (só leitura).
pub fn dns(args: &[String]) -> R {
    let home = user_home(args)?;
    let (servers, system_doh) = sys::dns_system();
    let facts = mb_core::browsers::DnsFacts { servers, system_doh, browsers: mb_core::browsers::browser_dns(&home) };
    outln!("MortalBow {} — DNS em uso\n", mb_core::VERSION);
    Ok(print_findings(&mb_core::browsers::dns_findings(&facts)))
}

pub fn deps(args: &[String]) -> R {
    let mut dir: Option<&str> = None;
    let mut feed = mb_core::deps::Feed::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--feed" {
            i += 1;
            let p = args.get(i).ok_or("--feed precisa de um arquivo")?;
            feed = mb_core::deps::Feed::parse(&std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?);
        } else {
            dir = Some(&args[i]);
        }
        i += 1;
    }
    let dir = Path::new(dir.ok_or("uso: deps <pasta do projeto> [--feed <lista de pacotes maliciosos>]")?);
    if !dir.is_dir() {
        return Err(format!("{}: não é uma pasta", dir.display()));
    }
    let (f, files) = mb_core::deps::audit_dir(dir, &feed);
    outln!("MortalBow {} — dependências: {files} arquivo(s) de lock/requirements, feed com {} entradas\n", mb_core::VERSION, feed.len());
    if feed.is_empty() {
        outln!("(sem --feed: pacotes maliciosos conhecidos não são conferidos, só origem, scripts e versões)\n");
    }
    if f.is_empty() {
        outln!("Nada encontrado.");
    }
    Ok(print_findings(&f))
}

pub fn events(d: &Dirs, args: &[String]) -> R {
    let n = args.first().and_then(|s| s.parse().ok()).unwrap_or(30usize).min(5000);
    for e in read_events(d, n) {
        outln!("{} [{}] {}", fmt_time(e.time), e.level.label(), e.title);
        for l in e.detail.lines() {
            outln!("        {l}");
        }
    }
    Ok(None)
}

pub fn keygen(args: &[String]) -> R {
    let file = args.first().ok_or("uso: keygen <arquivo para guardar a chave PRIVADA>")?;
    let (sk, pk) = mb_core::update::keygen()?;
    // create_new: nunca sobrescreve uma chave existente.
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(file).map_err(|e| format!("{file}: {e}"))?;
    use std::io::Write;
    writeln!(f, "{sk}").map_err(|e| e.to_string())?;
    outln!("chave privada gravada em {file} — guarde fora do repositório e nunca publique");
    outln!("chave pública (coloque no arquivo update.pub e recompile):\n{pk}");
    Ok(None)
}

pub fn sign(args: &[String]) -> R {
    let [key, bundle] = args else { return Err("uso: sign <arquivo da chave privada> <pacote>".into()) };
    let sk = std::fs::read_to_string(key).map_err(|e| format!("{key}: {e}"))?;
    let data = std::fs::read(bundle).map_err(|e| format!("{bundle}: {e}"))?;
    mb_core::update::parse_bundle(&data)?;
    let sig = mb_core::update::sign(sk.trim(), &data)?;
    let out = format!("{bundle}.sig");
    std::fs::write(&out, format!("{sig}\n")).map_err(|e| format!("{out}: {e}"))?;
    outln!("assinatura gravada em {out}");
    Ok(None)
}

pub fn update(d: &Dirs, args: &[String]) -> R {
    need_admin()?;
    let bundle = args.first().ok_or("uso: update <pacote>   (a assinatura deve estar em <pacote>.sig)")?;
    let data = std::fs::read(bundle).map_err(|e| format!("{bundle}: {e}"))?;
    if data.len() > 256 * 1024 * 1024 {
        return Err("pacote grande demais".into());
    }
    let sig = std::fs::read_to_string(format!("{bundle}.sig")).map_err(|e| format!("{bundle}.sig: {e}"))?;
    let versions = std::fs::read_to_string(d.versions()).unwrap_or_default();
    let b = mb_core::update::accept(UPDATE_PUBLIC_KEY.trim(), &data, &sig, |k| mb_core::update::versions_get(&versions, k))?;
    // Valida o conteúdo antes de instalar: lista quebrada não pode entrar.
    match &b.kind {
        mb_core::update::Kind::Drivers | mb_core::update::Kind::Malware => {
            let (db, bad) = mb_core::hashdb::HashDb::parse(&b.body);
            if db.is_empty() || !bad.is_empty() {
                return Err(format!("lista com {} linha(s) inválida(s) ou vazia", bad.len()));
            }
        }
        mb_core::update::Kind::Zone(_) => {
            let (nets, bad) = mb_core::fw::parse_zone(&b.body);
            if nets.is_empty() || bad > 0 {
                return Err(format!("zona vazia ou com {bad} linha(s) inválida(s)"));
            }
        }
        mb_core::update::Kind::Yara(_) => {
            #[cfg(feature = "yara")]
            mb_core::yara::RuleSet::compile(&[("pacote".to_string(), b.body.clone())])?;
        }
    }
    write_atomic(&d.data.join(b.kind.file_name()), &b.body).map_err(|e| e.to_string())?;
    write_atomic(&d.versions(), &mb_core::update::versions_set(&versions, &b.kind, b.version)).map_err(|e| e.to_string())?;
    log_event(d, Level::Info, "update", &format!("Lista atualizada: {} versão {}", b.kind.label(), b.version), "");
    outln!("instalado: {} versão {}", b.kind.label(), b.version);
    Ok(None)
}

/// Cria a pasta de dados com os arquivos iniciais (sem sobrescrever nada).
pub fn init_data(d: &Dirs) -> Result<(), String> {
    for p in [d.data.clone(), d.zones(), d.zones_available(), d.quarantine(), d.lists(), d.yara_rules()] {
        std::fs::create_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    if !d.config().exists() {
        let mut c = mb_core::config::Config::default();
        if let Ok(home) = std::env::var("USERPROFILE") {
            let dl = Path::new(&home).join("Downloads");
            if dl.is_dir() {
                c.watch_dirs.push(dl.display().to_string());
            }
        }
        write_atomic(&d.config(), &c.to_text()).map_err(|e| e.to_string())?;
    }
    if !d.rules().exists() {
        write_atomic(&d.rules(), &rules_to_text(&[])).map_err(|e| e.to_string())?;
    }
    for (name, text) in ZONES_BUILTIN {
        let p = d.zones_available().join(format!("{name}.txt"));
        if !p.exists() {
            write_atomic(&p, text).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn install(d: &Dirs, args: &[String]) -> R {
    use std::ffi::OsString;
    use std::process::Command;
    use std::time::Duration;
    use windows_service::service::{ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceType};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    need_admin()?;
    let sys32 = Path::new(&mb_core::store::system_root()).join("System32");

    // 1. Programa em Arquivos de Programas (pasta que usuário comum não grava).
    let dest_dir = mb_win::shell::program_dir();
    std::fs::create_dir_all(&dest_dir).map_err(|e| format!("{}: {e}", dest_dir.display()))?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let dest = dest_dir.join("mortalbow.exe");
    if !me.to_string_lossy().eq_ignore_ascii_case(&dest.to_string_lossy()) {
        std::fs::copy(&me, &dest).map_err(|e| format!("não copiei o programa (o serviço está rodando? rode 'mortalbow uninstall' antes): {e}"))?;
        if let Some(ui) = me.parent().map(|p| p.join("mortalbow-ui.exe")).filter(|p| p.is_file()) {
            let _ = std::fs::copy(ui, dest_dir.join("mortalbow-ui.exe"));
        }
    }
    outln!("programa: {}", dest.display());
    // Uma desinstalação anterior pode ter agendado a remoção destes arquivos
    // para a reinicialização: desfaz, senão o programa novo sumiria.
    if let Err(e) = sys::cancel_pending_delete(&dest_dir.display().to_string()) {
        outln!("aviso: não revisei as remoções agendadas ({e}); se desinstalou há pouco, reinicie e instale de novo");
    }

    // 2. Pasta de dados: sistema e administradores gravam; usuários só leem;
    //    quarentena fechada para usuários. SIDs em vez de nomes (independe do idioma).
    //    ProgramData deixa qualquer usuário criar pastas: se a nossa já existia
    //    antes da instalação, pode ter sido plantada. Por isso tomamos a posse
    //    e refazemos as permissões de tudo que está dentro.
    let preexisting = d.data.exists() && sys::service_running(crate::svc::SERVICE_NAME).is_none();
    init_data(d)?;
    let icacls = sys32.join("icacls.exe");
    let run = |args: &[&std::ffi::OsStr]| Command::new(&icacls).args(args).output().map(|o| o.status.success()).unwrap_or(false);
    let os = std::ffi::OsStr::new;
    let mut acl_ok = run(&[d.data.as_os_str(), os("/setowner"), os("*S-1-5-32-544"), os("/T"), os("/C")]);
    acl_ok &= run(&[d.data.as_os_str(), os("/inheritance:r"), os("/grant:r"), os("*S-1-5-18:(OI)(CI)F"), os("*S-1-5-32-544:(OI)(CI)F"), os("*S-1-5-32-545:(OI)(CI)RX")]);
    acl_ok &= run(&[d.data.join("*").as_os_str(), os("/reset"), os("/T"), os("/C")]);
    acl_ok &= run(&[d.quarantine().as_os_str(), os("/inheritance:r"), os("/grant:r"), os("*S-1-5-18:(OI)(CI)F"), os("*S-1-5-32-544:(OI)(CI)F")]);
    if !acl_ok {
        outln!("AVISO: não consegui ajustar todas as permissões de {}. Confira antes de confiar na configuração.", d.data.display());
    }
    if preexisting {
        outln!("AVISO: a pasta de dados já existia antes da instalação. Revise config.txt e regras.txt: se não foi você que criou, apague-os e instale de novo.");
    }
    outln!("dados: {}", d.data.display());

    // 3. Auditoria do Windows: conexões bloqueadas (5157), logons falhos (4625)
    //    e criação de processos com linha de comando (4688).
    let auditpol = sys32.join("auditpol.exe");
    for (guid, what) in [("{0CCE9226-69AE-11D9-BED3-505054503030}", "/failure:enable"), ("{0CCE9215-69AE-11D9-BED3-505054503030}", "/failure:enable"), ("{0CCE922B-69AE-11D9-BED3-505054503030}", "/success:enable")] {
        let ok = Command::new(&auditpol).args(["/set", &format!("/subcategory:{guid}"), what]).output().map(|o| o.status.success()).unwrap_or(false);
        if !ok {
            outln!("aviso: não liguei a auditoria {guid} (parte dos avisos pode não funcionar)");
        }
    }
    if let Err(e) = sys::enable_cmdline_audit() {
        outln!("aviso: não liguei o registro da linha de comando ({e}); a detecção comportamental fica limitada");
    }

    // 4. Serviço.
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map_err(|e| format!("gerenciador de serviços: {e}"))?;
    let info = ServiceInfo {
        name: OsString::from(crate::svc::SERVICE_NAME),
        display_name: OsString::from("MortalBow"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: dest.clone(),
        launch_arguments: vec![OsString::from("service-run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let svc = match m.open_service(crate::svc::SERVICE_NAME, access) {
        Ok(s) => {
            s.change_config(&info).map_err(|e| format!("não atualizei o serviço: {e}"))?;
            s
        }
        Err(_) => m.create_service(&info, access).map_err(|e| format!("não criei o serviço: {e}"))?,
    };
    let _ = svc.set_description("MortalBow: firewall, escudo de drivers e vigia de arquivos.");
    // Se o serviço for morto, o Windows reinicia sozinho.
    let restart = |s: u64| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(s) };
    let _ = svc.update_failure_actions(ServiceFailureActions { reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)), reboot_msg: None, command: None, actions: Some(vec![restart(2), restart(5), restart(10)]) });
    let _ = svc.set_failure_actions_on_non_crash_failures(true);

    // 5. Firewall e partida.
    apply(d)?;
    if sys::service_running(crate::svc::SERVICE_NAME) != Some(true) {
        svc.start::<OsString>(&[]).map_err(|e| format!("serviço criado, mas não iniciou: {e}"))?;
    }
    // 6. Atalhos e entrada em "Aplicativos instalados" (para todos os usuários;
    //    só administrador grava nesses lugares).
    let ui = dest_dir.join("mortalbow-ui.exe");
    if ui.is_file() {
        let ui_s = ui.display().to_string();
        let mut where_ = vec![mb_win::shell::Folder::StartMenu];
        if args.iter().any(|a| a == "--desktop") {
            where_.push(mb_win::shell::Folder::Desktop);
        }
        for w in where_ {
            let r = mb_win::shell::folder(w).and_then(|f| mb_win::shell::create_shortcut(&Path::new(&f).join(SHORTCUT).display().to_string(), &ui_s, "MortalBow: proteção do computador"));
            match r {
                Ok(()) => outln!("atalho criado"),
                Err(e) => outln!("aviso: {e}"),
            }
        }
        let reg = || -> std::io::Result<()> {
            let (k, _) = winreg::HKLM.create_subkey(UNINSTALL_KEY)?;
            k.set_value("DisplayName", &"MortalBow")?;
            k.set_value("DisplayVersion", &mb_core::VERSION)?;
            k.set_value("Publisher", &"ElChefZ")?;
            k.set_value("DisplayIcon", &ui_s)?;
            k.set_value("InstallLocation", &dest_dir.display().to_string())?;
            k.set_value("UninstallString", &format!("\"{ui_s}\" --uninstall"))?;
            k.set_value("NoModify", &1u32)?;
            k.set_value("NoRepair", &1u32)?;
            let kb = [&dest, &ui].iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len() / 1024).sum::<u64>();
            k.set_value("EstimatedSize", &(kb.min(u32::MAX as u64) as u32))
        };
        if let Err(e) = reg() {
            outln!("aviso: não registrei em Aplicativos instalados ({e})");
        }
    }
    log_event(d, Level::Info, "instalacao", "MortalBow instalado", &dest.display().to_string());
    outln!("serviço MortalBow instalado e iniciado");
    Ok(None)
}

#[cfg(windows)]
const SHORTCUT: &str = "MortalBow.lnk";
#[cfg(windows)]
const UNINSTALL_KEY: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\MortalBow";

/// Liga a proteção em tempo real (inicia o serviço).
#[cfg(windows)]
pub fn start() -> R {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    need_admin()?;
    if sys::service_running(crate::svc::SERVICE_NAME) == Some(true) {
        outln!("a proteção já está ligada");
        return Ok(None);
    }
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|e| format!("gerenciador de serviços: {e}"))?;
    let s = m.open_service(crate::svc::SERVICE_NAME, ServiceAccess::START).map_err(|e| format!("o serviço não está instalado ({e}); rode o instalador"))?;
    s.start::<std::ffi::OsString>(&[]).map_err(|e| format!("não iniciei o serviço: {e}"))?;
    outln!("proteção ligada");
    Ok(None)
}

#[cfg(not(windows))]
pub fn start() -> R {
    Err("o serviço só existe no Windows".into())
}

#[cfg(windows)]
pub fn uninstall(d: &Dirs, args: &[String]) -> R {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    need_admin()?;
    if let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        if let Ok(s) = m.open_service(crate::svc::SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
            if s.query_status().map(|x| x.current_state != ServiceState::Stopped).unwrap_or(false) {
                let _ = s.stop();
                for _ in 0..50 {
                    if s.query_status().map(|x| x.current_state == ServiceState::Stopped).unwrap_or(true) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
            s.delete().map_err(|e| format!("não removi o serviço: {e}"))?;
            outln!("serviço removido");
        }
    }
    outln!("filtros de firewall removidos: {}", mb_win::wfp::remove_all()?);
    if args.iter().any(|a| a == "--purge") {
        std::fs::remove_dir_all(&d.data).map_err(|e| format!("não apaguei {}: {e}", d.data.display()))?;
        outln!("dados apagados (inclusive a quarentena)");
    } else {
        outln!("dados mantidos em {} (use --purge para apagar, inclusive a quarentena)", d.data.display());
    }
    // Atalhos e entrada em "Aplicativos instalados".
    for w in [mb_win::shell::Folder::StartMenu, mb_win::shell::Folder::Desktop] {
        if let Ok(f) = mb_win::shell::folder(w) {
            let _ = std::fs::remove_file(Path::new(&f).join(SHORTCUT));
        }
    }
    let _ = winreg::HKLM.delete_subkey_all(UNINSTALL_KEY);
    // Pasta do programa: só os executáveis conhecidos e a pasta se ficar vazia
    // (nada de apagar em árvore). Um .exe em uso não se apaga: fica agendado
    // para a próxima reinicialização.
    let prog = mb_win::shell::program_dir();
    if prog.is_dir() {
        let mut pending = false;
        for f in ["mortalbow-ui.exe", "mortalbow.exe"] {
            let p = prog.join(f);
            // A interface pode estar fechando agora: algumas tentativas.
            let mut gone = !p.exists();
            for _ in 0..15 {
                if gone {
                    break;
                }
                gone = std::fs::remove_file(&p).is_ok();
                if !gone {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
            if !gone {
                pending = true;
                let _ = mb_win::shell::delete_on_reboot(&p.display().to_string());
            }
        }
        if pending {
            let _ = mb_win::shell::delete_on_reboot(&prog.display().to_string());
            outln!("o que estava em uso em {} some na próxima reinicialização", prog.display());
        } else {
            match std::fs::remove_dir(&prog) {
                Ok(()) => outln!("pasta do programa removida: {}", prog.display()),
                Err(e) => outln!("não removi {} ({e}); apague a pasta à mão", prog.display()),
            }
        }
    }
    Ok(None)
}

#[cfg(not(windows))]
pub fn install(_d: &Dirs, _args: &[String]) -> R {
    Err("a instalação só existe no Windows".into())
}

#[cfg(not(windows))]
pub fn uninstall(_d: &Dirs, _args: &[String]) -> R {
    Err("a instalação só existe no Windows".into())
}
