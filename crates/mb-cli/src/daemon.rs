//! O laço do serviço. Toda a lógica mora aqui, independente do Windows:
//! o que é específico do sistema entra pela trait `Platform`.
//!
//! A cada volta (`tick`):
//!   1. recarrega config/regras/zonas se mudaram e reaplica o firewall;
//!   2. lê eventos do Windows: logon falho (bane IP) e conexão bloqueada (avisa);
//!   3. procura serviço de driver novo (defesa contra BYOVD);
//!   4. isolamento automático se o antivírus cair logo após driver suspeito;
//!   5. varre arquivos novos nas pastas vigiadas.

use mb_core::store::{log_event, now, write_atomic, Dirs, State};
use mb_core::ban::BanPolicy;
use mb_core::drivers::{check_service_location, driver_finding, match_driver, normalize_image_path, ServiceRecord};
use mb_core::events::{blocked_conn, device_to_dos, failed_logon_ip, parse_event};
use mb_core::fw::FilterSpec;
use mb_core::report::Level;
use mb_core::scan::Engine;
use notify::{RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

pub trait Platform {
    /// Deixa o firewall igual ao plano. Devolve os filtros que não entraram.
    fn apply_plan(&mut self, plan: &[FilterSpec]) -> Result<Vec<String>, String>;
    /// XML dos eventos de segurança com os IDs pedidos e registro maior que `after`.
    fn security_events(&mut self, after: u64, ids: &[u32]) -> Result<Vec<String>, String>;
    /// Últimos usos de câmera e microfone, por aplicativo.
    fn device_uses(&mut self) -> Vec<mb_core::privacy::DeviceUse>;
    /// Número do último registro do log de segurança.
    fn last_security_record(&mut self) -> u64;
    /// Eventos do Defender (1116 a 1119). `None` = primeira vez: últimos 7 dias.
    fn defender_events(&mut self, after: Option<u64>) -> Result<Vec<String>, String>;
    fn last_defender_record(&mut self) -> u64;
    fn driver_services(&mut self) -> Vec<ServiceRecord>;
    fn disable_service(&mut self, name: &str) -> Result<(), String>;
    /// O serviço do Microsoft Defender está rodando? `None` = não deu para saber.
    fn defender_running(&mut self) -> Option<bool>;
    fn dos_map(&mut self) -> Vec<(String, String)>;
    fn system_root(&self) -> String;
}

pub struct Daemon<P: Platform> {
    p: P,
    dirs: Dirs,
    state: State,
    stamp: String,
    engine: Engine,
    last_record: u64,
    defender_pos: Option<u64>,
    known_drivers: Option<HashSet<String>>,
    blocked_seen: HashSet<String>,
    last_driver_alert: Option<u64>,
    watcher: Option<notify::RecommendedWatcher>,
    rx: Option<Receiver<notify::Result<notify::Event>>>,
    watched: Vec<String>,
    pending: HashMap<PathBuf, u64>,
    ticks: u64,
    last_now: u64,
    dos: Vec<(String, String)>,
    behavior_seen: HashSet<String>,
    canaries: Vec<(PathBuf, String)>,
    burst: mb_core::ransom::Burst,
    cam: mb_core::privacy::UseTracker,
    cache: Option<mb_core::scan::CleanCache>,
}

fn stamp_of(d: &Dirs) -> String {
    let one = |p: &Path| std::fs::metadata(p).map(|m| format!("{}:{:?};", m.len(), m.modified().ok())).unwrap_or_else(|_| "-;".into());
    let mut s = one(&d.config()) + &one(&d.rules()) + &one(&d.bans());
    if let Ok(rd) = std::fs::read_dir(d.zones()) {
        let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        v.sort();
        for p in v {
            s.push_str(&format!("{}={}", p.display(), one(&p)));
        }
    }
    s
}

impl<P: Platform> Daemon<P> {
    pub fn new(mut p: P, dirs: Dirs) -> Daemon<P> {
        let engine = mb_core::store::engine(&dirs, true, None).unwrap_or_else(|e| {
            log_event(&dirs, Level::Medium, "svc.regras", "Regras YARA não carregaram; seguindo sem elas", &e);
            Engine::builtin()
        });
        let last_record = p.last_security_record();
        let dos = p.dos_map();
        let defender_pos = std::fs::read_to_string(dirs.defender_pos()).ok().and_then(|s| s.trim().parse().ok());
        Daemon { p, state: State::load(&dirs), dirs, stamp: String::new(), engine, last_record, defender_pos, known_drivers: None, blocked_seen: HashSet::new(), last_driver_alert: None, watcher: None, rx: None, watched: Vec::new(), pending: HashMap::new(), ticks: 0, last_now: now(), dos, behavior_seen: HashSet::new(), canaries: Vec::new(), burst: mb_core::ransom::Burst::new(10, 60), cam: Default::default(), cache: None }
    }

    fn apply(&mut self, why: &str) {
        match self.p.apply_plan(&self.state.plan(now())) {
            Ok(skipped) => {
                for s in skipped.iter().take(20) {
                    log_event(&self.dirs, Level::Low, "fw.pulado", "Regra de firewall não aplicada", s);
                }
            }
            Err(e) => log_event(&self.dirs, Level::High, "fw.erro", &format!("Falha ao aplicar o firewall ({why})"), &e),
        }
    }

    fn reload_if_changed(&mut self) {
        let s = stamp_of(&self.dirs);
        if s == self.stamp {
            return;
        }
        let first = self.stamp.is_empty();
        self.stamp = s;
        self.state = State::load(&self.dirs);
        for w in self.state.warnings.clone().iter().take(10) {
            log_event(&self.dirs, Level::Low, "config.aviso", "Aviso na configuração", w);
        }
        self.canaries = mb_core::ransom::parse_registry(&std::fs::read_to_string(self.dirs.canaries()).unwrap_or_default());
        self.apply(if first { "início" } else { "configuração mudou" });
        self.setup_watcher();
    }

    fn setup_watcher(&mut self) {
        // Pastas vigiadas (varredura) + pastas protegidas (rajada de ransomware).
        let mut want = self.state.config.watch_dirs.clone();
        for d in &self.state.config.protect_dirs {
            if !want.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                want.push(d.clone());
            }
        }
        if self.watched == want && self.watcher.is_some() == !self.watched.is_empty() {
            return;
        }
        self.watcher = None;
        self.rx = None;
        self.watched = want;
        if self.watched.is_empty() {
            return;
        }
        let (tx, rx) = channel();
        match notify::RecommendedWatcher::new(tx, notify::Config::default()) {
            Ok(mut w) => {
                for d in &self.watched {
                    if let Err(e) = w.watch(Path::new(d), RecursiveMode::Recursive) {
                        log_event(&self.dirs, Level::Low, "vigia.erro", "Não consegui vigiar a pasta", &format!("{d}: {e}"));
                    }
                }
                self.watcher = Some(w);
                self.rx = Some(rx);
            }
            Err(e) => log_event(&self.dirs, Level::Medium, "vigia.erro", "Vigia de pastas não iniciou", &e.to_string()),
        }
    }

    fn save_bans(&mut self) {
        let _ = write_atomic(&self.dirs.bans(), &self.state.bans.to_text());
        self.stamp = stamp_of(&self.dirs); // gravação nossa não conta como mudança externa
    }

    fn poll_security(&mut self, t: u64) {
        let c = &self.state.config;
        let mut ids = Vec::new();
        if c.ban_enabled {
            ids.push(4625);
        }
        if c.notify_blocked {
            ids.push(5157);
        }
        if c.monitor_processes {
            ids.push(4688);
        }
        if ids.is_empty() {
            return;
        }
        let (procs_on, auto_isolate) = (c.monitor_processes, c.auto_isolate);
        let mut isolate_why: Option<String> = None;
        let policy = BanPolicy { threshold: c.ban_threshold, window_secs: c.ban_window_min as u64 * 60, base_secs: c.ban_minutes as u64 * 60, allow: c.ban_allow.clone() };
        let (ban_on, notify_on) = (c.ban_enabled, c.notify_blocked);
        let xmls = match self.p.security_events(self.last_record, &ids) {
            Ok(v) => v,
            Err(e) => {
                if self.ticks % 300 == 1 {
                    log_event(&self.dirs, Level::Low, "eventos.erro", "Não li o log de segurança", &e);
                }
                return;
            }
        };
        let mut dirty = self.state.bans.expired_between(self.last_now, t) > 0;
        for xml in xmls {
            let Some(ev) = parse_event(&xml) else { continue };
            self.last_record = self.last_record.max(ev.record_id);
            if ban_on {
                if let Some(ip) = failed_logon_ip(&ev) {
                    if let Some(until) = self.state.bans.record_failure(ip, t, &policy) {
                        dirty = true;
                        log_event(&self.dirs, Level::High, "ban.novo", &format!("IP banido por tentativas de logon: {ip}"), &format!("Banido até {}", mb_core::eventlog::fmt_time(until)));
                    }
                }
            }
            if procs_on {
                if let Some(p) = mb_core::events::process_created(&ev) {
                    for f in mb_core::behavior::analyze(&mb_core::behavior::Proc { image: &p.image, parent: &p.parent, cmdline: &p.cmdline }) {
                        // Um alerta por (regra, programa, comando): o resto seria repetição.
                        let key = format!("{}|{}|{}", f.code, p.image.to_lowercase(), p.cmdline.chars().take(120).collect::<String>().to_lowercase());
                        if self.behavior_seen.len() < 5000 && self.behavior_seen.insert(key) {
                            log_event(&self.dirs, f.level, f.code, &f.title, &format!("{}\n{}", f.detail, f.fix));
                            if f.code == "comp.ransomware" && auto_isolate {
                                isolate_why = Some("um programa apagou as cópias de segurança do Windows (possível ransomware)".into());
                            }
                        }
                    }
                }
            }
            if notify_on {
                if let Some(b) = blocked_conn(&ev) {
                    let app = device_to_dos(&b.app, &self.dos);
                    // Um aviso por aplicativo: o resto seria ruído.
                    if b.outbound && self.blocked_seen.len() < 5000 && self.blocked_seen.insert(app.to_lowercase()) {
                        log_event(&self.dirs, Level::Info, "fw.bloqueado", "Conexão de saída bloqueada", &format!("{app}\n{}:{} (protocolo {})", b.remote, b.port, b.protocol));
                    }
                }
            }
        }
        if dirty {
            self.save_bans();
            self.apply("banimentos");
        }
        if let Some(why) = isolate_why {
            self.isolate_now(&why);
        }
    }

    /// Corta a rede e grava isso na configuração (para sobreviver a reinício).
    fn isolate_now(&mut self, why: &str) {
        if self.state.config.isolate {
            return;
        }
        self.state.config.isolate = true;
        let _ = write_atomic(&self.dirs.config(), &self.state.config.to_text());
        self.stamp = stamp_of(&self.dirs);
        self.apply("isolamento automático");
        log_event(&self.dirs, Level::Critical, "isolamento.auto", &format!("ISOLAMENTO ATIVADO: {why}"), "Toda a rede foi cortada. Investigue e depois rode: mortalbow isolate off");
    }

    fn check_canaries(&mut self) {
        use mb_core::ransom::{check, CanaryState};
        let mut hit: Option<String> = None;
        let dirs = self.dirs.clone();
        self.canaries.retain(|(path, sha)| match check(path, sha) {
            CanaryState::Ok => true,
            st => {
                let what = if st == CanaryState::Missing { "sumiu ou foi renomeado" } else { "foi alterado" };
                log_event(&dirs, Level::Critical, "ransom.isca", &format!("Arquivo-isca {what}: possível ransomware"), &format!("{}\nSe não foi você: desligue o PC pelo botão agora e restaure de um backup. Para rearmar a isca: mortalbow protect add <pasta>.", path.display()));
                hit = Some(path.display().to_string());
                false // alerta uma vez só
            }
        });
        if hit.is_some() && self.state.config.auto_isolate {
            self.isolate_now("um arquivo-isca foi alterado (possível ransomware)");
        }
    }

    fn check_camera(&mut self) {
        if !self.state.config.monitor_camera {
            return;
        }
        let uses = self.p.device_uses();
        for f in self.cam.update(&uses, &self.state.config.camera_trusted) {
            log_event(&self.dirs, f.level, f.code, &f.title, &format!("{}\n{}", f.detail, f.fix));
        }
    }

    fn check_drivers(&mut self, t: u64) {
        let services = self.p.driver_services();
        let names: HashSet<String> = services.iter().map(|s| s.name.to_lowercase()).collect();
        let Some(known) = self.known_drivers.replace(names) else { return }; // 1ª volta: só memoriza
        let root = self.p.system_root();
        for rec in services.iter().filter(|s| !known.contains(&s.name.to_lowercase())) {
            let path = normalize_image_path(&rec.image_path, &rec.name, &root);
            let mut findings = Vec::new();
            findings.extend(check_service_location(rec, &root));
            if let Ok(data) = read_capped(Path::new(&path), 64 << 20) {
                if let Some(m) = match_driver(&self.engine.drivers, &data) {
                    findings.push(driver_finding(&m, &path, if rec.start != 4 { Some(&rec.name) } else { None }));
                }
            }
            let worst = findings.iter().map(|f| f.level).max();
            for f in &findings {
                log_event(&self.dirs, f.level, f.code, &f.title, &f.detail);
            }
            if worst.is_none() {
                log_event(&self.dirs, Level::Info, "driver.novo", &format!("Novo serviço de driver: {}", rec.name), &path);
            }
            if worst >= Some(Level::High) {
                self.last_driver_alert = Some(t);
                if self.state.config.disable_suspicious_driver && rec.start != 4 {
                    match self.p.disable_service(&rec.name) {
                        Ok(()) => log_event(&self.dirs, Level::High, "driver.desativado", &format!("Serviço de driver desativado: {}", rec.name), "Não carrega no próximo início. Se já estava carregado, reinicie o PC."),
                        Err(e) => log_event(&self.dirs, Level::High, "driver.erro", &format!("Não consegui desativar o serviço {}", rec.name), &e),
                    }
                }
            }
        }
    }

    fn check_isolation(&mut self, t: u64) {
        let c = &self.state.config;
        if !c.auto_isolate || c.isolate {
            return;
        }
        let recent = self.last_driver_alert.map(|a| t.saturating_sub(a) <= 120).unwrap_or(false);
        if recent && self.p.defender_running() == Some(false) {
            self.isolate_now("o antivírus caiu logo após um driver suspeito");
        }
    }

    fn scan_new_files(&mut self, t: u64) {
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                let Ok(ev) = ev else { continue };
                if matches!(ev.kind, notify::EventKind::Create(_) | notify::EventKind::Modify(_) | notify::EventKind::Remove(_)) {
                    for p in &ev.paths {
                        let pl = p.display().to_string().to_lowercase();
                        if self.state.config.protect_dirs.iter().any(|d| pl.starts_with(&d.to_lowercase())) && self.burst.record(p, t) {
                            log_event(&self.dirs, Level::High, "ransom.rajada", "Muitos arquivos alterados em poucos segundos numa pasta protegida", &format!("{}\nSe você não está copiando, extraindo ou sincronizando arquivos agora, pode ser ransomware.", p.display()));
                        }
                    }
                }
                if matches!(ev.kind, notify::EventKind::Create(_) | notify::EventKind::Modify(_)) {
                    for p in ev.paths {
                        if self.pending.len() < 10_000 && !p.starts_with(&self.dirs.data) {
                            // Espera 2 s sem mudanças: download ainda em andamento muda toda hora.
                            self.pending.insert(p, t + 2);
                        }
                    }
                }
            }
        }
        let due: Vec<PathBuf> = self.pending.iter().filter(|(_, when)| **when <= t).map(|(p, _)| p.clone()).take(200).collect();
        if due.is_empty() {
            return;
        }
        let auto = self.state.config.auto_quarantine;
        let mut session = self.engine.session();
        session.cache = Some(self.cache.take().unwrap_or_else(|| mb_core::scan::CleanCache::new(self.engine.fingerprint())));
        for p in due {
            self.pending.remove(&p);
            // Links e junções não são seguidos: o serviço roda como SYSTEM e
            // a pasta vigiada pertence ao usuário.
            if !std::fs::symlink_metadata(&p).map(|m| m.file_type().is_file()).unwrap_or(false) {
                continue;
            }
            let Ok(rep) = session.scan_file(&p) else { continue };
            let Some(worst) = rep.findings.iter().max_by_key(|f| f.level) else { continue };
            if worst.level < Level::Medium {
                continue;
            }
            let known_bad = rep.findings.iter().any(|f| f.code == "malware.hash" || f.code == "driver.hash" || (f.code == "yara" && f.level == Level::Critical));
            log_event(&self.dirs, worst.level, worst.code, &worst.title, &format!("{}\n{}", p.display(), worst.detail));
            if auto && known_bad {
                match mb_core::quarantine::quarantine_file(&p, &self.dirs.quarantine(), &worst.title, t, rep.sha256.as_deref()) {
                    Ok(m) => log_event(&self.dirs, Level::High, "quarentena.auto", "Arquivo enviado para a quarentena", &format!("{}\nid {}", p.display(), m.sha256)),
                    Err(e) => log_event(&self.dirs, Level::High, "quarentena.erro", "Não consegui mover para a quarentena", &format!("{}: {e}", p.display())),
                }
            }
        }
        self.cache = session.cache.take();
    }

    /// Copia para o histórico o que o Defender encontrou ou tratou.
    fn poll_defender(&mut self) {
        use mb_core::events::{defender_hit, system_time, DefenderKind};
        let Ok(xmls) = self.p.defender_events(self.defender_pos) else { return };
        let mut pos = self.defender_pos.unwrap_or(0);
        let hits: Vec<(u64, mb_core::events::DefenderHit)> = xmls
            .iter()
            .filter_map(|xml| {
                let ev = parse_event(xml)?;
                pos = pos.max(ev.record_id);
                Some((system_time(xml).unwrap_or_else(now), defender_hit(&ev)?))
            })
            .collect();
        // "Encontrou" seguido de "tratou" na mesma leitura: fica só o desfecho.
        let done: HashSet<&str> = hits.iter().filter(|(_, h)| h.kind != DefenderKind::Found && !h.detection.is_empty()).map(|(_, h)| h.detection.as_str()).collect();
        for (t, h) in &hits {
            let (level, code) = match h.kind {
                DefenderKind::Found if done.contains(h.detection.as_str()) => continue,
                DefenderKind::Found => (Level::High, "defender.encontrou"),
                DefenderKind::Handled => (Level::Medium, "defender.tratou"),
                DefenderKind::Failed => (Level::High, "defender.falhou"),
            };
            let (title, detail) = h.describe();
            mb_core::store::log_event_at(&self.dirs, *t, level, code, &title, &detail);
        }
        if self.defender_pos.is_none() && pos == 0 {
            pos = self.p.last_defender_record();
        }
        if self.defender_pos != Some(pos) {
            self.defender_pos = Some(pos);
            let _ = write_atomic(&self.dirs.defender_pos(), &pos.to_string());
        }
    }

    pub fn tick(&mut self) {
        let t = now();
        self.ticks += 1;
        self.reload_if_changed();
        self.poll_security(t);
        if self.ticks % 3 == 1 {
            self.poll_defender();
            self.check_drivers(t);
            self.check_isolation(t);
            self.check_canaries();
            self.check_camera();
        }
        self.scan_new_files(t);
        self.last_now = t;
    }
}

fn read_capped(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let md = f.metadata()?;
    if !md.is_file() || md.len() > cap {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "grande demais"));
    }
    let mut v = Vec::with_capacity(md.len() as usize);
    f.take(cap).read_to_end(&mut v)?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mb_core::fw::Action;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Fake {
        plans: Arc<Mutex<Vec<Vec<FilterSpec>>>>,
        events: Arc<Mutex<Vec<String>>>,
        services: Arc<Mutex<Vec<ServiceRecord>>>,
        disabled: Arc<Mutex<Vec<String>>>,
        defender: Arc<Mutex<Option<bool>>>,
        asked: Arc<Mutex<Vec<u32>>>,
        defender_ev: Arc<Mutex<Vec<String>>>,
        defender_after: Arc<Mutex<Vec<Option<u64>>>>,
        uses: Arc<Mutex<Vec<mb_core::privacy::DeviceUse>>>,
    }
    impl Platform for Fake {
        fn apply_plan(&mut self, plan: &[FilterSpec]) -> Result<Vec<String>, String> {
            self.plans.lock().unwrap().push(plan.to_vec());
            Ok(vec![])
        }
        fn security_events(&mut self, _after: u64, ids: &[u32]) -> Result<Vec<String>, String> {
            *self.asked.lock().unwrap() = ids.to_vec();
            Ok(std::mem::take(&mut *self.events.lock().unwrap()))
        }
        fn device_uses(&mut self) -> Vec<mb_core::privacy::DeviceUse> {
            self.uses.lock().unwrap().clone()
        }
        fn last_security_record(&mut self) -> u64 {
            0
        }
        fn defender_events(&mut self, after: Option<u64>) -> Result<Vec<String>, String> {
            self.defender_after.lock().unwrap().push(after);
            Ok(std::mem::take(&mut *self.defender_ev.lock().unwrap()))
        }
        fn last_defender_record(&mut self) -> u64 {
            77
        }
        fn driver_services(&mut self) -> Vec<ServiceRecord> {
            self.services.lock().unwrap().clone()
        }
        fn disable_service(&mut self, name: &str) -> Result<(), String> {
            self.disabled.lock().unwrap().push(name.to_string());
            Ok(())
        }
        fn defender_running(&mut self) -> Option<bool> {
            *self.defender.lock().unwrap()
        }
        fn dos_map(&mut self) -> Vec<(String, String)> {
            vec![("\\Device\\HarddiskVolume3".into(), "C:".into())]
        }
        fn system_root(&self) -> String {
            "C:\\Windows".into()
        }
    }

    fn setup(tag: &str, config: &str) -> (Dirs, Fake) {
        let d = std::env::temp_dir().join(format!("mb-daemon-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("config.txt"), config).unwrap();
        (Dirs { data: d }, Fake::default())
    }

    fn codes(d: &Dirs) -> Vec<String> {
        mb_core::store::read_events(d, 100).into_iter().map(|e| e.code).collect()
    }

    fn logon_falho(ip: &str, rec: u64) -> String {
        format!("<Event><System><EventID>4625</EventID><EventRecordID>{rec}</EventRecordID></System><EventData><Data Name='IpAddress'>{ip}</Data></EventData></Event>")
    }

    #[test]
    fn aplica_no_inicio_e_quando_a_config_muda() {
        let (dirs, fake) = setup("cfg", "modo = livre\n");
        let plans = fake.plans.clone();
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        dm.tick();
        assert_eq!(plans.lock().unwrap().len(), 1);
        assert!(plans.lock().unwrap()[0].is_empty());
        std::fs::write(dirs.rules(), "bloquear ip 9.9.9.9\n").unwrap();
        dm.tick();
        assert_eq!(plans.lock().unwrap().len(), 2);
        assert_eq!(plans.lock().unwrap()[1].len(), 2);
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn bane_ip_apos_logons_falhos_e_reaplica_firewall() {
        let (dirs, fake) = setup("ban", "ban_limite = 3\n");
        let (plans, events) = (fake.plans.clone(), fake.events.clone());
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        *events.lock().unwrap() = (1..=3).map(|i| logon_falho("203.0.113.9", i)).collect();
        dm.tick();
        let last = plans.lock().unwrap().last().unwrap().clone();
        assert!(last.iter().any(|f| f.action == Action::Block && f.name.contains("banido")));
        assert!(codes(&dirs).contains(&"ban.novo".to_string()));
        assert!(std::fs::read_to_string(dirs.bans()).unwrap().starts_with("203.0.113.9 "));
        // A gravação do próprio serviço não dispara recarga em laço.
        let n = plans.lock().unwrap().len();
        dm.tick();
        assert_eq!(plans.lock().unwrap().len(), n);
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn avisa_conexao_bloqueada_uma_vez_por_app() {
        let (dirs, fake) = setup("blk", "");
        let events = fake.events.clone();
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        let ev = |rec: u64| format!("<Event><System><EventID>5157</EventID><EventRecordID>{rec}</EventRecordID></System><EventData><Data Name='Application'>\\device\\harddiskvolume3\\x\\app.exe</Data><Data Name='Direction'>%%14593</Data><Data Name='DestAddress'>1.2.3.4</Data><Data Name='DestPort'>443</Data><Data Name='Protocol'>6</Data></EventData></Event>");
        *events.lock().unwrap() = vec![ev(1), ev(2), ev(3)];
        dm.tick();
        let all = mb_core::store::read_events(&dirs, 100);
        let blk: Vec<_> = all.iter().filter(|e| e.code == "fw.bloqueado").collect();
        assert_eq!(blk.len(), 1);
        assert!(blk[0].detail.starts_with("C:\\x\\app.exe"));
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn driver_novo_em_pasta_de_usuario_alerta_desativa_e_isola() {
        let (dirs, fake) = setup("drv", "desativar_driver_suspeito = sim\nisolamento_automatico = sim\n");
        let (services, disabled, defender, plans) = (fake.services.clone(), fake.disabled.clone(), fake.defender.clone(), fake.plans.clone());
        *services.lock().unwrap() = vec![ServiceRecord { name: "disk".into(), svc_type: 1, start: 0, image_path: "System32\\drivers\\disk.sys".into() }];
        *defender.lock().unwrap() = Some(true);
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick(); // memoriza os drivers existentes, sem alertar
        assert!(codes(&dirs).is_empty());

        // Cenário Blackout: serviço de kernel novo apontando para a Área de Trabalho...
        services.lock().unwrap().push(ServiceRecord { name: "Blackout".into(), svc_type: 1, start: 3, image_path: "\\??\\C:\\Users\\v\\Desktop\\Blackout.sys".into() });
        // ...e o antivírus cai.
        *defender.lock().unwrap() = Some(false);
        for _ in 0..3 {
            dm.tick();
        }
        let c = codes(&dirs);
        assert!(c.contains(&"driver.local".to_string()), "{c:?}");
        assert!(c.contains(&"driver.desativado".to_string()), "{c:?}");
        assert!(c.contains(&"isolamento.auto".to_string()), "{c:?}");
        assert_eq!(*disabled.lock().unwrap(), vec!["Blackout".to_string()]);
        // O plano final corta a rede e a config ficou gravada com isolamento.
        assert!(plans.lock().unwrap().last().unwrap().iter().any(|f| f.name.contains("ISOLAMENTO")));
        assert!(std::fs::read_to_string(dirs.config()).unwrap().contains("isolamento = sim"));
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    fn proc_ev(rec: u64, image: &str, parent: &str, cmd: &str) -> String {
        format!("<Event><System><EventID>4688</EventID><EventRecordID>{rec}</EventRecordID></System><EventData><Data Name='NewProcessName'>{image}</Data><Data Name='ParentProcessName'>{parent}</Data><Data Name='CommandLine'>{cmd}</Data></EventData></Event>")
    }

    #[test]
    fn comportamento_alerta_uma_vez_e_ransomware_isola() {
        let (dirs, fake) = setup("comp", "isolamento_automatico = sim\n");
        let (events, plans, asked) = (fake.events.clone(), fake.plans.clone(), fake.asked.clone());
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        assert_eq!(*asked.lock().unwrap(), vec![4625, 5157, 4688]);
        let macro_ev = |r| proc_ev(r, "C:\\Windows\\System32\\cmd.exe", "C:\\Office\\WINWORD.EXE", "cmd /c whoami");
        *events.lock().unwrap() = vec![macro_ev(1), macro_ev(2), proc_ev(3, "C:\\Windows\\explorer.exe", "", "explorer.exe")];
        dm.tick();
        assert_eq!(codes(&dirs).iter().filter(|c| *c == "comp.documento").count(), 1);
        assert!(!plans.lock().unwrap().last().unwrap().iter().any(|f| f.name.contains("ISOLAMENTO")));
        *events.lock().unwrap() = vec![proc_ev(4, "C:\\Windows\\System32\\vssadmin.exe", "C:\\Users\\v\\x.exe", "vssadmin delete shadows /all /quiet")];
        dm.tick();
        let c = codes(&dirs);
        assert!(c.contains(&"comp.ransomware".to_string()) && c.contains(&"isolamento.auto".to_string()), "{c:?}");
        assert!(plans.lock().unwrap().last().unwrap().iter().any(|f| f.name.contains("ISOLAMENTO")));
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn monitor_de_processos_desligado_nao_pede_o_evento() {
        let (dirs, fake) = setup("comp-off", "monitorar_processos = nao\nban = nao\n");
        let asked = fake.asked.clone();
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        assert_eq!(*asked.lock().unwrap(), vec![5157]);
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn isca_alterada_alerta_uma_vez_e_isola() {
        let prot = std::env::temp_dir().join(format!("mb-pasta-protegida-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&prot);
        std::fs::create_dir_all(&prot).unwrap();
        let (dirs, fake) = setup("isca", &format!("proteger = {}\nisolamento_automatico = sim\n", prot.display()));
        let (path, sha) = mb_core::ransom::plant(&prot).unwrap();
        std::fs::write(dirs.canaries(), mb_core::ransom::registry_to_text(&[(path.clone(), sha)])).unwrap();
        let plans = fake.plans.clone();
        let mut dm = Daemon::new(fake, dirs.clone());
        for _ in 0..4 {
            dm.tick();
        }
        assert!(codes(&dirs).is_empty());
        std::fs::write(&path, b"criptografado").unwrap();
        for _ in 0..7 {
            dm.tick();
        }
        let c = codes(&dirs);
        assert_eq!(c.iter().filter(|x| *x == "ransom.isca").count(), 1, "{c:?}");
        assert!(c.contains(&"isolamento.auto".to_string()));
        assert!(plans.lock().unwrap().last().unwrap().iter().any(|f| f.name.contains("ISOLAMENTO")));
        std::fs::remove_dir_all(&dirs.data).unwrap();
        std::fs::remove_dir_all(&prot).unwrap();
    }

    #[test]
    fn camera_usada_por_programa_novo_alerta() {
        use mb_core::privacy::{Device, DeviceUse};
        let (dirs, fake) = setup("cam", "camera_confiavel = zoom.exe\n");
        let uses = fake.uses.clone();
        let mut dm = Daemon::new(fake, dirs.clone());
        let mk = |app: &str, start| DeviceUse { device: Device::Camera, app: app.into(), packaged: false, start, stop: 0 };
        *uses.lock().unwrap() = vec![mk("C:\\Apps\\Zoom.exe", 10), mk("C:\\Apps\\antigo.exe", 10)];
        dm.tick(); // memoriza
        *uses.lock().unwrap() = vec![mk("C:\\Apps\\Zoom.exe", 20), mk("C:\\Users\\v\\AppData\\espiao.exe", 20)];
        for _ in 0..3 {
            dm.tick();
        }
        let ev: Vec<_> = mb_core::store::read_events(&dirs, 50).into_iter().filter(|e| e.code == "priv.dispositivo").collect();
        assert_eq!(ev.len(), 1);
        assert!(ev[0].detail.contains("espiao.exe"));
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn driver_novo_normal_so_informa() {
        let (dirs, fake) = setup("drv-ok", "desativar_driver_suspeito = sim\n");
        let (services, disabled) = (fake.services.clone(), fake.disabled.clone());
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        services.lock().unwrap().push(ServiceRecord { name: "novo".into(), svc_type: 1, start: 3, image_path: "System32\\drivers\\novo.sys".into() });
        for _ in 0..3 {
            dm.tick();
        }
        assert_eq!(codes(&dirs), vec!["driver.novo".to_string()]);
        assert!(disabled.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&dirs.data).unwrap();
    }

    #[test]
    fn arquivo_novo_em_pasta_vigiada_vai_para_quarentena() {
        let watch = std::env::temp_dir().join(format!("mb-pasta-vigiada-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&watch);
        std::fs::create_dir_all(&watch).unwrap();
        let (dirs, fake) = setup("watch", &format!("vigiar = {}\nquarentena_automatica = sim\n", watch.display()));
        let mut dm = Daemon::new(fake, dirs.clone());
        dm.tick();
        let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        std::fs::write(watch.join("baixado.com"), eicar).unwrap();
        std::fs::write(watch.join("limpo.txt"), "ola").unwrap();
        // O vigia entrega o evento de forma assíncrona e há 2 s de espera.
        let mut ok = false;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(250));
            dm.tick();
            if !watch.join("baixado.com").exists() {
                ok = true;
                break;
            }
        }
        assert!(ok, "arquivo não foi para a quarentena: {:?}", codes(&dirs));
        assert!(watch.join("limpo.txt").exists());
        assert_eq!(mb_core::quarantine::list(&dirs.quarantine()).len(), 1);
        assert!(codes(&dirs).contains(&"quarentena.auto".to_string()));
        std::fs::remove_dir_all(&dirs.data).unwrap();
        std::fs::remove_dir_all(&watch).unwrap();
    }
    fn defender(id: u32, rec: u64, det: &str) -> String {
        format!("<Event><System><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-12T22:33:10.5Z'/><EventRecordID>{rec}</EventRecordID></System><EventData><Data Name='Detection ID'>{det}</Data><Data Name='Threat Name'>Trojan:JS/Teste</Data><Data Name='Path'>file:_C:\\x\\a.js</Data></EventData></Event>")
    }

    #[test]
    fn defender_vai_para_o_historico_sem_repetir() {
        let (dirs, fake) = setup("defender", "");
        let (evs, afters) = (fake.defender_ev.clone(), fake.defender_after.clone());
        // Encontrou+tratou a mesma (A): só o desfecho. B só foi encontrada. C falhou.
        *evs.lock().unwrap() = vec![defender(1116, 5, "A"), defender(1117, 6, "A"), defender(1116, 7, "B"), defender(1118, 8, "C")];
        let mut d = Daemon::new(fake, dirs.clone());
        d.tick();
        let all: Vec<_> = mb_core::store::read_events(&dirs, 100).into_iter().filter(|e| e.code.starts_with("defender.")).collect();
        assert_eq!(all.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(), vec!["defender.tratou", "defender.encontrou", "defender.falhou"]);
        assert_eq!(all[0].time, 1_797_033_600 + 22 * 3600 + 33 * 60 + 10);
        assert!(all[1].level == Level::High && all[1].detail.contains("C:\\x\\a.js"));
        assert_eq!(std::fs::read_to_string(dirs.defender_pos()).unwrap(), "8");
        for _ in 0..3 {
            d.tick();
        }
        assert_eq!(*afters.lock().unwrap(), vec![None, Some(8)]);
        // Reinício do serviço continua de onde parou.
        let fake2 = Fake::default();
        let afters2 = fake2.defender_after.clone();
        Daemon::new(fake2, dirs.clone()).tick();
        assert_eq!(*afters2.lock().unwrap(), vec![Some(8)]);
    }

    #[test]
    fn defender_sem_historico_guarda_a_posicao_atual() {
        let (dirs, fake) = setup("defender-vazio", "");
        Daemon::new(fake, dirs.clone()).tick();
        assert_eq!(std::fs::read_to_string(dirs.defender_pos()).unwrap(), "77");
    }
}
