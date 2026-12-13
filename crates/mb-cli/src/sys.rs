//! Leitura do estado do Windows (somente leitura, não precisa de admin).
//! Em outros sistemas, `read()` devolve erro explicando.

use mb_core::drivers::{Posture, ServiceRecord};

pub struct SystemInfo {
    /// Ex.: `C:\Windows`.
    pub system_root: String,
    pub posture: Posture,
    pub services: Vec<ServiceRecord>,
}

#[cfg(windows)]
pub fn read() -> Result<SystemInfo, String> {
    use winreg::HKLM;

    fn dword(path: &str, name: &str) -> Option<u32> {
        HKLM.open_subkey(path).ok()?.get_value::<u32, _>(name).ok()
    }
    fn flag(path: &str, name: &str) -> Option<bool> {
        dword(path, name).map(|v| v != 0)
    }

    let system_root = mb_core::store::system_root();

    let posture = Posture {
        hvci: flag("SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", "Enabled"),
        blocklist: flag("SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable"),
        secure_boot: flag("SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", "UEFISecureBootEnabled"),
        uac: flag("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"),
        uac_admin_prompt: dword("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorAdmin"),
    };

    let root = HKLM
        .open_subkey("SYSTEM\\CurrentControlSet\\Services")
        .map_err(|e| format!("não consegui abrir a chave de serviços: {e}"))?;
    let mut services = Vec::new();
    for name in root.enum_keys().flatten() {
        let Ok(k) = root.open_subkey(&name) else { continue };
        let Ok(svc_type) = k.get_value::<u32, _>("Type") else { continue };
        let start = k.get_value::<u32, _>("Start").unwrap_or(u32::MAX);
        let image_path = k.get_value::<String, _>("ImagePath").unwrap_or_default();
        services.push(ServiceRecord { name, svc_type, start, image_path });
    }
    Ok(SystemInfo { system_root, posture, services })
}

#[cfg(not(windows))]
pub fn read() -> Result<SystemInfo, String> {
    Err("a auditoria do sistema só funciona no Windows. Em outros sistemas use: mortalbow drivers --dir <pasta com .sys>".to_string())
}

/// Fatos para a auditoria de hardening.
#[cfg(windows)]
pub fn read_harden() -> Result<mb_core::harden::Facts, String> {
    use mb_core::harden::Facts;
    use winreg::{HKCU, HKLM};

    fn dword(path: &str, name: &str) -> Option<u32> {
        HKLM.open_subkey(path).ok()?.get_value::<u32, _>(name).ok()
    }
    fn text(path: &str, name: &str) -> Option<String> {
        HKLM.open_subkey(path).ok()?.get_value::<String, _>(name).ok()
    }
    let flag = |p: &str, n: &str| dword(p, n).map(|v| v != 0);
    let fw = |profile: &str| flag(&format!("SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\{profile}"), "EnableFirewall");
    let winlogon = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";

    Ok(Facts {
        posture: read()?.posture,
        // fDenyTSConnections = 0 significa RDP ligado.
        rdp_enabled: dword("SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections").map(|v| v == 0),
        rdp_nla: flag("SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication"),
        smb1_enabled: flag("SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1"),
        firewall: [fw("DomainProfile"), fw("StandardProfile"), fw("PublicProfile")],
        defender_disabled: flag("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware"),
        defender_realtime_off: flag("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring")
            .or_else(|| flag("SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring")),
        hide_extensions: HKCU.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced").ok().and_then(|k| k.get_value::<u32, _>("HideFileExt").ok()).map(|v| v != 0),
        lsa_protection: flag("SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL"),
        wdigest_plaintext: flag("SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential"),
        auto_logon: Some(text(winlogon, "AutoAdminLogon").as_deref() == Some("1") && text(winlogon, "DefaultPassword").is_some()),
        smartscreen_off: text("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer", "SmartScreenEnabled").map(|v| v.eq_ignore_ascii_case("off")),
        script_host_enabled: flag("SOFTWARE\\Microsoft\\Windows Script Host\\Settings", "Enabled"),
        controlled_folder_access: dword("SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access", "EnableControlledFolderAccess")
            .or_else(|| dword("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access", "EnableControlledFolderAccess"))
            .map(|v| v == 1),
        auto_update_disabled: flag("SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate"),
        update_service_disabled: dword("SYSTEM\\CurrentControlSet\\Services\\wuauserv", "Start").map(|v| v == 4),
        reboot_pending: HKLM.open_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired").is_ok(),
        weak_wifi: weak_wifi(),
        autoruns: autoruns(),
    })
}

/// Redes Wi-Fi salvas sem proteção. Os perfis só são legíveis com
/// administrador; sem acesso, devolve vazio.
#[cfg(windows)]
fn weak_wifi() -> Vec<String> {
    let pd = mb_win::shell::folder(mb_win::shell::Folder::ProgramData).unwrap_or_else(|_| "C:\\ProgramData".into());
    let base = std::path::Path::new(&pd).join("Microsoft\\Wlansvc\\Profiles\\Interfaces");
    let mut out = Vec::new();
    let Ok(ifaces) = std::fs::read_dir(base) else { return out };
    for iface in ifaces.filter_map(|e| e.ok()) {
        let Ok(files) = std::fs::read_dir(iface.path()) else { continue };
        for f in files.filter_map(|e| e.ok()).take(500) {
            if f.metadata().map(|m| m.len() > 1 << 20).unwrap_or(true) {
                continue;
            }
            if let Ok(xml) = std::fs::read_to_string(f.path()) {
                if let Some(name) = mb_core::harden::weak_wifi_profile(&xml) {
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
            }
        }
    }
    out
}

/// Programas que iniciam com o Windows (chaves Run/RunOnce).
#[cfg(windows)]
fn autoruns() -> Vec<(String, String)> {
    use winreg::{HKCU, HKLM};
    let mut out = Vec::new();
    for root in [HKLM, HKCU] {
        for path in ["Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"] {
            let Ok(k) = root.open_subkey(path) else { continue };
            for (name, _) in k.enum_values().flatten().take(500) {
                if let Ok(cmd) = k.get_value::<String, _>(&name) {
                    out.push((name, cmd));
                }
            }
        }
    }
    out
}

/// Últimos usos de câmera e microfone, de todos os usuários com sessão
/// aberta (o serviço roda como SYSTEM e não tem o HKCU do usuário).
#[cfg(windows)]
pub fn device_uses() -> Vec<mb_core::privacy::DeviceUse> {
    use mb_core::privacy::{decode_app, Device, DeviceUse};
    use winreg::{RegKey, HKCU, HKLM, HKU};
    const STORE: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore";
    let mut out: Vec<DeviceUse> = Vec::new();
    let mut read_root = |root: &RegKey, prefix: &str| {
        for (dev, name) in [(Device::Camera, "webcam"), (Device::Microphone, "microphone")] {
            let Ok(k) = root.open_subkey(format!("{prefix}{STORE}\\{name}")) else { continue };
            let mut take = |key: &RegKey, app: String, packaged: bool| {
                let start = key.get_value::<u64, _>("LastUsedTimeStart").unwrap_or(0);
                if start != 0 {
                    out.push(DeviceUse { device: dev, app, packaged, start, stop: key.get_value::<u64, _>("LastUsedTimeStop").unwrap_or(0) });
                }
            };
            for sub in k.enum_keys().flatten().take(2000) {
                let Ok(sk) = k.open_subkey(&sub) else { continue };
                if sub == "NonPackaged" {
                    for app in sk.enum_keys().flatten().take(2000) {
                        if let Ok(ak) = sk.open_subkey(&app) {
                            take(&ak, decode_app(&app), false);
                        }
                    }
                } else {
                    take(&sk, sub, true);
                }
            }
        }
    };
    read_root(HKLM, "");
    let mut seen_user = false;
    for sid in HKU.enum_keys().flatten() {
        if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") {
            seen_user = true;
            read_root(HKU, &format!("{sid}\\"));
        }
    }
    if !seen_user {
        read_root(HKCU, "");
    }
    // O mesmo app pode aparecer em mais de um lugar: fica o uso mais recente.
    out.sort_by(|a, b| (a.device as u8, a.app.to_lowercase(), b.start).cmp(&(b.device as u8, b.app.to_lowercase(), a.start)));
    out.dedup_by(|a, b| a.device == b.device && a.app.eq_ignore_ascii_case(&b.app));
    out
}

#[cfg(not(windows))]
pub fn device_uses() -> Vec<mb_core::privacy::DeviceUse> {
    Vec::new()
}

/// Liga o registro da linha de comando nos eventos de criação de processo.
#[cfg(windows)]
pub fn enable_cmdline_audit() -> Result<(), String> {
    let (k, _) = winreg::HKLM.create_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit").map_err(|e| e.to_string())?;
    k.set_value("ProcessCreationIncludeCmdLine_Enabled", &1u32).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
pub fn read_harden() -> Result<mb_core::harden::Facts, String> {
    Err("a auditoria de hardening só funciona no Windows".to_string())
}

/// Impede um serviço de iniciar (Start = 4). Precisa de administrador.
#[cfg(windows)]
pub fn disable_service(name: &str) -> Result<(), String> {
    // O nome entra num caminho do registro: nada de separadores.
    if name.is_empty() || name.contains(['\\', '/']) {
        return Err("nome de serviço inválido".to_string());
    }
    let key = winreg::HKLM
        .open_subkey_with_flags(format!("SYSTEM\\CurrentControlSet\\Services\\{name}"), winreg::enums::KEY_SET_VALUE)
        .map_err(|e| format!("não abri o serviço para escrita: {e}"))?;
    key.set_value("Start", &4u32).map_err(|e| format!("não gravei Start=4: {e}"))
}

/// O serviço está rodando? `None` = não existe ou não deu para consultar.
#[cfg(windows)]
pub fn service_running(name: &str) -> Option<bool> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = m.open_service(name, ServiceAccess::QUERY_STATUS).ok()?;
    Some(s.query_status().ok()?.current_state == ServiceState::Running)
}

#[cfg(not(windows))]
pub fn service_running(_name: &str) -> Option<bool> {
    None
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        mb_win::util::is_elevated()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Aplica o plano no firewall do sistema. Fora do Windows, só conta.
/// Aplica uma correção automática da auditoria. Precisa de administrador.
/// Só mexe em valores fixos e conhecidos; nada vem de fora.
#[cfg(windows)]
pub fn apply_fix(f: &mb_core::harden::Fix) -> Result<(), String> {
    use mb_core::harden::Fix;
    use winreg::enums::KEY_SET_VALUE;
    use winreg::{HKCU, HKLM};
    let set = |path: &str, name: &str, v: u32| -> Result<(), String> { HKLM.create_subkey(path).and_then(|(k, _)| k.set_value(name, &v)).map_err(|e| e.to_string()) };
    // Apagar valor que não existe conta como feito.
    let del = |path: &str, name: &str| -> Result<(), String> {
        match HKLM.open_subkey_with_flags(path, KEY_SET_VALUE) {
            Ok(k) => match k.delete_value(name) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    };
    let netsh = |args: &[&str]| -> Result<(), String> {
        let exe = std::path::Path::new(&mb_core::store::system_root()).join("System32").join("netsh.exe");
        match std::process::Command::new(exe).args(args).output() {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(String::from_utf8_lossy(&o.stdout).trim().chars().take(160).collect()),
            Err(e) => Err(e.to_string()),
        }
    };
    const POL: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    match f {
        Fix::UacEnable => set(POL, "EnableLUA", 1),
        Fix::UacPrompt => set(POL, "ConsentPromptBehaviorAdmin", 5).and_then(|_| set(POL, "PromptOnSecureDesktop", 1)),
        Fix::DriverBlocklist => set("SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable", 1),
        Fix::DefenderPolicy => del("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware"),
        Fix::DefenderRealtimePolicy => del("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring"),
        Fix::Firewall => netsh(&["advfirewall", "set", "allprofiles", "state", "on"]),
        Fix::RdpNla => set("SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication", 1),
        Fix::Smb1 => set("SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1", 0),
        Fix::Wdigest => set("SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential", 0),
        Fix::SmartScreen => HKLM.create_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer").and_then(|(k, _)| k.set_value("SmartScreenEnabled", &"Warn")).map_err(|e| e.to_string()),
        Fix::Updates => {
            del("SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate")?;
            const SVC: &str = "SYSTEM\\CurrentControlSet\\Services\\wuauserv";
            let disabled = HKLM.open_subkey(SVC).ok().and_then(|k| k.get_value::<u32, _>("Start").ok()) == Some(4);
            if disabled {
                set(SVC, "Start", 3)?;
            }
            Ok(())
        }
        Fix::ShowExtensions => HKCU.create_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced").and_then(|(k, _)| k.set_value("HideFileExt", &0u32)).map_err(|e| e.to_string()),
        Fix::WifiManual(name) => {
            // O nome vem do perfil salvo no próprio Windows; ainda assim, nada
            // de aspas ou controle dentro do argumento.
            if name.is_empty() || name.chars().any(|ch| ch.is_control() || ch == '"') {
                return Err("nome de rede inválido".into());
            }
            netsh(&["wlan", "set", "profileparameter", &format!("name={name}"), "connectionmode=manual"])
        }
    }
}

#[cfg(not(windows))]
pub fn apply_fix(_f: &mb_core::harden::Fix) -> Result<(), String> {
    Err("a correção só funciona no Windows".to_string())
}

/// Primeira coisa que o programa faz: caminhos do sistema vindos da API do
/// Windows (não do ambiente) e busca de DLL restrita.
pub fn init_process() {
    #[cfg(windows)]
    {
        mb_win::util::harden_dll_search();
        let (root, data) = mb_win::shell::trusted_paths();
        mb_core::store::set_trusted_paths(root, data);
    }
}

/// Tira da lista de "apagar ao reiniciar" o que estiver dentro de `dir`.
#[cfg(windows)]
pub fn cancel_pending_delete(dir: &str) -> Result<(), String> {
    use winreg::enums::{RegType, KEY_QUERY_VALUE, KEY_SET_VALUE};
    const NAME: &str = "PendingFileRenameOperations";
    let k = winreg::HKLM.open_subkey_with_flags("SYSTEM\\CurrentControlSet\\Control\\Session Manager", KEY_QUERY_VALUE | KEY_SET_VALUE).map_err(|e| e.to_string())?;
    let Ok(v) = k.get_raw_value(NAME) else { return Ok(()) }; // sem lista: nada a fazer
    if v.vtype != RegType::REG_MULTI_SZ {
        return Ok(());
    }
    let wide: Vec<u16> = v.bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    let Some(new) = mb_core::pending::without_dir(&wide, dir) else { return Ok(()) };
    if new.len() <= 1 {
        return k.delete_value(NAME).map_err(|e| e.to_string());
    }
    let bytes: Vec<u8> = new.iter().flat_map(|c| c.to_le_bytes()).collect();
    k.set_raw_value(NAME, &winreg::RegValue { bytes: bytes.into(), vtype: RegType::REG_MULTI_SZ }).map_err(|e| e.to_string())
}

/// Quantos filtros do MortalBow existem agora no Windows (valem mesmo com o
/// serviço parado).
pub fn filter_count() -> Result<usize, String> {
    #[cfg(windows)]
    {
        mb_win::wfp::count()
    }
    #[cfg(not(windows))]
    {
        Err("este sistema não é Windows".to_string())
    }
}

pub fn apply_plan(plan: &[mb_core::fw::FilterSpec]) -> Result<String, String> {
    #[cfg(windows)]
    {
        let r = mb_win::wfp::apply(plan)?;
        let mut s = format!("firewall: {} filtros ativos ({} novos, {} removidos)", r.added + r.kept, r.added, r.removed);
        for x in &r.skipped {
            s.push_str(&format!("\n  não aplicado — {x}"));
        }
        Ok(s)
    }
    #[cfg(not(windows))]
    {
        Ok(format!("firewall: plano com {} filtros (não aplicado: este sistema não é Windows)", plan.len()))
    }
}

/// Servidores DNS dos adaptadores em uso e se o Windows tem DNS criptografado
/// (DoH) configurado em algum deles.
#[cfg(windows)]
pub fn dns_system() -> (Vec<String>, Option<bool>) {
    use winreg::HKLM;
    let now = mb_core::store::now();
    let mut servers: Vec<String> = Vec::new();
    let split = |s: String| s.split([',', ' ']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
    for base in ["SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces", "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces"] {
        let Ok(root) = HKLM.open_subkey(base) else { continue };
        for name in root.enum_keys().flatten().take(200) {
            let Ok(k) = root.open_subkey(&name) else { continue };
            // Endereço fixo vale sempre; o recebido da rede só enquanto o
            // empréstimo (DHCP) não venceu — senão é resto de rede antiga.
            let fixed = k.get_value::<String, _>("NameServer").map(split).unwrap_or_default();
            let found = if !fixed.is_empty() {
                fixed
            } else if k.get_value::<u32, _>("LeaseTerminatesTime").map(|t| t as u64 > now).unwrap_or(false) {
                k.get_value::<String, _>("DhcpNameServer").map(split).unwrap_or_default()
            } else {
                Vec::new()
            };
            for s in found {
                if servers.len() < 16 && !servers.contains(&s) {
                    servers.push(s);
                }
            }
        }
    }
    // DoH por adaptador (Windows 11): ...\Dnscache\InterfaceSpecificParameters\{guid}\DohInterfaceSettings\Doh\<ip>
    let mut doh = false;
    if let Ok(root) = HKLM.open_subkey("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters") {
        for name in root.enum_keys().flatten().take(200) {
            for family in ["Doh", "Doh6"] {
                if let Ok(k) = root.open_subkey(format!("{name}\\DohInterfaceSettings\\{family}")) {
                    doh |= k.enum_keys().flatten().next().is_some();
                }
            }
        }
    }
    // Política: 2 = permitir DoH, 3 = exigir.
    if let Ok(k) = HKLM.open_subkey("SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient") {
        doh |= k.get_value::<u32, _>("DoHPolicy").map(|v| v >= 2).unwrap_or(false);
    }
    (servers, Some(doh))
}

#[cfg(not(windows))]
pub fn dns_system() -> (Vec<String>, Option<bool>) {
    // Fora do Windows: lê o resolv.conf, só para testar a tela.
    let servers = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines().filter_map(|l| l.strip_prefix("nameserver ")).map(|s| s.trim().to_string()).take(16).collect();
    (servers, None)
}

/// Abre um programa registrado no Windows ("App Paths"), como o navegador.
#[cfg(windows)]
pub fn launch_app(exe: &str, args: &[String]) -> Result<(), String> {
    use winreg::{HKCU, HKLM};
    let key = format!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe}");
    let path = [HKLM, HKCU]
        .iter()
        .filter_map(|root| root.open_subkey(&key).ok()?.get_value::<String, _>("").ok())
        .map(|p| std::path::PathBuf::from(p.trim().trim_matches('"')))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("não achei o {exe} instalado"))?;
    std::process::Command::new(path).args(args).spawn().map(|_| ()).map_err(|e| format!("não abri o navegador: {e}"))
}

#[cfg(not(windows))]
pub fn launch_app(exe: &str, args: &[String]) -> Result<(), String> {
    outln!("abriria: {exe} {}", args.join(" "));
    Ok(())
}

/// Idioma das mensagens: a escolha feita na interface (se houver) ou o
/// idioma do Windows. Só afeta o texto mostrado.
pub fn init_lang() {
    use mb_core::i18n::{choose, saved_in, set_lang};
    #[cfg(windows)]
    let (dir, locale) = (mb_win::shell::folder(mb_win::shell::Folder::LocalAppData).ok(), mb_win::util::user_locale());
    #[cfg(not(windows))]
    let (dir, locale) = (std::env::var("HOME").ok().map(|h| format!("{h}/.local/share")), std::env::var("MORTALBOW_LANG").or_else(|_| std::env::var("LANG")).unwrap_or_default());
    // Arquivo pequeno de preferências; qualquer coisa estranha vira "automático".
    let look = dir
        .map(|d| std::path::Path::new(&d).join("MortalBow").join("aparencia.txt"))
        .filter(|p| std::fs::metadata(p).map(|m| m.is_file() && m.len() < 4096).unwrap_or(false))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    set_lang(choose(&saved_in(&look), &locale));
}
