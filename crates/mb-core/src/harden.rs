//! Auditoria de hardening do Windows: fatos lidos do registro → achados + nota.
//! Itens inspirados no personal-security-checklist e no Privacy Guides.

use crate::drivers::{posture_findings, Posture};
use crate::report::{Finding, Level};

/// `None` = valor ausente no registro (cada checagem diz o que isso significa).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub posture: Posture,
    pub rdp_enabled: Option<bool>,
    /// Autenticação em nível de rede no RDP.
    pub rdp_nla: Option<bool>,
    pub smb1_enabled: Option<bool>,
    /// Firewall do Windows: domínio, privado, público.
    pub firewall: [Option<bool>; 3],
    pub defender_disabled: Option<bool>,
    pub defender_realtime_off: Option<bool>,
    pub hide_extensions: Option<bool>,
    pub lsa_protection: Option<bool>,
    pub wdigest_plaintext: Option<bool>,
    pub auto_logon: Option<bool>,
    pub smartscreen_off: Option<bool>,
    pub script_host_enabled: Option<bool>,
    /// "Acesso controlado a pastas" do Defender (bloqueio real de ransomware).
    pub controlled_folder_access: Option<bool>,
    pub auto_update_disabled: Option<bool>,
    pub update_service_disabled: Option<bool>,
    pub reboot_pending: bool,
    /// Redes Wi-Fi salvas sem senha ou com WEP.
    pub weak_wifi: Vec<String>,
    /// Entradas de inicialização automática: (nome, comando).
    pub autoruns: Vec<(String, String)>,
}

/// Lê um perfil de Wi-Fi do Windows (XML). Devolve o nome da rede se ela
/// não tem senha ou usa WEP.
pub fn weak_wifi_profile(xml: &str) -> Option<String> {
    let tag = |t: &str| {
        let open = format!("<{t}>");
        let i = xml.find(&open)? + open.len();
        let j = xml[i..].find(&format!("</{t}>"))? + i;
        Some(xml[i..j].trim().to_string())
    };
    let auth = tag("authentication")?.to_ascii_lowercase();
    let enc = tag("encryption").unwrap_or_default().to_ascii_lowercase();
    if (auth == "open" && enc != "aes" && enc != "tkip") || enc == "wep" || auth == "shared" {
        return tag("name");
    }
    None
}

/// Correção que o MortalBow sabe aplicar sozinho: só ajustes do Windows que
/// são seguros, reversíveis e não costumam atrapalhar programas. O resto
/// (HVCI, proteção da LSA, Acesso controlado a pastas, logon automático,
/// Área de Trabalho Remota, inicialização suspeita) fica com o passo manual,
/// porque pode travar algo que a pessoa usa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    UacEnable,
    UacPrompt,
    DriverBlocklist,
    DefenderPolicy,
    DefenderRealtimePolicy,
    Firewall,
    RdpNla,
    Smb1,
    Wdigest,
    SmartScreen,
    Updates,
    ShowExtensions,
    WifiManual(String),
}

impl Fix {
    /// O que será feito, em uma frase, para mostrar antes de pedir o "sim".
    pub fn describe(&self) -> String {
        match self {
            Fix::UacEnable => "Ligar o Controle de Conta de Usuário (vale após reiniciar)".into(),
            Fix::UacPrompt => "Voltar o aviso do Windows a perguntar antes de dar permissão de administrador".into(),
            Fix::DriverBlocklist => "Ligar a lista de drivers vulneráveis da Microsoft".into(),
            Fix::DefenderPolicy => "Remover a política que desliga o Microsoft Defender".into(),
            Fix::DefenderRealtimePolicy => "Remover a política que desliga a proteção em tempo real do Defender".into(),
            Fix::Firewall => "Ligar o Firewall do Windows em todos os perfis".into(),
            Fix::RdpNla => "Exigir autenticação em nível de rede na Área de Trabalho Remota".into(),
            Fix::Smb1 => "Desligar o protocolo antigo SMBv1".into(),
            Fix::Wdigest => "Parar de guardar senhas em texto puro na memória (WDigest)".into(),
            Fix::SmartScreen => "Ligar o SmartScreen para programas baixados".into(),
            Fix::Updates => "Religar as atualizações automáticas do Windows".into(),
            Fix::ShowExtensions => "Mostrar as extensões dos arquivos no Explorador".into(),
            Fix::WifiManual(n) => format!("Parar de conectar sozinho à rede Wi-Fi sem proteção \"{n}\""),
        }
    }
}

/// Correções automáticas que se aplicam a este computador, na ordem em que
/// serão feitas.
pub fn plan_fixes(x: &Facts) -> Vec<Fix> {
    let mut out = Vec::new();
    if x.posture.uac == Some(false) {
        out.push(Fix::UacEnable);
    }
    if x.posture.uac_admin_prompt == Some(0) {
        out.push(Fix::UacPrompt);
    }
    if x.posture.blocklist == Some(false) {
        out.push(Fix::DriverBlocklist);
    }
    if x.defender_disabled == Some(true) {
        out.push(Fix::DefenderPolicy);
    }
    if x.defender_realtime_off == Some(true) {
        out.push(Fix::DefenderRealtimePolicy);
    }
    if x.firewall.contains(&Some(false)) {
        out.push(Fix::Firewall);
    }
    if x.rdp_enabled == Some(true) && x.rdp_nla == Some(false) {
        out.push(Fix::RdpNla);
    }
    if x.smb1_enabled == Some(true) {
        out.push(Fix::Smb1);
    }
    if x.wdigest_plaintext == Some(true) {
        out.push(Fix::Wdigest);
    }
    if x.smartscreen_off == Some(true) {
        out.push(Fix::SmartScreen);
    }
    if x.auto_update_disabled == Some(true) || x.update_service_disabled == Some(true) {
        out.push(Fix::Updates);
    }
    if x.hide_extensions != Some(false) {
        out.push(Fix::ShowExtensions);
    }
    out.extend(x.weak_wifi.iter().take(20).map(|n| Fix::WifiManual(n.clone())));
    out
}

fn f(level: Level, code: &'static str, title: &str, detail: &str, fix: &str) -> Finding {
    Finding::new(level, code, title).detail(detail).fix(fix)
}

/// Achados (do mais grave ao menos) e nota de 0 a 100.
pub fn audit(x: &Facts) -> (Vec<Finding>, u32) {
    let mut out = posture_findings(&x.posture);

    if x.defender_disabled == Some(true) {
        out.push(f(Level::Critical, "hard.defender", "Microsoft Defender desligado por política", "Uma política de registro desativa o antivírus. Malware costuma criar essa chave.", "Remova a política DisableAntiSpyware (HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender) se não foi você que colocou."));
    } else if x.defender_realtime_off == Some(true) {
        out.push(f(Level::High, "hard.defender-rt", "Proteção em tempo real do Defender desligada", "", "Segurança do Windows > Proteção contra vírus e ameaças > Gerenciar configurações > Proteção em tempo real."));
    }
    for (i, nome) in ["domínio", "privado", "público"].iter().enumerate() {
        if x.firewall[i] == Some(false) {
            out.push(Finding::new(Level::High, "hard.firewall", format!("Firewall do Windows desligado no perfil {nome}")).fix("Segurança do Windows > Firewall e proteção de rede: ative o perfil."));
        }
    }
    if x.rdp_enabled == Some(true) {
        if x.rdp_nla == Some(false) {
            out.push(f(Level::High, "hard.rdp-nla", "Área de Trabalho Remota ligada sem autenticação em nível de rede", "Qualquer um na rede chega à tela de logon e pode tentar senhas.", "Configurações > Sistema > Área de Trabalho Remota: exija NLA, ou desligue se não usa."));
        } else {
            out.push(f(Level::Medium, "hard.rdp", "Área de Trabalho Remota está ligada", "É o alvo nº 1 de força bruta. O anti força-bruta do MortalBow cobre, mas o melhor é não expor.", "Desligue se não usa; se usa, nunca abra a porta 3389 no roteador."));
        }
    }
    if x.smb1_enabled == Some(true) {
        out.push(f(Level::High, "hard.smb1", "SMBv1 está ligado", "Protocolo antigo, usado por worms como o WannaCry.", "Recursos do Windows: desmarque 'Suporte para Compartilhamento de Arquivos SMB 1.0/CIFS'."));
    }
    if x.auto_logon == Some(true) {
        out.push(f(Level::High, "hard.autologon", "Logon automático com senha gravada no registro", "A senha fica em texto puro em Winlogon\\DefaultPassword.", "Execute 'netplwiz' e volte a exigir senha; apague o valor DefaultPassword."));
    }
    if x.wdigest_plaintext == Some(true) {
        out.push(f(Level::High, "hard.wdigest", "WDigest guarda senhas em texto puro na memória", "Facilita roubo de credenciais com ferramentas como Mimikatz.", "Defina UseLogonCredential = 0 em HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest."));
    }
    if x.lsa_protection != Some(true) {
        out.push(f(Level::Low, "hard.lsa", "Proteção da LSA não está ligada", "Com ela, programas comuns não leem as credenciais na memória do sistema.", "Segurança do Windows > Segurança do dispositivo > Isolamento de núcleo > Proteção da autoridade de segurança local."));
    }
    if x.smartscreen_off == Some(true) {
        out.push(f(Level::Medium, "hard.smartscreen", "SmartScreen desligado", "Ele avisa antes de abrir programa baixado desconhecido.", "Segurança do Windows > Controle de aplicativos e do navegador > Proteção baseada em reputação."));
    }
    if x.hide_extensions != Some(false) {
        out.push(f(Level::Low, "hard.extensoes", "O Explorer esconde as extensões dos arquivos", "É o que faz 'fatura.pdf.exe' parecer um PDF.", "Explorador de Arquivos > Exibir > Mostrar > Extensões de nomes de arquivos."));
    }
    if x.script_host_enabled != Some(false) {
        out.push(f(Level::Info, "hard.wsh", "Windows Script Host ligado", "Arquivos .js/.vbs recebidos por e-mail executam com dois cliques.", "Se você não usa scripts .vbs/.js: defina Enabled = 0 em HKLM\\SOFTWARE\\Microsoft\\Windows Script Host\\Settings."));
    }

    if x.controlled_folder_access != Some(true) {
        out.push(f(Level::Low, "hard.pastas", "Acesso controlado a pastas está desligado", "É a proteção do Windows que impede programa desconhecido de alterar Documentos, Imagens etc. É o bloqueio de ransomware que o MortalBow, sem driver, não consegue fazer.", "Segurança do Windows > Proteção contra vírus e ameaças > Proteção contra ransomware > Acesso a pastas controlado. Programas legítimos bloqueados podem ser liberados ali."));
    }
    if x.auto_update_disabled == Some(true) || x.update_service_disabled == Some(true) {
        out.push(f(Level::Medium, "hard.updates", "Atualizações automáticas do Windows desligadas", "Falhas já corrigidas pela Microsoft continuam abertas neste PC.", "Configurações > Windows Update: reative. Se foi uma política ou ferramenta de 'otimização', desfaça."));
    }
    if x.reboot_pending {
        out.push(f(Level::Low, "hard.reinicio", "Há atualizações esperando o PC reiniciar", "A correção só passa a valer depois de reiniciar.", "Reinicie o computador."));
    }
    for name in x.weak_wifi.iter().take(20) {
        out.push(Finding::new(Level::Medium, "hard.wifi", format!("Rede Wi-Fi salva sem proteção: {name}")).detail("O PC se conecta sozinho a qualquer rede com esse nome, inclusive uma falsa criada por um atacante.").fix("Configurações > Rede e Internet > Wi-Fi > Gerenciar redes conhecidas: esqueça esta rede."));
    }
    out.extend(x.autoruns.iter().filter_map(|(n, c)| crate::behavior::check_autorun(n, c)).take(30));

    out.sort_by_key(|x| std::cmp::Reverse(x.level));
    let penalty: u32 = out
        .iter()
        .map(|x| match x.level {
            Level::Critical => 30,
            Level::High => 15,
            Level::Medium => 7,
            Level::Low => 3,
            Level::Info => 0,
        })
        .sum();
    (out, 100u32.saturating_sub(penalty))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bom() -> Facts {
        Facts {
            posture: Posture { hvci: Some(true), blocklist: Some(true), secure_boot: Some(true), uac: Some(true), uac_admin_prompt: Some(2) },
            rdp_enabled: Some(false),
            rdp_nla: Some(true),
            smb1_enabled: None,
            firewall: [Some(true); 3],
            defender_disabled: None,
            defender_realtime_off: Some(false),
            hide_extensions: Some(false),
            lsa_protection: Some(true),
            wdigest_plaintext: None,
            auto_logon: Some(false),
            smartscreen_off: None,
            script_host_enabled: Some(false),
            controlled_folder_access: Some(true),
            auto_update_disabled: None,
            update_service_disabled: Some(false),
            reboot_pending: false,
            weak_wifi: vec![],
            autoruns: vec![("OneDrive".into(), "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background".into())],
        }
    }

    #[test]
    fn pc_bem_configurado_tira_100() {
        let (a, nota) = audit(&bom());
        assert!(a.is_empty(), "{a:?}");
        assert_eq!(nota, 100);
    }

    #[test]
    fn cada_problema_gera_seu_achado() {
        type Muda = Box<dyn Fn(&mut Facts)>;
        let casos: Vec<(&str, Muda)> = vec![
            ("hard.defender", Box::new(|x| x.defender_disabled = Some(true))),
            ("hard.defender-rt", Box::new(|x| x.defender_realtime_off = Some(true))),
            ("hard.firewall", Box::new(|x| x.firewall[2] = Some(false))),
            ("hard.rdp", Box::new(|x| x.rdp_enabled = Some(true))),
            ("hard.rdp-nla", Box::new(|x| { x.rdp_enabled = Some(true); x.rdp_nla = Some(false) })),
            ("hard.smb1", Box::new(|x| x.smb1_enabled = Some(true))),
            ("hard.autologon", Box::new(|x| x.auto_logon = Some(true))),
            ("hard.wdigest", Box::new(|x| x.wdigest_plaintext = Some(true))),
            ("hard.lsa", Box::new(|x| x.lsa_protection = None)),
            ("hard.smartscreen", Box::new(|x| x.smartscreen_off = Some(true))),
            ("hard.extensoes", Box::new(|x| x.hide_extensions = None)),
            ("hard.wsh", Box::new(|x| x.script_host_enabled = None)),
            ("postura.hvci", Box::new(|x| x.posture.hvci = Some(false))),
            ("hard.pastas", Box::new(|x| x.controlled_folder_access = Some(false))),
            ("hard.updates", Box::new(|x| x.auto_update_disabled = Some(true))),
            ("hard.reinicio", Box::new(|x| x.reboot_pending = true)),
            ("hard.wifi", Box::new(|x| x.weak_wifi = vec!["Cafe Gratis".into()])),
            ("hard.inicializacao", Box::new(|x| x.autoruns.push(("upd".into(), "C:\\Users\\v\\AppData\\Local\\Temp\\u.exe".into())))),
        ];
        for (code, muda) in casos {
            let mut x = bom();
            muda(&mut x);
            let (a, nota) = audit(&x);
            assert_eq!(a.iter().map(|f| f.code).collect::<Vec<_>>(), vec![code]);
            assert!(nota <= 100);
        }
    }

    #[test]
    fn perfil_de_wifi() {
        let p = |auth: &str, enc: &str| format!("<WLANProfile><name>Rede X</name><MSM><security><authEncryption><authentication>{auth}</authentication><encryption>{enc}</encryption></authEncryption></security></MSM></WLANProfile>");
        assert_eq!(weak_wifi_profile(&p("open", "none")), Some("Rede X".into()));
        assert_eq!(weak_wifi_profile(&p("open", "WEP")), Some("Rede X".into()));
        assert_eq!(weak_wifi_profile(&p("WPA2PSK", "AES")), None);
        assert_eq!(weak_wifi_profile(&p("WPA3SAE", "AES")), None);
        assert_eq!(weak_wifi_profile("<lixo>"), None);
    }

    #[test]
    fn nota_cai_e_nao_fica_negativa() {
        let (a, nota) = audit(&Facts::default());
        assert!(nota < 80, "{nota}");
        assert!(a.windows(2).all(|w| w[0].level >= w[1].level));
        let mut pessimo = Facts { defender_disabled: Some(true), rdp_enabled: Some(true), rdp_nla: Some(false), smb1_enabled: Some(true), firewall: [Some(false); 3], auto_logon: Some(true), wdigest_plaintext: Some(true), ..Facts::default() };
        pessimo.posture.uac = Some(false);
        assert_eq!(audit(&pessimo).1, 0);
    }

    #[test]
    fn plano_de_correcao_so_tem_o_que_esta_errado() {
        // Computador em ordem: nada a corrigir sozinho.
        let ok = Facts { hide_extensions: Some(false), ..Default::default() };
        assert!(plan_fixes(&ok).is_empty());
        // UAC que eleva sem perguntar, firewall desligado num perfil, Wi-Fi aberto.
        let mut bad = ok.clone();
        bad.posture.uac_admin_prompt = Some(0);
        bad.firewall = [Some(true), Some(false), Some(true)];
        bad.weak_wifi = vec!["Cafe".into()];
        assert_eq!(plan_fixes(&bad), vec![Fix::UacPrompt, Fix::Firewall, Fix::WifiManual("Cafe".into())]);
        // RDP ligado COM autenticação não entra; sem autenticação, entra.
        let mut rdp = ok.clone();
        rdp.rdp_enabled = Some(true);
        rdp.rdp_nla = Some(true);
        assert!(plan_fixes(&rdp).is_empty());
        rdp.rdp_nla = Some(false);
        assert_eq!(plan_fixes(&rdp), vec![Fix::RdpNla]);
    }

    #[test]
    fn itens_arriscados_nunca_entram_no_plano() {
        // HVCI, LSA, pastas controladas, logon automático e script host ficam
        // com o passo manual, mesmo estando "errados".
        let x = Facts { hide_extensions: Some(false), lsa_protection: Some(false), controlled_folder_access: Some(false), auto_logon: Some(true), script_host_enabled: Some(true), posture: Posture { hvci: Some(false), ..Default::default() }, ..Default::default() };
        assert!(plan_fixes(&x).is_empty());
    }
}
