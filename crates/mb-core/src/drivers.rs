//! Escudo de drivers: lógica pura (sem tocar no sistema).
//!
//! Ataque que isto cobre (BYOVD, ex.: Blackout): um programa com admin
//! registra um driver assinado porém vulnerável como serviço de kernel,
//! geralmente a partir de uma pasta qualquer, e usa o driver para matar o
//! antivírus. Sinais que dá para ver sem driver próprio:
//!   1. o arquivo do driver está numa lista de drivers vulneráveis;
//!   2. o serviço de driver aponta para fora das pastas de sistema;
//!   3. as proteções do Windows que barrariam a carga estão desligadas.

use crate::hash::{hex, sha256_bytes, Sha256Sum};
use crate::hashdb::HashDb;
use crate::pe::authentihash_sha256;
use crate::report::{Finding, Level};

/// Um serviço lido de `HKLM\SYSTEM\CurrentControlSet\Services`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub name: String,
    /// 1 = driver de kernel, 2 = driver de sistema de arquivos.
    pub svc_type: u32,
    /// 0 boot, 1 system, 2 auto, 3 sob demanda, 4 desativado.
    pub start: u32,
    pub image_path: String,
}

impl ServiceRecord {
    pub fn is_driver(&self) -> bool {
        self.svc_type == 1 || self.svc_type == 2
    }
}

/// Onde o arquivo do driver mora.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// `System32`, `SysWOW64` (inclui `drivers` e `DriverStore`).
    System,
    /// Antimalware da Microsoft em `ProgramData\Microsoft\Windows Defender`.
    Defender,
    ProgramFiles,
    ProgramData,
    /// Pasta de usuário, temporária, downloads, lixeira.
    UserWritable,
    /// Caminho de dispositivo (`\Device\...`) que não dá para resolver aqui.
    Device,
    Other,
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// Transforma o `ImagePath` do registro em caminho Windows comum.
/// `system_root` é algo como `C:\Windows`.
pub fn normalize_image_path(image_path: &str, service_name: &str, system_root: &str) -> String {
    let root = system_root.trim_end_matches('\\');
    let mut p = image_path.trim().replace('/', "\\");

    if p.is_empty() {
        return format!("{root}\\System32\\drivers\\{service_name}.sys");
    }
    // "C:\caminho com espaco\x.sys" argumentos
    if let Some(rest) = p.strip_prefix('"') {
        p = rest.split('"').next().unwrap_or("").to_string();
    }
    if let Some(rest) = strip_prefix_ci(&p, "\\??\\") {
        p = rest.to_string();
    }
    for var in ["%SystemRoot%", "%windir%"] {
        if let Some(rest) = strip_prefix_ci(&p, var) {
            p = format!("{root}{rest}");
        }
    }
    if let Some(rest) = strip_prefix_ci(&p, "\\SystemRoot\\") {
        p = format!("{root}\\{rest}");
    }
    let is_abs = p.as_bytes().get(1) == Some(&b':') || p.starts_with('\\');
    if !is_abs {
        // Relativo: o Windows resolve a partir de SystemRoot.
        p = format!("{root}\\{p}");
    }
    p
}

/// Classifica um caminho já normalizado.
pub fn classify_location(path: &str, system_root: &str) -> Location {
    let p = path.to_lowercase();
    let root = system_root.trim_end_matches('\\').to_lowercase();
    if p.starts_with("\\device\\") {
        return Location::Device;
    }
    // "\..\" pode escapar de uma pasta confiável: trata como fora.
    let escapes = p.contains("\\..\\") || p.ends_with("\\..");
    let user_markers = [
        "\\users\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\desktop\\", "\\appdata\\", "\\$recycle.bin\\", "\\perflogs\\",
        "\\documents and settings\\",
    ];
    if user_markers.iter().any(|m| p.contains(m)) {
        return Location::UserWritable;
    }
    if !escapes {
        if p.starts_with(&format!("{root}\\system32\\")) || p.starts_with(&format!("{root}\\syswow64\\")) {
            return Location::System;
        }
        let drive = root.get(..2).unwrap_or("c:");
        if p.starts_with(&format!("{drive}\\programdata\\microsoft\\windows defender\\")) {
            return Location::Defender;
        }
        if p.starts_with(&format!("{drive}\\program files\\")) || p.starts_with(&format!("{drive}\\program files (x86)\\")) {
            return Location::ProgramFiles;
        }
        if p.starts_with(&format!("{drive}\\programdata\\")) {
            return Location::ProgramData;
        }
    }
    Location::Other
}

fn start_label(start: u32) -> &'static str {
    match start {
        0 => "inicia no boot",
        1 => "inicia com o sistema",
        2 => "automático",
        3 => "sob demanda",
        4 => "desativado",
        _ => "início desconhecido",
    }
}

/// Achado para um serviço de driver, olhando só onde ele mora.
/// Serviços que não são driver, ou que moram em pasta de sistema, não geram nada.
pub fn check_service_location(rec: &ServiceRecord, system_root: &str) -> Option<Finding> {
    if !rec.is_driver() {
        return None;
    }
    let path = normalize_image_path(&rec.image_path, &rec.name, system_root);
    let (level, why) = match classify_location(&path, system_root) {
        Location::System | Location::Defender => return None,
        Location::UserWritable => (Level::High, "em pasta de usuário/temporária"),
        Location::ProgramData => (Level::Medium, "em ProgramData"),
        Location::Other => (Level::Medium, "fora das pastas do sistema"),
        Location::ProgramFiles => (Level::Info, "em Arquivos de Programas"),
        Location::Device => (Level::Low, "com caminho de dispositivo (não resolvido)"),
    };
    // Desativado não carrega; ainda vale mostrar, um nível abaixo.
    let level = if rec.start == 4 && level > Level::Low {
        if level == Level::High { Level::Medium } else { Level::Low }
    } else {
        level
    };
    Some(
        Finding::new(level, "driver.local", format!("Serviço de driver '{}' {why}", rec.name))
            .detail(format!("{path} ({})", start_label(rec.start)))
            .fix(if level >= Level::Medium {
                "Driver legítimo quase sempre fica em System32\\drivers. Se você não reconhece, desative o serviço (sc config <nome> start= disabled) e investigue o arquivo."
            } else {
                ""
            }),
    )
}

/// Resultado de conferir um arquivo de driver contra a base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverMatch {
    pub name: String,
    pub category: String,
    /// true = casou pelo Authentihash (arquivo foi alterado fora da assinatura).
    pub by_authentihash: bool,
    pub sha256: Sha256Sum,
}

/// Confere o conteúdo de um arquivo contra a base de drivers.
pub fn match_driver(db: &HashDb, data: &[u8]) -> Option<DriverMatch> {
    let sha256 = sha256_bytes(data);
    if let Some(e) = db.by_file_hash(&sha256) {
        return Some(DriverMatch { name: e.name.clone(), category: e.category.clone(), by_authentihash: false, sha256 });
    }
    let ah = authentihash_sha256(data)?;
    let e = db.by_authentihash(&ah)?;
    Some(DriverMatch { name: e.name.clone(), category: e.category.clone(), by_authentihash: true, sha256 })
}

/// Transforma um `DriverMatch` em achado. `loaded_by` = serviço que aponta
/// para o arquivo e não está desativado (o caso mais grave).
pub fn driver_finding(m: &DriverMatch, path: &str, loaded_by: Option<&str>) -> Finding {
    let kind = if m.category == "malicious" { "malicioso" } else { "vulnerável" };
    let level = match (loaded_by.is_some(), m.category == "malicious") {
        (true, _) => Level::Critical,
        (false, true) => Level::High,
        (false, false) => Level::Medium,
    };
    let mut detail = format!("{path}\nSHA-256 {}", hex(&m.sha256));
    if m.by_authentihash {
        detail.push_str("\nCasou pelo Authentihash (hash do código assinado): é o mesmo driver da lista, mesmo que o SHA-256 do arquivo inteiro seja outro.");
    }
    if let Some(s) = loaded_by {
        detail.push_str(&format!("\nRegistrado como serviço de driver: {s}"));
    }
    Finding::new(level, "driver.hash", format!("Driver {kind} conhecido: {}", m.name))
        .detail(detail)
        .fix("Se não faz parte de um programa que você usa, desative o serviço e remova o arquivo. Se faz, atualize o programa: o fabricante costuma ter versão corrigida.")
}

/// Proteções do Windows que barram a carga de driver vulnerável.
/// `None` = valor não existe no registro (não configurado).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Posture {
    /// Integridade de Memória (HVCI) configurada.
    pub hvci: Option<bool>,
    /// Lista de drivers vulneráveis da Microsoft.
    pub blocklist: Option<bool>,
    pub secure_boot: Option<bool>,
    /// UAC ligado (`EnableLUA`).
    pub uac: Option<bool>,
    /// `ConsentPromptBehaviorAdmin`: 0 eleva sem perguntar, 2 sempre pergunta, 5 padrão.
    pub uac_admin_prompt: Option<u32>,
}

pub fn posture_findings(p: &Posture) -> Vec<Finding> {
    let mut out = Vec::new();
    match p.hvci {
        Some(true) => {}
        Some(false) | None => out.push(
            Finding::new(Level::High, "postura.hvci", "Integridade de Memória (HVCI) não está ligada")
                .detail("É a principal barreira contra driver vulnerável: com ela ligada, o Windows aplica a lista de bloqueio de drivers no kernel.")
                .fix("Segurança do Windows > Segurança do dispositivo > Isolamento de núcleo > Integridade da memória: Ativado. Reinicie."),
        ),
    }
    match p.blocklist {
        Some(false) => out.push(
            Finding::new(Level::High, "postura.lista-drivers", "Lista de drivers vulneráveis da Microsoft está desligada")
                .fix("Segurança do Windows > Segurança do dispositivo > Isolamento de núcleo > Lista de bloqueio de drivers vulneráveis da Microsoft: Ativado."),
        ),
        None => out.push(
            Finding::new(Level::Info, "postura.lista-drivers", "Lista de drivers vulneráveis: sem valor no registro")
                .detail("No Windows 11 22H2 ou mais novo o padrão é ligada. Confira no app Segurança do Windows."),
        ),
        Some(true) => {}
    }
    match p.secure_boot {
        Some(true) => {}
        Some(false) => out.push(
            Finding::new(Level::Medium, "postura.secure-boot", "Secure Boot está desligado")
                .detail("Sem ele, um bootkit pode carregar antes do Windows e desligar as outras proteções.")
                .fix("Ligue o Secure Boot na configuração UEFI da placa-mãe."),
        ),
        None => out.push(Finding::new(Level::Low, "postura.secure-boot", "Não foi possível ler o estado do Secure Boot").detail("PC em modo BIOS legado não tem Secure Boot.")),
    }
    if p.uac == Some(false) {
        out.push(
            Finding::new(Level::High, "postura.uac", "UAC está desligado")
                .detail("Todo programa já roda como administrador, que é exatamente o que um ataque por driver precisa.")
                .fix("Painel de Controle > Contas de Usuário > Alterar configurações de Controle de Conta de Usuário."),
        );
    } else {
        match p.uac_admin_prompt {
            Some(0) => out.push(
                Finding::new(Level::High, "postura.uac", "UAC eleva sem perguntar")
                    .detail("ConsentPromptBehaviorAdmin = 0: qualquer programa vira administrador em silêncio.")
                    .fix("Suba o controle do UAC para 'Sempre notificar'."),
            ),
            Some(2) => {}
            _ => out.push(
                Finding::new(Level::Info, "postura.uac", "UAC no nível padrão")
                    .detail("No padrão, alguns binários do Windows elevam sem aviso, o que permite técnicas conhecidas de contorno.")
                    .fix("Opcional: suba para 'Sempre notificar'."),
            ),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::parse_hex32;
    use crate::pe::tests::pe_falso;

    const ROOT: &str = "C:\\Windows";

    fn svc(name: &str, t: u32, start: u32, path: &str) -> ServiceRecord {
        ServiceRecord { name: name.into(), svc_type: t, start, image_path: path.into() }
    }

    #[test]
    fn normaliza_formas_do_registro() {
        let n = |p: &str| normalize_image_path(p, "svc", ROOT);
        assert_eq!(n(""), "C:\\Windows\\System32\\drivers\\svc.sys");
        assert_eq!(n("\\SystemRoot\\System32\\drivers\\a.sys"), "C:\\Windows\\System32\\drivers\\a.sys");
        assert_eq!(n("system32\\DRIVERS\\a.sys"), "C:\\Windows\\system32\\DRIVERS\\a.sys");
        assert_eq!(n("\\??\\C:\\Users\\x\\Desktop\\Blackout.sys"), "C:\\Users\\x\\Desktop\\Blackout.sys");
        assert_eq!(n("%SystemRoot%\\system32\\a.sys"), "C:\\Windows\\system32\\a.sys");
        assert_eq!(n("\"C:\\Program Files\\V P N\\d.sys\" -x"), "C:\\Program Files\\V P N\\d.sys");
        assert_eq!(n("C:/Temp/x.sys"), "C:\\Temp\\x.sys");
    }

    #[test]
    fn classifica_locais() {
        let c = |p: &str| classify_location(p, ROOT);
        assert_eq!(c("C:\\Windows\\System32\\drivers\\a.sys"), Location::System);
        assert_eq!(c("c:\\windows\\system32\\DriverStore\\FileRepository\\x\\a.sys"), Location::System);
        assert_eq!(c("C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{1}\\MpKslDrv.sys"), Location::Defender);
        assert_eq!(c("C:\\Program Files\\Oracle\\VBoxDrv.sys"), Location::ProgramFiles);
        assert_eq!(c("C:\\ProgramData\\algo\\a.sys"), Location::ProgramData);
        assert_eq!(c("C:\\Users\\x\\Downloads\\a.sys"), Location::UserWritable);
        assert_eq!(c("C:\\Windows\\Temp\\a.sys"), Location::UserWritable);
        assert_eq!(c("D:\\tools\\a.sys"), Location::Other);
        assert_eq!(c("\\Device\\HarddiskVolume3\\a.sys"), Location::Device);
        // Fuga com "..": não pode contar como pasta de sistema.
        assert_eq!(c("C:\\Windows\\System32\\..\\..\\evil\\a.sys"), Location::Other);
    }

    #[test]
    fn cenario_blackout_e_alto() {
        // O Blackout registra o .sys que está ao lado do .exe, sob demanda.
        let r = svc("Blackout", 1, 3, "\\??\\C:\\Users\\vitima\\Desktop\\Blackout.sys");
        let f = check_service_location(&r, ROOT).unwrap();
        assert_eq!(f.level, Level::High);
        assert_eq!(f.code, "driver.local");
        assert!(f.detail.contains("Desktop\\Blackout.sys"));
    }

    #[test]
    fn drivers_normais_nao_alertam() {
        assert!(check_service_location(&svc("disk", 1, 0, "System32\\drivers\\disk.sys"), ROOT).is_none());
        assert!(check_service_location(&svc("x", 1, 3, ""), ROOT).is_none());
        // Serviço comum (não driver) em pasta de usuário não é assunto deste módulo.
        assert!(check_service_location(&svc("app", 0x10, 2, "C:\\Users\\x\\app.exe"), ROOT).is_none());
        // Program Files: só informativo.
        let f = check_service_location(&svc("vbox", 1, 3, "C:\\Program Files\\Oracle\\VBoxDrv.sys"), ROOT).unwrap();
        assert_eq!(f.level, Level::Info);
    }

    #[test]
    fn desativado_cai_um_nivel() {
        let r = svc("Blackout", 1, 4, "C:\\Users\\v\\Desktop\\Blackout.sys");
        assert_eq!(check_service_location(&r, ROOT).unwrap().level, Level::Medium);
    }

    #[test]
    fn casa_por_hash_e_por_authentihash() {
        let original = pe_falso(b"driver vulneravel", b"CERT", 0);
        let alterado = pe_falso(b"driver vulneravel", b"CERT+LIXO-PARA-MUDAR-O-HASH", 7);
        let fh = hex(&sha256_bytes(&original));
        let ah = hex(&authentihash_sha256(&original).unwrap());
        let (db, bad) = HashDb::parse(&format!("{fh}\tvulnerable\tv.sys\na:{ah}\tvulnerable\tv.sys\n"));
        assert!(bad.is_empty());

        let m = match_driver(&db, &original).unwrap();
        assert!(!m.by_authentihash);
        // Atacante altera bytes fora da assinatura: SHA-256 muda, ainda pegamos.
        let m = match_driver(&db, &alterado).unwrap();
        assert!(m.by_authentihash);
        assert!(match_driver(&db, b"arquivo qualquer").is_none());
        assert!(match_driver(&db, &pe_falso(b"outro driver", b"CERT", 0)).is_none());
    }

    #[test]
    fn gravidade_do_achado_de_hash() {
        let m = |cat: &str| DriverMatch { name: "x.sys".into(), category: cat.into(), by_authentihash: false, sha256: parse_hex32(&"00".repeat(32)).unwrap() };
        assert_eq!(driver_finding(&m("vulnerable"), "p", None).level, Level::Medium);
        assert_eq!(driver_finding(&m("malicious"), "p", None).level, Level::High);
        assert_eq!(driver_finding(&m("vulnerable"), "p", Some("svc")).level, Level::Critical);
    }

    #[test]
    fn postura() {
        let codes = |p: &Posture| posture_findings(p).into_iter().map(|f| (f.code, f.level)).collect::<Vec<_>>();
        let boa = Posture { hvci: Some(true), blocklist: Some(true), secure_boot: Some(true), uac: Some(true), uac_admin_prompt: Some(2) };
        assert!(codes(&boa).is_empty());
        let ruim = Posture { hvci: Some(false), blocklist: Some(false), secure_boot: Some(false), uac: Some(false), uac_admin_prompt: Some(5) };
        assert_eq!(
            codes(&ruim),
            vec![
                ("postura.hvci", Level::High),
                ("postura.lista-drivers", Level::High),
                ("postura.secure-boot", Level::Medium),
                ("postura.uac", Level::High)
            ]
        );
        let silencioso = Posture { uac_admin_prompt: Some(0), ..boa };
        assert_eq!(codes(&silencioso), vec![("postura.uac", Level::High)]);
        // HVCI sem valor = não configurada = alerta.
        assert_eq!(codes(&Posture { hvci: None, ..boa }), vec![("postura.hvci", Level::High)]);
    }
}
