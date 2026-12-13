//! Leitura dos eventos do Windows (XML do Event Log) — só o que usamos.
//!
//! O XML vem do próprio Windows, mas campos como nome de usuário e caminho de
//! aplicativo são escolhidos por quem ataca. Nada aqui executa ou confia no
//! conteúdo: só extrai texto.

use std::collections::HashMap;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WinEvent {
    pub id: u32,
    pub record_id: u64,
    pub data: HashMap<String, String>,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// Texto entre `<tag ...>` e `</tag>` (primeira ocorrência).
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let mut from = 0;
    loop {
        let i = xml[from..].find(&open)? + from;
        let after = xml.as_bytes().get(i + open.len()).copied()?;
        if after == b'>' || after == b' ' || after == b'/' {
            let gt = xml[i..].find('>')? + i;
            if xml.as_bytes()[gt - 1] == b'/' {
                return Some("");
            }
            let close = format!("</{tag}>");
            let end = xml[gt + 1..].find(&close)? + gt + 1;
            return Some(&xml[gt + 1..end]);
        }
        from = i + open.len();
    }
}

pub fn parse_event(xml: &str) -> Option<WinEvent> {
    let id = element(xml, "EventID")?.trim().parse().ok()?;
    let record_id = element(xml, "EventRecordID").and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let mut data = HashMap::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Data Name=") {
        rest = &rest[i + "<Data Name=".len()..];
        let Some(q) = rest.chars().next().filter(|c| *c == '\'' || *c == '"') else { continue };
        let Some(end_name) = rest[1..].find(q) else { break };
        let name = &rest[1..1 + end_name];
        let after = &rest[1 + end_name + 1..];
        let Some(gt) = after.find('>') else { break };
        let value = if after[..gt].ends_with('/') {
            ""
        } else {
            match after[gt + 1..].find("</Data>") {
                Some(e) => &after[gt + 1..gt + 1 + e],
                None => break,
            }
        };
        data.insert(name.to_string(), unescape(value));
        rest = &after[gt..];
    }
    Some(WinEvent { id, record_id, data })
}

/// Evento 4625 (logon falhou): IP de origem.
pub fn failed_logon_ip(ev: &WinEvent) -> Option<std::net::IpAddr> {
    if ev.id != 4625 {
        return None;
    }
    crate::ban::parse_event_ip(ev.data.get("IpAddress")?)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedConn {
    /// Caminho de dispositivo (`\device\harddiskvolume3\...`) ou `System`.
    pub app: String,
    pub outbound: bool,
    pub remote: String,
    pub port: String,
    pub protocol: String,
}

/// Evento 5157 (a Plataforma de Filtragem bloqueou uma conexão).
pub fn blocked_conn(ev: &WinEvent) -> Option<BlockedConn> {
    if ev.id != 5157 {
        return None;
    }
    let d = |k: &str| ev.data.get(k).cloned().unwrap_or_default();
    // %%14593 = saída, %%14592 = entrada.
    let outbound = d("Direction").contains("14593");
    let (remote, port) = if outbound { (d("DestAddress"), d("DestPort")) } else { (d("SourceAddress"), d("SourcePort")) };
    Some(BlockedConn { app: ev.data.get("Application")?.clone(), outbound, remote, port, protocol: d("Protocol") })
}

/// Canal onde o Microsoft Defender registra o que encontrou.
pub const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";

/// Momento do evento (`<TimeCreated SystemTime='2026-12-12T22:33:10.123Z'/>`) em segundos Unix.
pub fn system_time(xml: &str) -> Option<u64> {
    let i = xml.find("SystemTime=")? + "SystemTime=".len();
    let s = xml.get(i + 1..i + 20)?; // AAAA-MM-DDTHH:MM:SS
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |a: usize, z: usize| s.get(a..z)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // Dias desde 1970 (algoritmo civil de Howard Hinnant).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + mi * 60 + se).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenderKind {
    /// 1116: encontrou, ainda sem ação.
    Found,
    /// 1117: agiu (removeu, pôs em quarentena, permitiu).
    Handled,
    /// 1118/1119: tentou agir e falhou.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderHit {
    pub kind: DefenderKind,
    pub detection: String,
    pub name: String,
    pub severity: String,
    pub category: String,
    pub action: String,
    pub error: String,
    pub files: Vec<String>,
}

/// Texto vindo do log: sem caracteres de controle e com tamanho limitado.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// Eventos do Defender sobre uma ameaça (1116 a 1119).
pub fn defender_hit(ev: &WinEvent) -> Option<DefenderHit> {
    let kind = match ev.id {
        1116 => DefenderKind::Found,
        1117 => DefenderKind::Handled,
        1118 | 1119 => DefenderKind::Failed,
        _ => return None,
    };
    let d = |k: &str, max: usize| clean(ev.data.get(k).map(String::as_str).unwrap_or(""), max);
    let name = d("Threat Name", 120);
    if name.is_empty() {
        return None;
    }
    // "file:_C:\a.exe; containerfile:_C:\b.zip" -> caminhos.
    let files = ev
        .data
        .get("Path")
        .map(String::as_str)
        .unwrap_or("")
        .split(';')
        .map(|p| clean(p.split_once(":_").map(|x| x.1).unwrap_or(p), 260))
        .filter(|p| !p.is_empty())
        .take(50)
        .collect();
    Some(DefenderHit { kind, detection: d("Detection ID", 80), name, severity: d("Severity Name", 40), category: d("Category Name", 60), action: d("Action Name", 60), error: d("Error Description", 200), files })
}

impl DefenderHit {
    /// (título, detalhe) em linguagem simples.
    pub fn describe(&self) -> (String, String) {
        let mut what = self.name.clone();
        let extra: Vec<&str> = [self.category.as_str(), self.severity.as_str()].into_iter().filter(|s| !s.is_empty()).collect();
        if !extra.is_empty() {
            what.push_str(&format!(" ({})", extra.join(", ")));
        }
        let mut lines = vec![format!("Ameaça: {what}")];
        for f in self.files.iter().take(3) {
            lines.push(format!("Onde: {f}"));
        }
        if self.files.len() > 3 {
            lines.push(format!("E mais {} arquivo(s).", self.files.len() - 3));
        }
        if self.name.to_uppercase().contains("EICAR") {
            lines.push("Este é o arquivo de teste padrão dos antivírus. Não é um vírus de verdade.".into());
        }
        let open = "Abra a Segurança do Windows > Proteção contra vírus e ameaças > Histórico de proteção";
        let title = match self.kind {
            DefenderKind::Found => {
                lines.push(format!("O que fazer: {open} e confirme a ação recomendada."));
                "O Windows Defender encontrou uma ameaça"
            }
            DefenderKind::Handled => {
                if !self.action.is_empty() {
                    lines.push(format!("Ação do Windows: {}", self.action));
                }
                lines.push("O Windows já cuidou disso. Nada a fazer.".into());
                "O Windows Defender tratou uma ameaça"
            }
            DefenderKind::Failed => {
                if !self.error.is_empty() {
                    lines.push(format!("Erro: {}", self.error));
                }
                lines.push(format!("O que fazer: {open} e tente a ação de novo."));
                "O Windows Defender não conseguiu remover uma ameaça"
            }
        };
        (title.to_string(), lines.join("\n"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEvent {
    pub image: String,
    pub parent: String,
    pub cmdline: String,
}

/// Evento 4688 (processo criado). A linha de comando só vem se a política
/// "incluir linha de comando" estiver ligada (a instalação liga).
pub fn process_created(ev: &WinEvent) -> Option<ProcEvent> {
    if ev.id != 4688 {
        return None;
    }
    let d = |k: &str| ev.data.get(k).cloned().unwrap_or_default();
    Some(ProcEvent { image: ev.data.get("NewProcessName")?.clone(), parent: d("ParentProcessName"), cmdline: d("CommandLine") })
}

/// Converte `\device\harddiskvolume3\x\y.exe` em `C:\x\y.exe` usando o mapa
/// (dispositivo, letra). Sem correspondência, devolve o caminho como veio.
pub fn device_to_dos(path: &str, map: &[(String, String)]) -> String {
    let lower = path.to_lowercase();
    for (dev, drive) in map {
        let d = dev.to_lowercase();
        if lower.starts_with(&d) && lower.as_bytes().get(d.len()) == Some(&b'\\') {
            return format!("{}{}", drive.trim_end_matches('\\'), &path[d.len()..]);
        }
    }
    path.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const E4625: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><EventRecordID>991</EventRecordID></System><EventData><Data Name='TargetUserName'>admin&amp;co</Data><Data Name='IpAddress'>::ffff:203.0.113.7</Data><Data Name='IpPort'>0</Data><Data Name='Vazio'/></EventData></Event>";
    const E5157: &str = "<Event><System><EventID Qualifiers=\"0\">5157</EventID><EventRecordID>5</EventRecordID></System><EventData><Data Name=\"Application\">\\device\\harddiskvolume3\\users\\x\\app.exe</Data><Data Name=\"Direction\">%%14593</Data><Data Name=\"SourceAddress\">10.0.0.2</Data><Data Name=\"SourcePort\">50000</Data><Data Name=\"DestAddress\">93.184.216.34</Data><Data Name=\"DestPort\">443</Data><Data Name=\"Protocol\">6</Data></EventData></Event>";

    #[test]
    fn le_4625() {
        let ev = parse_event(E4625).unwrap();
        assert_eq!((ev.id, ev.record_id), (4625, 991));
        assert_eq!(ev.data["TargetUserName"], "admin&co");
        assert_eq!(ev.data["Vazio"], "");
        assert_eq!(failed_logon_ip(&ev), Some("203.0.113.7".parse().unwrap()));
        assert!(blocked_conn(&ev).is_none());
    }

    #[test]
    fn le_5157_saida_e_entrada() {
        let ev = parse_event(E5157).unwrap();
        let b = blocked_conn(&ev).unwrap();
        assert!(b.outbound);
        assert_eq!((b.remote.as_str(), b.port.as_str()), ("93.184.216.34", "443"));
        let ev = parse_event(&E5157.replace("14593", "14592")).unwrap();
        let b = blocked_conn(&ev).unwrap();
        assert!(!b.outbound);
        assert_eq!(b.remote, "10.0.0.2");
    }

    #[test]
    fn xml_quebrado_nao_derruba() {
        for x in ["", "<Event>", "<EventID>x</EventID>", "<EventID>1</EventID><Data Name=", "<EventID>1</EventID><Data Name='a", "<EventID>1</EventID><Data Name='a'>sem fim"] {
            let _ = parse_event(x);
        }
        // Campo do atacante tentando injetar outro campo: fica como texto.
        let ev = parse_event("<EventID>4625</EventID><Data Name='TargetUserName'>&lt;Data Name='IpAddress'&gt;1.1.1.1&lt;/Data&gt;</Data><Data Name='IpAddress'>-</Data>").unwrap();
        assert_eq!(failed_logon_ip(&ev), None);
    }

    #[test]
    fn le_4688() {
        let ev = parse_event("<Event><System><EventID>4688</EventID><EventRecordID>7</EventRecordID></System><EventData><Data Name='NewProcessName'>C:\\Windows\\System32\\vssadmin.exe</Data><Data Name='ParentProcessName'>C:\\Users\\v\\a.exe</Data><Data Name='CommandLine'>vssadmin delete shadows /all &amp; echo</Data></EventData></Event>").unwrap();
        let p = process_created(&ev).unwrap();
        assert_eq!(p.cmdline, "vssadmin delete shadows /all & echo");
        assert!(p.parent.ends_with("a.exe"));
        assert!(blocked_conn(&ev).is_none());
    }

    #[test]
    fn caminho_de_dispositivo() {
        let map = vec![("\\Device\\HarddiskVolume3".to_string(), "C:".to_string()), ("\\Device\\HarddiskVolume31".to_string(), "D:".to_string())];
        assert_eq!(device_to_dos("\\device\\harddiskvolume3\\users\\x\\a.exe", &map), "C:\\users\\x\\a.exe");
        // Volume31 não pode casar com o prefixo Volume3.
        assert_eq!(device_to_dos("\\device\\harddiskvolume31\\a.exe", &map), "D:\\a.exe");
        assert_eq!(device_to_dos("System", &map), "System");
    }
    fn defender_xml(id: u32, rec: u64, det: &str, path: &str) -> String {
        format!("<Event><System><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-12T22:33:10.1234567Z'/><EventRecordID>{rec}</EventRecordID></System><EventData><Data Name='Detection ID'>{det}</Data><Data Name='Threat Name'>Virus:DOS/EICAR_Test_File</Data><Data Name='Severity Name'>Grave</Data><Data Name='Category Name'>Vírus</Data><Data Name='Path'>{path}</Data><Data Name='Action Name'>Quarentena</Data></EventData></Event>")
    }

    #[test]
    fn defender_extrai_ameaca_arquivos_e_hora() {
        let xml = defender_xml(1117, 9, "{A-1}", "file:_C:\\t\\a.com; containerfile:_C:\\t\\b.zip;file:_C:\\c;file:_C:\\d");
        assert_eq!(system_time(&xml), Some(1_797_033_600 + 22 * 3600 + 33 * 60 + 10));
        let h = defender_hit(&parse_event(&xml).unwrap()).unwrap();
        assert_eq!((h.kind, h.detection.as_str(), h.files.len()), (DefenderKind::Handled, "{A-1}", 4));
        assert_eq!(h.files[1], "C:\\t\\b.zip");
        let (title, detail) = h.describe();
        assert!(title.contains("tratou") && detail.contains("EICAR_Test_File (Vírus, Grave)") && detail.contains("E mais 1 arquivo") && detail.contains("arquivo de teste"));
        assert!(defender_hit(&parse_event(&defender_xml(1000, 1, "x", "")).unwrap()).is_none());
        assert_eq!(defender_hit(&parse_event(&defender_xml(1116, 1, "x", "")).unwrap()).unwrap().kind, DefenderKind::Found);
    }

    #[test]
    fn hora_invalida_ou_ausente() {
        assert_eq!(system_time("<TimeCreated SystemTime='1970-01-01T00:00:00Z'/>"), Some(0));
        assert_eq!(system_time("<TimeCreated SystemTime='2000-02-29T00:00:00.0Z'/>"), Some(951_782_400));
        assert_eq!(system_time("<TimeCreated SystemTime='2026-13-01T00:00:00Z'/>"), None);
        assert_eq!(system_time("<TimeCreated SystemTime='lixo'/>"), None);
        assert_eq!(system_time("<x/>"), None);
    }
}
