//! Configuração: arquivo de texto `chave = valor`, legível e editável à mão.

use crate::fw::{Cidr, Mode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    /// Corta toda a rede (menos loopback).
    pub isolate: bool,
    /// Registrar conexões bloqueadas para o usuário decidir.
    pub notify_blocked: bool,
    pub watch_dirs: Vec<String>,
    /// Mandar para quarentena sozinho quando o hash é de malware conhecido.
    pub auto_quarantine: bool,
    /// Desativar serviço de driver novo com achado ALTO ou maior.
    pub disable_suspicious_driver: bool,
    /// Entrar em isolamento se o antivírus cair logo após um driver suspeito.
    pub auto_isolate: bool,
    pub ban_enabled: bool,
    pub ban_threshold: u32,
    pub ban_window_min: u32,
    pub ban_minutes: u32,
    pub ban_allow: Vec<Cidr>,
    /// Modo furtivo: recusa conexões de entrada.
    pub stealth: bool,
    /// Analisar a criação de processos (detecção comportamental).
    pub monitor_processes: bool,
    /// Pastas com arquivo-isca e detecção de rajada (anti-ransomware).
    pub protect_dirs: Vec<String>,
    /// Avisar quando um programa usar câmera ou microfone.
    pub monitor_camera: bool,
    /// Programas que podem usar câmera/microfone sem aviso (trecho do caminho).
    pub camera_trusted: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::Livre,
            isolate: false,
            notify_blocked: true,
            watch_dirs: Vec::new(),
            auto_quarantine: false,
            disable_suspicious_driver: false,
            auto_isolate: false,
            ban_enabled: true,
            ban_threshold: 5,
            ban_window_min: 10,
            ban_minutes: 60,
            ban_allow: Vec::new(),
            stealth: false,
            monitor_processes: true,
            protect_dirs: Vec::new(),
            monitor_camera: true,
            camera_trusted: Vec::new(),
        }
    }
}

fn yes(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "sim" | "true" | "1" | "on" => Some(true),
        "nao" | "não" | "false" | "0" | "off" => Some(false),
        _ => None,
    }
}

fn sn(b: bool) -> &'static str {
    if b {
        "sim"
    } else {
        "nao"
    }
}

impl Config {
    /// Lê o texto. Chave desconhecida ou valor inválido vira aviso e o
    /// padrão é mantido: config quebrada nunca desliga a proteção.
    pub fn parse(text: &str) -> (Config, Vec<String>) {
        let mut c = Config::default();
        let mut warn = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let Some((k, v)) = l.split_once('=') else {
                warn.push(format!("linha {}: falta '='", i + 1));
                continue;
            };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            let mut bad = || warn.push(format!("linha {}: valor inválido para '{k}'", i + 1));
            macro_rules! flag {
                ($f:ident) => {
                    match yes(v) {
                        Some(b) => c.$f = b,
                        None => bad(),
                    }
                };
            }
            macro_rules! num {
                ($f:ident, $min:expr, $max:expr) => {
                    match v.parse::<u32>() {
                        Ok(n) if ($min..=$max).contains(&n) => c.$f = n,
                        _ => bad(),
                    }
                };
            }
            match k.as_str() {
                "modo" => match Mode::parse(v) {
                    Some(m) => c.mode = m,
                    None => bad(),
                },
                "isolamento" => flag!(isolate),
                "avisar_bloqueios" => flag!(notify_blocked),
                "vigiar" => {
                    if !v.is_empty() && !c.watch_dirs.iter().any(|d| d.eq_ignore_ascii_case(v)) {
                        c.watch_dirs.push(v.to_string());
                    }
                }
                "furtivo" => flag!(stealth),
                "monitorar_processos" => flag!(monitor_processes),
                "avisar_camera" => flag!(monitor_camera),
                "proteger" => {
                    if !v.is_empty() && !c.protect_dirs.iter().any(|d| d.eq_ignore_ascii_case(v)) {
                        c.protect_dirs.push(v.to_string());
                    }
                }
                "camera_confiavel" => {
                    if !v.is_empty() && !c.camera_trusted.iter().any(|d| d.eq_ignore_ascii_case(v)) {
                        c.camera_trusted.push(v.to_string());
                    }
                }
                "quarentena_automatica" => flag!(auto_quarantine),
                "desativar_driver_suspeito" => flag!(disable_suspicious_driver),
                "isolamento_automatico" => flag!(auto_isolate),
                "ban" => flag!(ban_enabled),
                "ban_limite" => num!(ban_threshold, 2, 1000),
                "ban_janela_min" => num!(ban_window_min, 1, 1440),
                "ban_duracao_min" => num!(ban_minutes, 1, 525_600),
                "ban_nunca" => match Cidr::parse(v) {
                    Some(n) => c.ban_allow.push(n),
                    None => bad(),
                },
                _ => warn.push(format!("linha {}: chave desconhecida '{k}'", i + 1)),
            }
        }
        (c, warn)
    }

    pub fn to_text(&self) -> String {
        let mut s = String::from("# MortalBow - configuracao\n");
        s.push_str(&format!("# modo: livre (tudo sai, menos o bloqueado) ou restrito (nada sai, menos o permitido)\nmodo = {}\n", self.mode.label()));
        s.push_str(&format!("isolamento = {}\navisar_bloqueios = {}\n", sn(self.isolate), sn(self.notify_blocked)));
        s.push_str("# pastas vigiadas: uma linha 'vigiar = <pasta>' para cada\n");
        for d in &self.watch_dirs {
            s.push_str(&format!("vigiar = {d}\n"));
        }
        s.push_str(&format!(
            "quarentena_automatica = {}\ndesativar_driver_suspeito = {}\nisolamento_automatico = {}\n",
            sn(self.auto_quarantine),
            sn(self.disable_suspicious_driver),
            sn(self.auto_isolate)
        ));
        s.push_str(&format!(
            "# banir IP apos N logons falhos dentro da janela\nban = {}\nban_limite = {}\nban_janela_min = {}\nban_duracao_min = {}\n",
            sn(self.ban_enabled),
            self.ban_threshold,
            self.ban_window_min,
            self.ban_minutes
        ));
        for n in &self.ban_allow {
            s.push_str(&format!("ban_nunca = {n}\n"));
        }
        s.push_str(&format!("# furtivo: recusa toda conexao de entrada\nfurtivo = {}\nmonitorar_processos = {}\navisar_camera = {}\n", sn(self.stealth), sn(self.monitor_processes), sn(self.monitor_camera)));
        s.push_str("# pastas protegidas contra ransomware: 'proteger = <pasta>'\n");
        for d in &self.protect_dirs {
            s.push_str(&format!("proteger = {d}\n"));
        }
        for d in &self.camera_trusted {
            s.push_str(&format!("camera_confiavel = {d}\n"));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padrao_ida_e_volta() {
        let d = Config::default();
        let (c, w) = Config::parse(&d.to_text());
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c, d);
    }

    #[test]
    fn le_valores() {
        let (c, w) = Config::parse("modo = restrito\nisolamento=sim\nvigiar = C:\\Users\\x\\Downloads\nvigiar = c:\\users\\x\\downloads\nvigiar = D:\\baixados\nban_limite = 3\nban_nunca = 192.168.0.0/16\nquarentena_automatica = SIM\n");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.mode, Mode::Restrito);
        assert!(c.isolate && c.auto_quarantine);
        assert_eq!(c.watch_dirs.len(), 2);
        assert_eq!(c.ban_threshold, 3);
        assert_eq!(c.ban_allow.len(), 1);
        let (c2, w2) = Config::parse("furtivo = sim\nproteger = C:\\Docs\nproteger = c:\\docs\ncamera_confiavel = Zoom.exe\nmonitorar_processos = nao\n");
        assert!(w2.is_empty());
        assert!(c2.stealth && !c2.monitor_processes && c2.protect_dirs.len() == 1 && c2.camera_trusted == vec!["Zoom.exe"]);
        assert_eq!(Config::parse(&c2.to_text()).0, c2);
        let (again, _) = Config::parse(&c.to_text());
        assert_eq!(again, c);
    }

    #[test]
    fn valor_ruim_mantem_padrao_e_avisa() {
        let (c, w) = Config::parse("modo = aberto\nban_limite = 0\nban_limite = abc\nxyz = 1\nsem igual\nisolamento = talvez\n");
        assert_eq!(c, Config::default());
        assert_eq!(w.len(), 6);
    }
}
