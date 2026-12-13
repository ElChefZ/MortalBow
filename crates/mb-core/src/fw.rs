//! Firewall: modelo de regras e plano de filtros (lógica pura).
//!
//! `plan()` transforma modo + regras + zonas + banimentos na lista exata de
//! filtros que deve existir no Windows. A camada Windows só aplica a
//! diferença. Cada filtro tem uma chave estável derivada do conteúdo, então
//! aplicar duas vezes o mesmo plano não muda nada.
//!
//! Pesos (maior decide primeiro): loopback 15 · isolamento 14 · permitir IP 13
//! · bloquear app/IP 12 · zonas e banidos 11 · permitir app 8 · bloqueio
//! padrão 1. Ou seja: lista de bloqueio vence app permitido; só "permitir ip"
//! explícito fura uma zona.

use crate::hash::sha256_bytes;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cidr {
    V4 { addr: u32, prefix: u8 },
    V6 { addr: [u8; 16], prefix: u8 },
}

impl Cidr {
    /// Aceita `1.2.3.4`, `1.2.3.0/24`, `2001:db8::1`, `2001:db8::/32`.
    pub fn parse(s: &str) -> Option<Cidr> {
        let s = s.trim();
        let (ip, pfx) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b.parse::<u8>().ok()?)),
            None => (s, None),
        };
        if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
            let prefix = pfx.unwrap_or(32);
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            return Some(Cidr::V4 { addr: u32::from(v4) & mask, prefix });
        }
        let v6 = ip.parse::<std::net::Ipv6Addr>().ok()?;
        let prefix = pfx.unwrap_or(128);
        if prefix > 128 {
            return None;
        }
        let mut addr = v6.octets();
        for (i, b) in addr.iter_mut().enumerate() {
            let bit = (i as u32) * 8;
            let keep = (prefix as u32).saturating_sub(bit).min(8);
            *b &= if keep == 0 { 0 } else { 0xffu8 << (8 - keep) };
        }
        Some(Cidr::V6 { addr, prefix })
    }

    pub fn is_v6(&self) -> bool {
        matches!(self, Cidr::V6 { .. })
    }

    /// Máscara IPv4 em ordem de host.
    pub fn v4_mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix.min(32))
        }
    }

    pub fn contains(&self, other: &Cidr) -> bool {
        match (self, other) {
            (Cidr::V4 { addr, prefix }, Cidr::V4 { addr: o, prefix: op }) => op >= prefix && (o & Cidr::v4_mask(*prefix)) == *addr,
            (Cidr::V6 { addr, prefix }, Cidr::V6 { addr: o, prefix: op }) => {
                if op < prefix {
                    return false;
                }
                let full = (*prefix / 8) as usize;
                if addr[..full] != o[..full] {
                    return false;
                }
                let rem = prefix % 8;
                rem == 0 || (addr[full] ^ o[full]) & (0xffu8 << (8 - rem)) == 0
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cidr::V4 { addr, prefix } => write!(f, "{}/{}", std::net::Ipv4Addr::from(*addr), prefix),
            Cidr::V6 { addr, prefix } => write!(f, "{}/{}", std::net::Ipv6Addr::from(*addr), prefix),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Caminho completo do executável.
    App(String),
    Ip(Cidr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub action: Action,
    pub target: Target,
}

impl Rule {
    /// `permitir app C:\x\y.exe` · `bloquear ip 1.2.3.0/24`
    pub fn parse(line: &str) -> Option<Rule> {
        let line = line.trim();
        let (a, rest) = line.split_once(char::is_whitespace)?;
        let (kind, value) = rest.trim().split_once(char::is_whitespace)?;
        let action = match a.to_ascii_lowercase().as_str() {
            "permitir" => Action::Allow,
            "bloquear" => Action::Block,
            _ => return None,
        };
        let value = value.trim();
        let target = match kind.to_ascii_lowercase().as_str() {
            "app" => {
                // Caminho absoluto, sem caracteres de controle.
                let ok = value.len() >= 4 && value.as_bytes()[1] == b':' && (value.as_bytes()[2] == b'\\' || value.as_bytes()[2] == b'/') && !value.chars().any(|c| c.is_control());
                if !ok {
                    return None;
                }
                Target::App(value.replace('/', "\\"))
            }
            "ip" => Target::Ip(Cidr::parse(value)?),
            _ => return None,
        };
        Some(Rule { action, target })
    }

    pub fn to_line(&self) -> String {
        let a = if self.action == Action::Allow { "permitir" } else { "bloquear" };
        match &self.target {
            Target::App(p) => format!("{a} app {p}"),
            Target::Ip(c) => format!("{a} ip {c}"),
        }
    }

    /// Mesmo alvo (para substituir regra em vez de duplicar).
    pub fn same_target(&self, o: &Rule) -> bool {
        match (&self.target, &o.target) {
            (Target::App(a), Target::App(b)) => a.eq_ignore_ascii_case(b),
            (Target::Ip(a), Target::Ip(b)) => a == b,
            _ => false,
        }
    }
}

/// Lê o arquivo de regras. Devolve as regras e os números das linhas inválidas.
pub fn parse_rules(text: &str) -> (Vec<Rule>, Vec<usize>) {
    let mut rules: Vec<Rule> = Vec::new();
    let mut bad = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match Rule::parse(l) {
            Some(r) => {
                // Última regra para o mesmo alvo vence.
                rules.retain(|x| !x.same_target(&r));
                rules.push(r);
            }
            None => bad.push(i + 1),
        }
    }
    (rules, bad)
}

pub fn rules_to_text(rules: &[Rule]) -> String {
    let mut s = String::from("# MortalBow - regras do firewall\n# permitir|bloquear app <caminho>   ou   permitir|bloquear ip <endereco[/prefixo]>\n");
    for r in rules {
        s.push_str(&r.to_line());
        s.push('\n');
    }
    s
}

/// Lê uma zona (lista de IPs/redes, um por linha). Texto depois do primeiro
/// espaço e comentários `#` são ignorados. Devolve as redes e quantas linhas
/// não eram endereço.
pub fn parse_zone(text: &str) -> (Vec<Cidr>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for raw in text.lines() {
        let l = raw.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        match Cidr::parse(l.split_whitespace().next().unwrap_or("")) {
            Some(c) => out.push(c),
            None => bad += 1,
        }
    }
    (out, bad)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Tudo sai, menos o que está bloqueado.
    Livre,
    /// Nada sai, menos o que está permitido.
    Restrito,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "livre" => Some(Mode::Livre),
            "restrito" => Some(Mode::Restrito),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Mode::Livre => "livre",
            Mode::Restrito => "restrito",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    OutV4,
    OutV6,
    InV4,
    InV6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    All,
    Loopback,
    /// Caminho do executável, ou o literal `System` (tráfego do kernel).
    App(String),
    Remote(Cidr),
    /// Várias redes da mesma família num filtro só (o Windows trata como "ou").
    RemoteSet(Vec<Cidr>),
    /// Protocolo IP (6 TCP, 17 UDP, 1 ICMP) e, opcionalmente, porta local.
    Proto { proto: u8, local_port: Option<u16> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    /// Identificador estável (vira o GUID do filtro).
    pub key: [u8; 16],
    pub name: String,
    pub action: Action,
    pub layer: Layer,
    pub cond: Cond,
    /// 0..=15.
    pub weight: u8,
}

pub struct PlanInput<'a> {
    pub mode: Mode,
    pub isolate: bool,
    /// Modo furtivo: recusa toda conexão de entrada (e ping).
    pub stealth: bool,
    pub rules: &'a [Rule],
    /// (nome, redes)
    pub zones: &'a [(String, Vec<Cidr>)],
    pub bans: &'a [Cidr],
    /// Ex.: `C:\Windows`.
    pub system_root: &'a str,
}

/// Teto de endereços vindos de zonas.
pub const MAX_ZONE_ADDRS: usize = 100_000;
/// Endereços por filtro de zona.
pub const ZONE_CHUNK: usize = 200;

fn spec(name: String, action: Action, layer: Layer, cond: Cond, weight: u8) -> FilterSpec {
    let c = match &cond {
        Cond::All => "all".to_string(),
        Cond::Loopback => "loopback".to_string(),
        Cond::App(p) => format!("app:{}", p.to_lowercase()),
        Cond::Remote(c) => format!("ip:{c}"),
        Cond::RemoteSet(v) => format!("set:{}", v.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",")),
        Cond::Proto { proto, local_port } => format!("proto:{proto}:{local_port:?}"),
    };
    let id = format!("mb1|{layer:?}|{action:?}|{weight}|{c}");
    let mut key = [0u8; 16];
    key.copy_from_slice(&sha256_bytes(id.as_bytes())[..16]);
    FilterSpec { key, name, action, layer, cond, weight }
}

const OUT: [Layer; 2] = [Layer::OutV4, Layer::OutV6];
const ALL_LAYERS: [Layer; 4] = [Layer::OutV4, Layer::OutV6, Layer::InV4, Layer::InV6];

fn push_remote(out: &mut Vec<FilterSpec>, name: &str, action: Action, c: Cidr, weight: u8, inbound: bool) {
    let (o, i) = if c.is_v6() { (Layer::OutV6, Layer::InV6) } else { (Layer::OutV4, Layer::InV4) };
    out.push(spec(name.to_string(), action, o, Cond::Remote(c), weight));
    if inbound {
        out.push(spec(name.to_string(), action, i, Cond::Remote(c), weight));
    }
}

/// Lista de filtros que deve existir. Sem duplicatas; ordem determinística.
pub fn plan(inp: &PlanInput) -> Vec<FilterSpec> {
    let mut out: Vec<FilterSpec> = Vec::new();

    let restricting = inp.isolate || inp.mode == Mode::Restrito;
    if restricting {
        // Sem isto, programas que conversam consigo mesmos param de funcionar.
        for l in if inp.isolate { &ALL_LAYERS[..] } else { &OUT[..] } {
            out.push(spec("MortalBow: permitir loopback".into(), Action::Allow, *l, Cond::Loopback, 15));
        }
    }
    if inp.isolate {
        for l in ALL_LAYERS {
            out.push(spec("MortalBow: ISOLAMENTO".into(), Action::Block, l, Cond::All, 14));
        }
    }

    for r in inp.rules {
        match (&r.target, r.action) {
            (Target::Ip(c), Action::Allow) => push_remote(&mut out, "MortalBow: permitir IP", Action::Allow, *c, 13, true),
            (Target::Ip(c), Action::Block) => push_remote(&mut out, "MortalBow: bloquear IP", Action::Block, *c, 12, true),
            (Target::App(p), Action::Block) => {
                for l in OUT {
                    out.push(spec(format!("MortalBow: bloquear {p}"), Action::Block, l, Cond::App(p.clone()), 12));
                }
            }
            (Target::App(p), Action::Allow) => {
                // Em modo livre tudo já sai; filtro de permissão seria ruído.
                if inp.mode == Mode::Restrito {
                    for l in OUT {
                        out.push(spec(format!("MortalBow: permitir {p}"), Action::Allow, l, Cond::App(p.clone()), 8));
                    }
                }
            }
        }
    }

    for c in inp.bans {
        push_remote(&mut out, "MortalBow: IP banido", Action::Block, *c, 11, true);
    }
    // Zonas: endereços agrupados (até ZONE_CHUNK por filtro), sem repetição.
    let mut budget = MAX_ZONE_ADDRS;
    let mut seen_net = std::collections::HashSet::new();
    for (name, nets) in inp.zones {
        let take: Vec<Cidr> = nets.iter().filter(|c| seen_net.insert(**c)).take(budget).copied().collect();
        budget -= take.len();
        // Saída e entrada: lista de IP ruim serve nos dois sentidos.
        for (v6, layers) in [(false, [Layer::OutV4, Layer::InV4]), (true, [Layer::OutV6, Layer::InV6])] {
            let fam: Vec<Cidr> = take.iter().filter(|c| c.is_v6() == v6).copied().collect();
            for chunk in fam.chunks(ZONE_CHUNK) {
                for layer in layers {
                    out.push(spec(format!("MortalBow: zona {name}"), Action::Block, layer, Cond::RemoteSet(chunk.to_vec()), 11));
                }
            }
        }
    }

    if inp.stealth && !inp.isolate {
        for l in [Layer::InV4, Layer::InV6] {
            out.push(spec("MortalBow: permitir loopback".into(), Action::Allow, l, Cond::Loopback, 15));
        }
        // Sem estas duas exceções o PC não recebe endereço da rede (DHCP).
        out.push(spec("MortalBow: furtivo permite DHCP".into(), Action::Allow, Layer::InV4, Cond::Proto { proto: 17, local_port: Some(68) }, 10));
        out.push(spec("MortalBow: furtivo permite DHCPv6".into(), Action::Allow, Layer::InV6, Cond::Proto { proto: 17, local_port: Some(546) }, 10));
        for (l, protos) in [(Layer::InV4, &[6u8, 17, 1][..]), (Layer::InV6, &[6u8, 17][..])] {
            for p in protos {
                out.push(spec("MortalBow: furtivo".into(), Action::Block, l, Cond::Proto { proto: *p, local_port: None }, 9));
            }
        }
    }

    if inp.mode == Mode::Restrito {
        let root = inp.system_root.trim_end_matches('\\');
        // Sem estes, DNS, DHCP, Windows Update e a validação de certificados
        // e logins (lsass) param.
        for app in [format!("{root}\\System32\\svchost.exe"), format!("{root}\\System32\\lsass.exe"), "System".to_string()] {
            for l in OUT {
                out.push(spec(format!("MortalBow: sistema {app}"), Action::Allow, l, Cond::App(app.clone()), 8));
            }
        }
        for l in OUT {
            out.push(spec("MortalBow: bloqueio padrão".into(), Action::Block, l, Cond::All, 1));
        }
    }

    let mut seen = std::collections::HashSet::new();
    out.retain(|f| seen.insert(f.key));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Cidr {
        Cidr::parse(s).unwrap()
    }

    #[test]
    fn cidr_le_e_normaliza() {
        assert_eq!(c("1.2.3.4").to_string(), "1.2.3.4/32");
        assert_eq!(c("10.1.2.3/8").to_string(), "10.0.0.0/8");
        assert_eq!(c("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(c("2001:db8::1").to_string(), "2001:db8::1/128");
        assert_eq!(c("2001:db8:ffff::/33").to_string(), "2001:db8:8000::/33");
        for bad in ["", "1.2.3", "1.2.3.4/33", "::1/129", "abc", "1.2.3.4/x", "1.2.3.4/-1"] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn cidr_contem() {
        assert!(c("10.0.0.0/8").contains(&c("10.9.9.9")));
        assert!(!c("10.0.0.0/8").contains(&c("11.0.0.1")));
        assert!(!c("10.0.0.0/24").contains(&c("10.0.0.0/8")));
        assert!(c("fe80::/10").contains(&c("fe80::1")));
        assert!(!c("fe80::/10").contains(&c("fec0::1")));
        assert!(!c("10.0.0.0/8").contains(&c("::1")));
    }

    #[test]
    fn regras_ida_e_volta_e_linhas_ruins() {
        let txt = "# x\npermitir app C:\\Program Files\\A B\\a.exe\nbloquear ip 1.2.3.0/24\nlixo\npermitir app relativo.exe\nBLOQUEAR APP c:/x/y.exe\n";
        let (rules, bad) = parse_rules(txt);
        assert_eq!(bad, vec![4, 5]);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].to_line(), "permitir app C:\\Program Files\\A B\\a.exe");
        assert_eq!(rules[2].to_line(), "bloquear app c:\\x\\y.exe");
        let (again, bad) = parse_rules(&rules_to_text(&rules));
        assert!(bad.is_empty());
        assert_eq!(again, rules);
    }

    #[test]
    fn ultima_regra_do_mesmo_alvo_vence() {
        let (rules, _) = parse_rules("permitir app C:\\a.exe\nbloquear app c:\\A.EXE\n");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, Action::Block);
    }

    #[test]
    fn zona_ignora_comentario_e_texto() {
        let (z, bad) = parse_zone("# titulo\n1.2.3.4\n5.6.7.0/24 # nota\n0.0.0.0 dominio.com\nnao-e-ip\n");
        assert_eq!(z.len(), 3);
        assert_eq!(bad, 1);
    }

    fn input<'a>(mode: Mode, isolate: bool, rules: &'a [Rule], zones: &'a [(String, Vec<Cidr>)], bans: &'a [Cidr]) -> PlanInput<'a> {
        PlanInput { mode, isolate, stealth: false, rules, zones, bans, system_root: "C:\\Windows" }
    }

    #[test]
    fn modo_livre_sem_regras_nao_cria_filtro() {
        assert!(plan(&input(Mode::Livre, false, &[], &[], &[])).is_empty());
    }

    #[test]
    fn modo_livre_so_bloqueios() {
        let (rules, _) = parse_rules("permitir app C:\\ok.exe\nbloquear app C:\\ruim.exe\nbloquear ip 9.9.9.9\n");
        let p = plan(&input(Mode::Livre, false, &rules, &[], &[]));
        assert!(p.iter().all(|f| f.action == Action::Block));
        // app: saída v4+v6; ip v4: saída+entrada
        assert_eq!(p.len(), 4);
    }

    #[test]
    fn modo_restrito_tem_padrao_sistema_e_loopback() {
        let (rules, _) = parse_rules("permitir app C:\\ok.exe\n");
        let p = plan(&input(Mode::Restrito, false, &rules, &[], &[]));
        let has = |cond: &Cond, a: Action, w: u8| p.iter().any(|f| &f.cond == cond && f.action == a && f.weight == w);
        assert!(has(&Cond::All, Action::Block, 1));
        assert!(has(&Cond::Loopback, Action::Allow, 15));
        assert!(has(&Cond::App("C:\\ok.exe".into()), Action::Allow, 8));
        assert!(has(&Cond::App("C:\\Windows\\System32\\svchost.exe".into()), Action::Allow, 8));
        assert!(has(&Cond::App("System".into()), Action::Allow, 8));
        assert!(has(&Cond::App("C:\\Windows\\System32\\lsass.exe".into()), Action::Allow, 8));
        // Nada de entrada em modo restrito: isso é do Firewall do Windows.
        assert!(p.iter().all(|f| matches!(f.layer, Layer::OutV4 | Layer::OutV6)));
    }

    #[test]
    fn isolamento_bloqueia_tudo_menos_loopback() {
        let p = plan(&input(Mode::Livre, true, &[], &[], &[]));
        assert_eq!(p.iter().filter(|f| f.cond == Cond::All && f.action == Action::Block && f.weight == 14).count(), 4);
        assert_eq!(p.iter().filter(|f| f.cond == Cond::Loopback && f.weight == 15).count(), 4);
    }

    fn zona_de(p: &[FilterSpec], ip: &str) -> Option<FilterSpec> {
        p.iter().find(|f| matches!(&f.cond, Cond::RemoteSet(v) if v.contains(&c(ip)))).cloned()
    }

    #[test]
    fn pesos_lista_de_bloqueio_vence_app_permitido() {
        let (rules, _) = parse_rules("permitir app C:\\ok.exe\npermitir ip 8.8.8.8\n");
        let zones = vec![("z".to_string(), vec![c("8.8.8.8"), c("1.1.1.1"), c("2001:db8::1")])];
        let bans = [c("7.7.7.7")];
        let p = plan(&input(Mode::Restrito, false, &rules, &zones, &bans));
        let w = |cond: Cond, a: Action| p.iter().find(|f| f.cond == cond && f.action == a).unwrap().weight;
        let zona = zona_de(&p, "1.1.1.1").unwrap();
        assert_eq!((zona.action, zona.layer), (Action::Block, Layer::OutV4));
        assert!(zona.weight > w(Cond::App("C:\\ok.exe".into()), Action::Allow));
        assert!(w(Cond::Remote(c("8.8.8.8")), Action::Allow) > zona.weight);
        // IPv6 da zona vai em filtro próprio, na camada IPv6.
        assert_eq!(zona_de(&p, "2001:db8::1").unwrap().layer, Layer::OutV6);
        // Banidos e zonas bloqueiam entrada e saída.
        assert!(p.iter().any(|f| f.cond == Cond::Remote(c("7.7.7.7")) && f.layer == Layer::InV4));
        assert!(p.iter().any(|f| matches!(f.cond, Cond::RemoteSet(_)) && f.layer == Layer::InV4));
    }

    #[test]
    fn chaves_estaveis_e_unicas() {
        let (rules, _) = parse_rules("bloquear ip 9.9.9.9\nbloquear app C:\\x.exe\n");
        let zones = vec![("a".to_string(), vec![c("9.9.9.9")]), ("b".to_string(), vec![c("9.9.9.9")])];
        let a = plan(&input(Mode::Restrito, false, &rules, &zones, &[]));
        let b = plan(&input(Mode::Restrito, false, &rules, &zones, &[]));
        assert_eq!(a, b);
        let keys: std::collections::HashSet<_> = a.iter().map(|f| f.key).collect();
        assert_eq!(keys.len(), a.len());
        // Mesma rede em duas zonas: aparece uma vez só.
        let total: usize = a.iter().map(|f| if let Cond::RemoteSet(v) = &f.cond { v.iter().filter(|x| **x == c("9.9.9.9")).count() } else { 0 }).sum();
        assert_eq!(total, 2); // uma vez na saída, uma na entrada
    }

    #[test]
    fn zona_grande_vira_poucos_filtros_e_tem_teto() {
        let nets: Vec<Cidr> = (0..MAX_ZONE_ADDRS as u32 + 500).map(|i| Cidr::V4 { addr: 0x0b00_0000 + i, prefix: 32 }).collect();
        let zones = vec![("grande".to_string(), nets)];
        let p = plan(&input(Mode::Livre, false, &[], &zones, &[]));
        assert_eq!(p.len(), 2 * MAX_ZONE_ADDRS / ZONE_CHUNK);
        let addrs: usize = p.iter().map(|f| if let Cond::RemoteSet(v) = &f.cond { v.len() } else { 0 }).sum();
        assert_eq!(addrs, 2 * MAX_ZONE_ADDRS);
        // 1.000 endereços = 10 filtros (5 de saída, 5 de entrada), não 2.000.
        let mil = vec![("mil".to_string(), (0..1000u32).map(|i| Cidr::V4 { addr: 0x0c00_0000 + i, prefix: 32 }).collect::<Vec<_>>())];
        assert_eq!(plan(&input(Mode::Livre, false, &[], &mil, &[])).len(), 10);
    }

    #[test]
    fn modo_furtivo_bloqueia_entrada_mas_deixa_dhcp_e_loopback() {
        let mut i = input(Mode::Livre, false, &[], &[], &[]);
        i.stealth = true;
        let p = plan(&i);
        assert!(p.iter().all(|f| matches!(f.layer, Layer::InV4 | Layer::InV6)));
        let bloq = |l: Layer, proto: u8| p.iter().any(|f| f.layer == l && f.action == Action::Block && f.cond == Cond::Proto { proto, local_port: None });
        assert!(bloq(Layer::InV4, 6) && bloq(Layer::InV4, 17) && bloq(Layer::InV4, 1) && bloq(Layer::InV6, 6) && bloq(Layer::InV6, 17));
        // ICMPv6 não é bloqueado: sem ele o IPv6 para de funcionar.
        assert!(!p.iter().any(|f| f.layer == Layer::InV6 && f.cond == Cond::Proto { proto: 58, local_port: None }));
        let dhcp = p.iter().find(|f| f.cond == Cond::Proto { proto: 17, local_port: Some(68) }).unwrap();
        let udp = p.iter().find(|f| f.layer == Layer::InV4 && f.cond == Cond::Proto { proto: 17, local_port: None }).unwrap();
        assert!(dhcp.action == Action::Allow && dhcp.weight > udp.weight);
        assert!(p.iter().any(|f| f.cond == Cond::Loopback && f.layer == Layer::InV4 && f.weight == 15));
    }
}
