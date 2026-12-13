//! Anti força-bruta: conta logons falhos por IP e decide banimentos.
//! Ideia do IPBan/fail2ban; lógica pura, o relógio vem de fora (segundos Unix).

use crate::fw::Cidr;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct BanPolicy {
    pub threshold: u32,
    pub window_secs: u64,
    pub base_secs: u64,
    pub allow: Vec<Cidr>,
}

const MAX_BAN_SECS: u64 = 30 * 24 * 3600;
/// Teto de IPs acompanhados (um ataque distribuído não pode esgotar a memória).
const MAX_TRACKED: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanEntry {
    pub until: u64,
    /// Quantas vezes este IP já foi banido (dobra a duração a cada vez).
    pub count: u32,
}

#[derive(Debug, Default)]
pub struct BanTracker {
    fails: HashMap<IpAddr, Vec<u64>>,
    bans: HashMap<IpAddr, BanEntry>,
}

/// `::ffff:1.2.3.4` vira `1.2.3.4`. `-` e vazio viram `None`.
pub fn parse_event_ip(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.trim().parse().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    })
}

pub fn ip_to_cidr(ip: IpAddr) -> Cidr {
    match ip {
        IpAddr::V4(a) => Cidr::V4 { addr: u32::from(a), prefix: 32 },
        IpAddr::V6(a) => Cidr::V6 { addr: a.octets(), prefix: 128 },
    }
}

fn exempt(ip: IpAddr, policy: &BanPolicy) -> bool {
    ip.is_loopback() || ip.is_unspecified() || policy.allow.iter().any(|n| n.contains(&ip_to_cidr(ip)))
}

impl BanTracker {
    /// Registra uma falha. Devolve `Some(até_quando)` se este evento causou
    /// um banimento novo.
    pub fn record_failure(&mut self, ip: IpAddr, now: u64, policy: &BanPolicy) -> Option<u64> {
        if exempt(ip, policy) {
            return None;
        }
        if let Some(b) = self.bans.get(&ip) {
            if b.until > now {
                return None; // já banido
            }
        }
        if self.fails.len() >= MAX_TRACKED && !self.fails.contains_key(&ip) {
            // Descarta quem não falha há mais tempo.
            let cutoff = now.saturating_sub(policy.window_secs);
            self.fails.retain(|_, v| v.last().map(|t| *t >= cutoff).unwrap_or(false));
            if self.fails.len() >= MAX_TRACKED {
                self.fails.clear();
            }
        }
        let v = self.fails.entry(ip).or_default();
        v.push(now);
        let cutoff = now.saturating_sub(policy.window_secs);
        v.retain(|t| *t >= cutoff);
        if (v.len() as u32) < policy.threshold {
            return None;
        }
        self.fails.remove(&ip);
        let count = self.bans.get(&ip).map(|b| b.count).unwrap_or(0) + 1;
        let secs = policy.base_secs.saturating_mul(1u64 << (count - 1).min(20)).min(MAX_BAN_SECS);
        let until = now.saturating_add(secs);
        self.bans.insert(ip, BanEntry { until, count });
        Some(until)
    }

    /// IPs cujo banimento está valendo.
    pub fn active(&self, now: u64) -> Vec<(IpAddr, BanEntry)> {
        let mut v: Vec<_> = self.bans.iter().filter(|(_, b)| b.until > now).map(|(i, b)| (*i, *b)).collect();
        v.sort_by_key(|(i, _)| *i);
        v
    }

    /// Quantos banimentos venceram desde `prev` (para saber se o firewall
    /// precisa ser reaplicado).
    pub fn expired_between(&self, prev: u64, now: u64) -> usize {
        self.bans.values().filter(|b| b.until > prev && b.until <= now).count()
    }

    pub fn unban(&mut self, ip: IpAddr) -> bool {
        self.fails.remove(&ip);
        self.bans.remove(&ip).is_some()
    }

    /// `ip até contagem`, uma linha por banimento (inclui vencidos, para a
    /// duração continuar dobrando em reincidência).
    pub fn to_text(&self) -> String {
        let mut v: Vec<_> = self.bans.iter().collect();
        v.sort_by_key(|(i, _)| **i);
        v.iter().map(|(i, b)| format!("{i} {} {}\n", b.until, b.count)).collect()
    }

    pub fn from_text(text: &str) -> BanTracker {
        let mut t = BanTracker::default();
        for l in text.lines() {
            let mut it = l.split_whitespace();
            if let (Some(ip), Some(until), Some(count)) = (it.next().and_then(|s| s.parse().ok()), it.next().and_then(|s| s.parse().ok()), it.next().and_then(|s| s.parse().ok())) {
                t.bans.insert(ip, BanEntry { until, count });
            }
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol() -> BanPolicy {
        BanPolicy { threshold: 3, window_secs: 600, base_secs: 3600, allow: vec![Cidr::parse("192.168.0.0/16").unwrap()] }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bane_no_limite_dentro_da_janela() {
        let mut t = BanTracker::default();
        let a = ip("8.8.4.4");
        assert_eq!(t.record_failure(a, 100, &pol()), None);
        assert_eq!(t.record_failure(a, 200, &pol()), None);
        assert_eq!(t.record_failure(a, 300, &pol()), Some(300 + 3600));
        assert_eq!(t.active(301).len(), 1);
        // Já banido: novas falhas não geram banimento novo.
        assert_eq!(t.record_failure(a, 400, &pol()), None);
    }

    #[test]
    fn falhas_espalhadas_nao_banem() {
        let mut t = BanTracker::default();
        let a = ip("8.8.4.4");
        for now in [0, 700, 1400, 2100, 2800] {
            assert_eq!(t.record_failure(a, now, &pol()), None);
        }
    }

    #[test]
    fn reincidente_dobra_a_duracao() {
        let mut t = BanTracker::default();
        let a = ip("8.8.4.4");
        for n in 0..3 {
            t.record_failure(a, n, &pol());
        }
        let depois = 2 + 3600 + 10;
        assert!(t.active(depois).is_empty());
        t.record_failure(a, depois, &pol());
        t.record_failure(a, depois + 1, &pol());
        assert_eq!(t.record_failure(a, depois + 2, &pol()), Some(depois + 2 + 7200));
    }

    #[test]
    fn isentos_nunca_sao_banidos() {
        let mut t = BanTracker::default();
        for a in ["127.0.0.1", "::1", "192.168.1.50", "0.0.0.0"] {
            for n in 0..10 {
                assert_eq!(t.record_failure(ip(a), n, &pol()), None, "{a}");
            }
        }
    }

    #[test]
    fn expira_desbane_e_persiste() {
        let mut t = BanTracker::default();
        let a = ip("2001:db8::9");
        for n in 0..3 {
            t.record_failure(a, n, &pol());
        }
        assert_eq!(t.expired_between(0, 10), 0);
        assert_eq!(t.expired_between(10, 4000), 1);
        let again = BanTracker::from_text(&t.to_text());
        assert_eq!(again.active(10), t.active(10));
        assert!(t.unban(a));
        assert!(!t.unban(a));
        assert!(t.active(10).is_empty());
    }

    #[test]
    fn ip_do_evento() {
        assert_eq!(parse_event_ip("::ffff:1.2.3.4"), Some(ip("1.2.3.4")));
        assert_eq!(parse_event_ip(" 9.9.9.9 "), Some(ip("9.9.9.9")));
        assert_eq!(parse_event_ip("-"), None);
        assert_eq!(parse_event_ip(""), None);
    }
}
