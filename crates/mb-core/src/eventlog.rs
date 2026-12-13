//! Registro de eventos do MortalBow: um JSON por linha (`eventos.jsonl`).

use crate::report::{json_str, Level};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub time: u64,
    pub level: Level,
    pub code: String,
    pub title: String,
    pub detail: String,
}

impl Entry {
    pub fn to_line(&self) -> String {
        format!(
            "{{\"t\":{},\"nivel\":{},\"codigo\":{},\"titulo\":{},\"detalhe\":{}}}",
            self.time,
            json_str(self.level.label()),
            json_str(&self.code),
            json_str(&self.title),
            json_str(&self.detail)
        )
    }

    pub fn parse(line: &str) -> Option<Entry> {
        let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        Some(Entry { time: v.get("t")?.as_u64()?, level: Level::parse(&s("nivel"))?, code: s("codigo"), title: s("titulo"), detail: s("detalhe") })
    }
}

/// Últimas `n` entradas válidas de um texto de log.
pub fn tail(text: &str, n: usize) -> Vec<Entry> {
    let mut v: Vec<Entry> = text.lines().rev().filter_map(Entry::parse).take(n).collect();
    v.reverse();
    v
}

/// Data/hora UTC legível a partir de segundos Unix (sem dependência externa).
pub fn fmt_time(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let (h, m) = ((t % 86_400) / 3600, (t % 3600) / 60);
    // Algoritmo civil de Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if mo <= 2 { 1 } else { 0 };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_e_volta_com_texto_hostil() {
        let e = Entry { time: 1_796_000_000, level: Level::High, code: "fw.bloqueado".into(), title: "aspas \" e \\ barra".into(), detail: "linha1\nlinha2\t{\"x\":1}".into() };
        let line = e.to_line();
        assert!(!line.contains('\n'));
        assert_eq!(Entry::parse(&line), Some(e));
    }

    #[test]
    fn cauda_ignora_linhas_ruins() {
        let mk = |t: u64| Entry { time: t, level: Level::Info, code: "c".into(), title: "t".into(), detail: String::new() }.to_line();
        let txt = format!("{}\nlixo\n{}\n{{\"t\":\"x\"}}\n{}\n", mk(1), mk(2), mk(3));
        let v = tail(&txt, 2);
        assert_eq!(v.iter().map(|e| e.time).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(tail(&txt, 10).len(), 3);
    }

    #[test]
    fn data_legivel() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_time(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(fmt_time(1_797_033_600 + 3600 * 13 + 60 * 5), "2026-12-12 13:05 UTC");
    }
}
