//! Achados e níveis de gravidade.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Low => "BAIXO",
            Level::Medium => "MEDIO",
            Level::High => "ALTO",
            Level::Critical => "CRITICO",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Level::Info),
            "low" | "baixo" => Some(Level::Low),
            "medium" | "medio" | "médio" => Some(Level::Medium),
            "high" | "alto" => Some(Level::High),
            "critical" | "critico" | "crítico" => Some(Level::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    /// Código estável, para filtros e testes (ex.: "driver.hash").
    pub code: &'static str,
    pub title: String,
    pub detail: String,
    /// O que fazer. Vazio quando não há ação.
    pub fix: String,
}

impl Finding {
    pub fn new(level: Level, code: &'static str, title: impl Into<String>) -> Self {
        Finding { level, code, title: title.into(), detail: String::new(), fix: String::new() }
    }
    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }
    pub fn fix(mut self, f: impl Into<String>) -> Self {
        self.fix = f.into();
        self
    }
}

/// Escapa uma string para JSON (sem dependência externa).
pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

impl Finding {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"nivel\":{},\"codigo\":{},\"titulo\":{},\"detalhe\":{},\"correcao\":{}}}",
            json_str(self.level.label()),
            json_str(self.code),
            json_str(&self.title),
            json_str(&self.detail),
            json_str(&self.fix)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn niveis_ordenam() {
        assert!(Level::Critical > Level::High && Level::High > Level::Medium);
        assert_eq!(Level::parse("HIGH"), Some(Level::High));
        assert_eq!(Level::parse("x"), None);
    }

    #[test]
    fn json_escapa() {
        assert_eq!(json_str("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
    }
}
