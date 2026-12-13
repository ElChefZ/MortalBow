//! Câmera e microfone: quem usou e quando.
//!
//! O Windows registra cada uso por aplicativo. Aqui fica só a lógica:
//! comparar com o que já foi visto e decidir se vale um aviso. Avisa depois
//! que o uso começou; não bloqueia.

use crate::report::{Finding, Level};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Device {
    Camera,
    Microphone,
}

impl Device {
    pub fn label(self) -> &'static str {
        match self {
            Device::Camera => "câmera",
            Device::Microphone => "microfone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceUse {
    pub device: Device,
    /// Caminho do executável, ou nome do pacote para apps da Loja.
    pub app: String,
    pub packaged: bool,
    /// Início e fim do último uso (FILETIME). `stop == 0` = em uso agora.
    pub start: u64,
    pub stop: u64,
}

/// O registro guarda o caminho com `#` no lugar de `\`.
pub fn decode_app(key: &str) -> String {
    key.replace('#', "\\")
}

/// FILETIME (100 ns desde 1601) → segundos Unix.
pub fn filetime_to_unix(ft: u64) -> u64 {
    (ft / 10_000_000).saturating_sub(11_644_473_600)
}

#[derive(Default)]
pub struct UseTracker {
    last: HashMap<(Device, String), u64>,
    seeded: bool,
}

impl UseTracker {
    /// Recebe o estado atual; devolve avisos para usos novos. A primeira
    /// chamada só memoriza (o histórico antigo não vira alerta).
    pub fn update(&mut self, uses: &[DeviceUse], trusted: &[String]) -> Vec<Finding> {
        let mut out = Vec::new();
        for u in uses {
            let key = (u.device, u.app.to_lowercase());
            let prev = self.last.insert(key, u.start).unwrap_or(0);
            if !self.seeded || u.start <= prev {
                continue;
            }
            let app_l = u.app.to_lowercase();
            if trusted.iter().any(|t| !t.is_empty() && app_l.contains(&t.to_lowercase())) {
                continue;
            }
            let (level, title) = if u.packaged {
                (Level::Info, format!("App da Loja usou {}", u.device.label()))
            } else {
                (Level::Medium, format!("Programa usou {}", u.device.label()))
            };
            out.push(Finding::new(level, "priv.dispositivo", title).detail(u.app.clone()).fix(if u.packaged { "" } else { "Se você confia neste programa: mortalbow trust <trecho do caminho>. Se não reconhece, feche-o e investigue." }));
        }
        self.seeded = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(device: Device, app: &str, packaged: bool, start: u64) -> DeviceUse {
        DeviceUse { device, app: app.into(), packaged, start, stop: 0 }
    }

    #[test]
    fn primeira_leitura_nao_alerta_uso_novo_sim() {
        let mut t = UseTracker::default();
        let zoom = "C:\\Program Files\\Zoom\\Zoom.exe";
        assert!(t.update(&[u(Device::Camera, zoom, false, 100)], &[]).is_empty());
        assert!(t.update(&[u(Device::Camera, zoom, false, 100)], &[]).is_empty());
        let f = t.update(&[u(Device::Camera, zoom, false, 200)], &[]);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].level, f[0].detail.as_str()), (Level::Medium, zoom));
        // Programa nunca visto antes também alerta.
        let f = t.update(&[u(Device::Microphone, "C:\\Users\\v\\AppData\\x.exe", false, 300)], &[]);
        assert!(f[0].title.contains("microfone"));
    }

    #[test]
    fn confiavel_nao_alerta_e_loja_e_so_informativo() {
        let mut t = UseTracker::default();
        t.update(&[], &[]);
        let trusted = vec!["zoom.exe".to_string()];
        assert!(t.update(&[u(Device::Camera, "C:\\Program Files\\Zoom\\Zoom.exe", false, 5)], &trusted).is_empty());
        let f = t.update(&[u(Device::Camera, "Microsoft.WindowsCamera_8wekyb3d8bbwe", true, 9)], &trusted);
        assert_eq!(f[0].level, Level::Info);
    }

    #[test]
    fn conversoes() {
        assert_eq!(decode_app("C:#Program Files#Zoom#Zoom.exe"), "C:\\Program Files\\Zoom\\Zoom.exe");
        // 2026-12-12 00:00:00 UTC
        assert_eq!(filetime_to_unix((1_797_033_600 + 11_644_473_600) * 10_000_000), 1_797_033_600);
        assert_eq!(filetime_to_unix(0), 0);
    }
}
