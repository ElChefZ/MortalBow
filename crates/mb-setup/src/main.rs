//! MortalBow — instalador.
//!
//! Um único .exe que leva dentro os dois programas. Pede administrador, grava
//! os arquivos direto em Arquivos de Programas (pasta que usuário comum não
//! altera) e chama `mortalbow.exe install`, que faz o resto: serviço,
//! permissões, atalhos e a entrada em "Aplicativos instalados".
#![forbid(unsafe_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]

#[allow(dead_code)]
#[path = "../../mb-ui/src/theme.rs"]
mod theme;

#[allow(dead_code)] // fora do Windows o conteúdo não é usado
mod payload {
    include!(concat!(env!("OUT_DIR"), "/payload.rs"));
}

use eframe::egui::{self, RichText};
use std::sync::{Arc, Mutex, MutexGuard};
use theme::*;

const LOGO_256: &[u8] = include_bytes!("../../../assets/logo-256.rgba");

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Ready,
    Working,
    Done,
    Failed,
}

struct Shared {
    phase: Phase,
    log: Vec<String>,
}

fn lock(s: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(windows)]
mod win {
    use super::payload;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    pub fn program_dir() -> PathBuf {
        mb_win::shell::program_dir()
    }

    pub fn is_elevated() -> bool {
        mb_win::util::harden_dll_search();
        mb_win::util::is_elevated()
    }

    pub fn relaunch_elevated() -> Result<(), String> {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        mb_win::util::run_elevated_window(&me.display().to_string(), "--elevado")
    }

    /// Para o serviço (se existir) para liberar o executável.
    fn stop_service(say: &mut dyn FnMut(String)) -> Result<(), String> {
        use windows_service::service::{ServiceAccess, ServiceState};
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|e| format!("gerenciador de serviços: {e}"))?;
        let Ok(s) = m.open_service("MortalBow", ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) else { return Ok(()) };
        let stopped = |s: &windows_service::service::Service| s.query_status().map(|x| x.current_state == ServiceState::Stopped).unwrap_or(false);
        if stopped(&s) {
            return Ok(());
        }
        say("Parando a versão anterior...".into());
        let _ = s.stop();
        for _ in 0..150 {
            if stopped(&s) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err("a versão anterior não parou a tempo; reinicie o computador e tente de novo".into())
    }

    fn write_checked(path: &Path, data: &[u8], what: &str) -> Result<(), String> {
        std::fs::write(path, data).map_err(|e| format!("não gravei {what} ({e}). Se a janela do MortalBow estiver aberta, feche-a e tente de novo."))?;
        // Confere o que ficou no disco contra o que veio dentro do instalador.
        match std::fs::read(path) {
            Ok(back) if back == data => Ok(()),
            _ => Err(format!("{what} não ficou igual ao original depois de gravado")),
        }
    }

    pub fn install(desktop: bool, say: &mut dyn FnMut(String)) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        if payload::CLI.is_empty() || payload::UI.is_empty() {
            return Err("este instalador foi montado sem os programas dentro. Gere de novo com build-instalador.bat".into());
        }
        // O MortalBow pode estar aberto na bandeja, segurando os arquivos.
        if mb_win::tray::ask_running_to_quit() {
            say("Fechando o MortalBow que estava aberto...".to_string());
            std::thread::sleep(std::time::Duration::from_millis(1500));
        }
        stop_service(say)?;
        let dir = program_dir();
        say(format!("Copiando os programas para {}...", dir.display()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let cli = dir.join("mortalbow.exe");
        write_checked(&cli, payload::CLI, "o programa principal")?;
        write_checked(&dir.join("mortalbow-ui.exe"), payload::UI, "a interface")?;
        say("Ligando a proteção...".into());
        let mut c = std::process::Command::new(&cli);
        c.arg("install");
        if desktop {
            c.arg("--desktop");
        }
        c.creation_flags(0x0800_0000); // sem janela de console
        let o = c.output().map_err(|e| format!("não consegui rodar o programa instalado: {e}"))?;
        for l in String::from_utf8_lossy(&o.stdout).lines().chain(String::from_utf8_lossy(&o.stderr).lines()) {
            if !l.trim().is_empty() {
                say(l.to_string());
            }
        }
        if o.status.success() {
            Ok(())
        } else {
            Err("a instalação não terminou. Veja as mensagens acima.".into())
        }
    }

    /// Abre a interface como usuário comum (o instalador está elevado, e a
    /// interface não deve herdar esse privilégio): quem abre é o Explorer.
    pub fn open_ui() {
        let ui = program_dir().join("mortalbow-ui.exe");
        // Caminho do Windows pela API, nunca por variável de ambiente.
        let root = mb_win::shell::folder(mb_win::shell::Folder::Windows).unwrap_or_else(|_| "C:\\Windows".into());
        let _ = std::process::Command::new(Path::new(&root).join("explorer.exe")).arg(ui).spawn();
    }
}

#[cfg(not(windows))]
mod win {
    use std::path::PathBuf;
    pub fn program_dir() -> PathBuf {
        PathBuf::from("mortalbow-instalado")
    }
    pub fn is_elevated() -> bool {
        true
    }
    pub fn relaunch_elevated() -> Result<(), String> {
        Ok(())
    }
    pub fn install(_desktop: bool, _say: &mut dyn FnMut(String)) -> Result<(), String> {
        Err("o MortalBow só é instalado no Windows".into())
    }
    pub fn open_ui() {}
}

struct App {
    logo: egui::TextureHandle,
    bg: Backdrop,
    shared: Arc<Mutex<Shared>>,
    desktop: bool,
    upgrade: bool,
    /// Mensagem fixa quando não há como instalar (sem administrador).
    blocked: Option<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, blocked: Option<String>) -> App {
        theme::apply(&cc.egui_ctx);
        let logo = cc.egui_ctx.load_texture("logo", egui::ColorImage::from_rgba_unmultiplied([256, 256], LOGO_256), egui::TextureOptions { mipmap_mode: Some(egui::TextureFilter::Linear), ..egui::TextureOptions::LINEAR });
        let bg = Backdrop::default();
        let upgrade = win::program_dir().join("mortalbow.exe").is_file();
        App { logo, bg, shared: Arc::new(Mutex::new(Shared { phase: Phase::Ready, log: Vec::new() })), desktop: true, upgrade, blocked }
    }

    fn start(&mut self, ctx: egui::Context) {
        lock(&self.shared).phase = Phase::Working;
        let shared = self.shared.clone();
        let desktop = self.desktop;
        std::thread::spawn(move || {
            let mut say = |l: String| {
                lock(&shared).log.push(l);
                ctx.request_repaint();
            };
            let r = win::install(desktop, &mut say);
            let mut s = lock(&shared);
            match r {
                Ok(()) => s.phase = Phase::Done,
                Err(e) => {
                    s.log.push(e);
                    s.phase = Phase::Failed;
                }
            }
            drop(s);
            ctx.request_repaint();
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        theme::sync(ui.ctx());
        let (phase, log) = {
            let s = lock(&self.shared);
            (s.phase, s.log.clone())
        };
        let mut start = false;
        let mut close = false;
        let mut open = false;
        let screen = ui.ctx().content_rect();
        self.bg.paint(ui, screen, true);
        // Sem a barra do Windows: arrasta-se pelo topo, e os botões ficam aqui.
        let strip = egui::Rect::from_min_max(screen.min, egui::pos2(screen.right(), screen.top() + 52.0));
        drag_zone(ui, strip, false);
        ui.scope_builder(egui::UiBuilder::new().max_rect(strip.shrink2(egui::vec2(14.0, 8.0))).layout(egui::Layout::right_to_left(egui::Align::Center)), |ui| {
            window_controls(ui, false);
        });
        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
            column(ui, 480.0, |ui| {
                let (ring, head, sub) = match phase {
                    Phase::Ready if self.upgrade => (c().tint, "Atualizar o MortalBow", "Já existe uma versão instalada. Suas configurações e a quarentena serão mantidas."),
                    Phase::Ready => (c().tint, "Instalar o MortalBow", "Proteção para o seu computador: vigia arquivos, bloqueia ameaças da internet e avisa quando algo estranho acontece."),
                    Phase::Working => (c().tint, "Instalando", "Leva menos de um minuto. Não feche esta janela."),
                    Phase::Done => (c().green, "Pronto! Você está protegido", "O MortalBow já está vigiando este computador e liga sozinho junto com o Windows."),
                    Phase::Failed => (c().red, "A instalação não terminou", "Veja abaixo o que aconteceu. Você pode tentar de novo."),
                };
                ui.add_space(44.0);
                ui.vertical_centered(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    emblem(ui, &self.logo, 96.0, ring);
                    ui.add_space(16.0);
                    ui.label(sb(head, 22.0));
                    ui.add_space(6.0);
                    ui.label(secondary(sub));
                    ui.add_space(6.0);
                    ui.label(caption(&format!("versão {}", mb_core::VERSION)));
                });
                ui.add_space(18.0);

                if let Some(b) = &self.blocked {
                    card(ui, |ui| {
                        ui.add_space(8.0);
                        ui.colored_label(c().red_text, t(b));
                        ui.add_space(8.0);
                    });
                    ui.add_space(12.0);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                        if gray(ui, "Fechar").clicked() {
                            close = true;
                        }
                    });
                    return;
                }

                // Par de botões no rodapé: (principal, secundário).
                let buttons = |ui: &mut egui::Ui, primary: &str, secondary_text: &str| -> (bool, bool) {
                    let mut out = (false, false);
                    ui.add_space(16.0);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                        out.0 = filled(ui, primary).clicked();
                        out.1 = gray(ui, secondary_text).clicked();
                    });
                    out
                };
                match phase {
                    Phase::Ready => {
                        let mut desktop = self.desktop;
                        card(ui, |ui| {
                            flow_row(ui, RowSpec::new("Fica em Arquivos de Programas", "Pasta que só o administrador altera.").icon(Icon::Folder, c().blue), |_| {});
                            flow_row(ui, RowSpec::new("Liga sozinho com o Windows", "A proteção começa junto com o computador.").icon(Icon::Shield, c().green), |_| {});
                            flow_row(ui, RowSpec::new("Nada é enviado para a internet", "O MortalBow funciona só no seu computador.").icon(Icon::Lock, c().purple), |_| {});
                            flow_row(ui, RowSpec::new("Atalho na área de trabalho", "O atalho no Menu Iniciar é sempre criado.").icon(Icon::Home, c().orange).trailing(56.0).last(true), |ui| {
                                if switch(ui, desktop, "Atalho na área de trabalho") {
                                    desktop = !desktop;
                                }
                            });
                        });
                        self.desktop = desktop;
                        let (go, cancel) = buttons(ui, if self.upgrade { "Atualizar" } else { "Instalar" }, "Cancelar");
                        start |= go;
                        close |= cancel;
                    }
                    Phase::Working => {
                        card(ui, |ui| {
                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                spinner_ring(ui, 24.0);
                                ui.label(body(&log.last().cloned().unwrap_or_else(|| "Começando...".into())));
                            });
                            ui.add_space(14.0);
                        });
                    }
                    Phase::Done | Phase::Failed => {
                        if !log.is_empty() {
                            card(ui, |ui| {
                                ui.add_space(10.0);
                                ui.label(overline("Detalhes da instalação"));
                                ui.add_space(6.0);
                                egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    for x in &log {
                                        ui.label(RichText::new(t(x)).monospace().size(12.0).color(c().label2));
                                    }
                                });
                                ui.add_space(10.0);
                            });
                        }
                        if phase == Phase::Done {
                            let (go, cancel) = buttons(ui, "Abrir o MortalBow", "Fechar");
                            open |= go;
                            close |= go || cancel;
                        } else {
                            let (go, cancel) = buttons(ui, "Tentar de novo", "Fechar");
                            start |= go;
                            close |= cancel;
                        }
                    }
                }
            });
        });
        window_edges(ui, false);
        if start {
            lock(&self.shared).log.clear();
            self.start(ui.ctx().clone());
        }
        if open {
            win::open_ui();
        }
        if close && phase != Phase::Working {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

fn main() -> eframe::Result {
    #[cfg(windows)]
    {
        let (root, data) = mb_win::shell::trusted_paths();
        mb_core::store::set_trusted_paths(root, data);
    }
    // O instalador segue o idioma do Windows.
    #[cfg(windows)]
    mb_core::i18n::set_lang(mb_core::i18n::Lang::from_locale(&mb_win::util::user_locale()));
    #[cfg(not(windows))]
    mb_core::i18n::set_lang(mb_core::i18n::Lang::from_locale(&std::env::var("MORTALBOW_LANG").or_else(|_| std::env::var("LANG")).unwrap_or_default()));
    // Sem administrador: abre de novo pedindo a permissão do Windows. A marca
    // `--elevado` impede ficar reabrindo se a permissão não vier.
    let mut blocked = None;
    if !win::is_elevated() {
        if std::env::args().any(|a| a == "--elevado") {
            blocked = Some("O Windows não deu permissão de administrador. Clique com o botão direito no instalador e escolha \"Executar como administrador\".".to_string());
        } else {
            match win::relaunch_elevated() {
                Ok(()) => return Ok(()),
                Err(_) => blocked = Some("Para instalar é preciso permitir quando o Windows perguntar. Abra o instalador de novo e clique em \"Sim\".".to_string()),
            }
        }
    }
    let icon = egui::IconData { rgba: LOGO_256.to_vec(), width: 256, height: 256 };
    let options = eframe::NativeOptions { viewport: egui::ViewportBuilder::default().with_inner_size([600.0, 680.0]).with_min_inner_size([600.0, 680.0]).with_title("Instalar o MortalBow").with_icon(icon).with_decorations(false).with_resizable(false), ..Default::default() };
    eframe::run_native("MortalBow Setup", options, Box::new(move |cc| Ok(Box::new(App::new(cc, blocked)))))
}
