//! Ícone na bandeja (área de notificação) e "uma janela só".
//!
//! Fechar a janela do MortalBow só a esconde; o ícone na bandeja traz de
//! volta. Uma janela invisível, numa linha de execução própria, recebe os
//! cliques do ícone e os pedidos de outras cópias do programa.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicIsize, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{RedrawWindow, RDW_ALLCHILDREN, RDW_INVALIDATE, RDW_UPDATENOW};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW, GetWindowRect, IsIconic, IsWindowVisible, SetTimer, WM_TIMER, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage, HICON, IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, MF_SEPARATOR, MF_STRING, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_RETURNCMD, TPM_RIGHTBUTTON, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
};

/// Clique no ícone.
const WM_TRAY: u32 = WM_APP + 1;
/// Outra cópia do programa pediu: mostrar a janela.
const WM_OPEN: u32 = WM_APP + 2;
/// O instalador ou o desinstalador pediu: encerrar sem perguntar.
const WM_QUIT_NOW: u32 = WM_APP + 3;
const CLASS: PCWSTR = w!("MortalBowBandeja");
const ICON_ID: u32 = 1;
/// Relógio que vigia a janela principal (a cada 250 ms).
const WATCH_TIMER: usize = 1;

/// Último estado visto da janela principal: visível? e posição/tamanho.
static SEEN_VISIBLE: AtomicBool = AtomicBool::new(true);
static SEEN_RECT: AtomicI64 = AtomicI64::new(0);

static MAIN: AtomicIsize = AtomicIsize::new(0);
static TRAY: AtomicIsize = AtomicIsize::new(0);
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static QUIT: AtomicBool = AtomicBool::new(false);
static FORCED: AtomicBool = AtomicBool::new(false);
static WAKE: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();
/// Textos do menu e da dica, no idioma do usuário: (abrir, sair, dica).
static TEXTS: Mutex<Option<(String, String, String)>> = Mutex::new(None);

fn texts() -> (String, String, String) {
    TEXTS.lock().ok().and_then(|t| t.clone()).unwrap_or_else(|| ("Open MortalBow".into(), "Quit".into(), "MortalBow".into()))
}

/// Define (ou troca, se o idioma mudar) os textos do menu e a dica do ícone.
pub fn set_texts(open: &str, quit: &str, tip: &str) {
    if let Ok(mut t) = TEXTS.lock() {
        *t = Some((open.to_string(), quit.to_string(), tip.to_string()));
    }
    let tray = TRAY.load(Ordering::Relaxed);
    if tray != 0 {
        let mut d = icon_data(hwnd(tray));
        d.uFlags = NIF_TIP;
        copy_into(&mut d.szTip, tip);
        // SAFETY: `d` é uma estrutura completa e válida durante a chamada.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }
}

fn hwnd(v: isize) -> HWND {
    HWND(v as *mut core::ffi::c_void)
}

fn wake() {
    if let Some(f) = WAKE.get() {
        f();
    }
}

/// A pessoa escolheu "Sair" (ou o instalador pediu para encerrar).
pub fn quit_requested() -> bool {
    QUIT.load(Ordering::Relaxed)
}

/// Encerrar sem perguntar nada (pedido do instalador/desinstalador).
pub fn forced() -> bool {
    FORCED.load(Ordering::Relaxed)
}

/// Desfaz um "Sair" que a pessoa cancelou.
pub fn clear_quit() {
    QUIT.store(false, Ordering::Relaxed);
}

fn other_instance() -> Option<HWND> {
    // SAFETY: só consulta; a classe é uma string estática terminada em zero.
    unsafe { FindWindowW(CLASS, PCWSTR::null()) }.ok().filter(|h| !h.is_invalid())
}

/// Se o MortalBow já está aberto (talvez só na bandeja), pede para ele
/// aparecer e devolve `true`: a cópia nova deve sair.
pub fn show_running() -> bool {
    match other_instance() {
        // SAFETY: mensagem simples, sem ponteiros, para uma janela nossa.
        Some(h) => unsafe { PostMessageW(Some(h), WM_OPEN, WPARAM(0), LPARAM(0)) }.is_ok(),
        None => false,
    }
}

/// Pede para a cópia aberta do MortalBow encerrar (antes de instalar por cima
/// ou desinstalar, para os arquivos não ficarem presos). `true` se havia uma.
pub fn ask_running_to_quit() -> bool {
    match other_instance() {
        // SAFETY: como em `show_running`.
        Some(h) => unsafe { PostMessageW(Some(h), WM_QUIT_NOW, WPARAM(0), LPARAM(0)) }.is_ok(),
        None => false,
    }
}

fn icon_data(tray: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW { cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32, hWnd: tray, uID: ICON_ID, ..Default::default() }
}

fn copy_into(dst: &mut [u16], text: &str) {
    let n = dst.len() - 1;
    for (d, s) in dst.iter_mut().zip(text.encode_utf16().take(n)) {
        *d = s;
    }
}

fn add_icon(tray: HWND) {
    let mut d = icon_data(tray);
    d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    d.uCallbackMessage = WM_TRAY;
    // SAFETY: carrega o ícone embutido no executável (recurso nº 1); se não
    // houver, usa o ícone padrão do Windows. Ícones compartilhados não
    // precisam ser liberados.
    d.hIcon = unsafe {
        let module = GetModuleHandleW(PCWSTR::null()).ok();
        module
            .and_then(|m| LoadImageW(Some(m.into()), PCWSTR(std::ptr::without_provenance::<u16>(1)), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED).ok())
            .map(|h| HICON(h.0))
            .or_else(|| LoadIconW(None, IDI_APPLICATION).ok())
            .unwrap_or_default()
    };
    copy_into(&mut d.szTip, &texts().2);
    // SAFETY: `d` é uma estrutura completa e válida durante a chamada.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_ADD, &d);
    }
}

/// Manda a janela principal se desenhar de novo.
fn repaint_main() {
    let main = hwnd(MAIN.load(Ordering::Relaxed));
    // SAFETY: só invalida a área da nossa própria janela; sem ponteiros.
    unsafe {
        let _ = RedrawWindow(Some(main), None, None, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
    }
    wake();
}

/// Outro programa (um gerenciador de janelas, por exemplo) pode esconder,
/// mostrar ou redimensionar a nossa janela direto pelo Windows. A interface
/// só agenda o próximo desenho depois de desenhar, e janela escondida não
/// desenha: ao reaparecer, ficaria preta. Aqui percebemos a mudança e
/// pedimos o desenho.
fn watch_main() {
    let main = hwnd(MAIN.load(Ordering::Relaxed));
    let mut r = RECT::default();
    // SAFETY: consultas simples sobre a nossa janela; `r` é nosso.
    let visible = unsafe {
        let _ = GetWindowRect(main, &mut r);
        IsWindowVisible(main).as_bool() && !IsIconic(main).as_bool()
    };
    // Posição e tamanho num número só, para comparar com a última vez.
    let rect = ((r.left as i64 & 0xFFFF) << 48) | ((r.top as i64 & 0xFFFF) << 32) | (((r.right - r.left) as i64 & 0xFFFF) << 16) | ((r.bottom - r.top) as i64 & 0xFFFF);
    let was_visible = SEEN_VISIBLE.swap(visible, Ordering::Relaxed);
    let moved = SEEN_RECT.swap(rect, Ordering::Relaxed) != rect;
    if visible && (!was_visible || moved) {
        repaint_main();
    }
}

fn open_main() {
    let main = hwnd(MAIN.load(Ordering::Relaxed));
    // SAFETY: `main` é a janela principal deste processo.
    unsafe {
        let _ = ShowWindow(main, SW_SHOW);
        if IsIconic(main).as_bool() {
            let _ = ShowWindow(main, SW_RESTORE);
        }
        let _ = SetForegroundWindow(main);
    }
    repaint_main();
}

fn quit_main() {
    QUIT.store(true, Ordering::Relaxed);
    let main = hwnd(MAIN.load(Ordering::Relaxed));
    // A janela precisa estar visível para a interface processar o fechamento.
    // SAFETY: como em `open_main`; WM_CLOSE não leva ponteiros.
    unsafe {
        let _ = ShowWindow(main, SW_SHOW);
        let _ = PostMessageW(Some(main), WM_CLOSE, WPARAM(0), LPARAM(0));
    }
    wake();
}

fn menu(tray: HWND) {
    let (open, quit, _) = texts();
    let (open, quit) = (crate::wide(&open), crate::wide(&quit));
    // SAFETY: menu criado e destruído aqui; `open` e `quit` (terminadas em
    // zero) vivem até o fim da função. A
    // janela vai para a frente antes, como o Windows exige, para o menu
    // fechar quando se clica fora.
    let cmd = unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(m, MF_STRING, 1, PCWSTR(open.as_ptr()));
        let _ = AppendMenuW(m, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(m, MF_STRING, 2, PCWSTR(quit.as_ptr()));
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(tray);
        let cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, Some(0), tray, None);
        let _ = DestroyMenu(m);
        cmd.0
    };
    match cmd {
        1 => open_main(),
        2 => quit_main(),
        _ => {}
    }
}

unsafe extern "system" fn wndproc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            match (lp.0 as u32) & 0xFFFF {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => open_main(),
                WM_RBUTTONUP | WM_CONTEXTMENU => menu(h),
                _ => {}
            }
            LRESULT(0)
        }
        WM_OPEN => {
            open_main();
            LRESULT(0)
        }
        WM_TIMER => {
            watch_main();
            LRESULT(0)
        }
        WM_QUIT_NOW => {
            FORCED.store(true, Ordering::Relaxed);
            quit_main();
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: encerra só o laço de mensagens desta linha de execução.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // O Explorer reiniciou: o ícone precisa ser posto de novo.
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            add_icon(h);
            LRESULT(0)
        }
        // SAFETY: repassa a mensagem ao tratamento padrão, sem alterar nada.
        _ => unsafe { DefWindowProcW(h, msg, wp, lp) },
    }
}

/// Põe o ícone na bandeja. `main_hwnd` é a janela principal; `on_event` é
/// chamada (de outra linha de execução) quando algo muda, para a interface
/// se redesenhar.
pub fn start(main_hwnd: isize, on_event: Box<dyn Fn() + Send + Sync>) -> Result<(), String> {
    if main_hwnd == 0 {
        return Err("janela principal desconhecida".into());
    }
    MAIN.store(main_hwnd, Ordering::Relaxed);
    let _ = WAKE.set(on_event);
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
    std::thread::spawn(move || {
        // SAFETY: registra uma classe e cria uma janela invisível nesta linha
        // de execução, que depois só roda o laço de mensagens dela. Todas as
        // strings são estáticas.
        let made = unsafe {
            let module = GetModuleHandleW(PCWSTR::null()).map_err(|e| e.to_string());
            module.and_then(|m| {
                let class = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: m.into(), lpszClassName: CLASS, ..Default::default() };
                RegisterClassW(&class);
                CreateWindowExW(WINDOW_EX_STYLE(0), CLASS, w!("MortalBow"), WINDOW_STYLE(0), 0, 0, 0, 0, None, None, Some(m.into()), None).map_err(|e| e.to_string())
            })
        };
        let tray = match made {
            Ok(h) => h,
            Err(e) => {
                let _ = tx.send(Err(e));
                return;
            }
        };
        TRAY.store(tray.0 as isize, Ordering::Relaxed);
        // SAFETY: string estática; só registra o nome da mensagem.
        TASKBAR_CREATED.store(unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) }, Ordering::Relaxed);
        add_icon(tray);
        // SAFETY: relógio preso à nossa janela invisível; some junto com ela.
        unsafe {
            let _ = SetTimer(Some(tray), WATCH_TIMER, 250, None);
        }
        let _ = tx.send(Ok(()));
        let mut msg = MSG::default();
        // SAFETY: laço de mensagens padrão; `msg` vive durante todo o laço.
        unsafe {
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    });
    rx.recv_timeout(std::time::Duration::from_secs(3)).map_err(|_| "a bandeja não respondeu".to_string())?
}

/// Esconde a janela principal (ela continua na bandeja).
pub fn hide_main() {
    // SAFETY: `MAIN` é a janela principal deste processo.
    unsafe {
        let _ = ShowWindow(hwnd(MAIN.load(Ordering::Relaxed)), SW_HIDE);
    }
}

/// Balão de aviso saindo do ícone.
pub fn balloon(title: &str, text: &str) {
    let tray = TRAY.load(Ordering::Relaxed);
    if tray == 0 {
        return;
    }
    let mut d = icon_data(hwnd(tray));
    d.uFlags = NIF_INFO;
    d.dwInfoFlags = NIIF_INFO;
    copy_into(&mut d.szInfoTitle, title);
    copy_into(&mut d.szInfo, text);
    // SAFETY: `d` é uma estrutura completa e válida durante a chamada.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
    }
}

/// Tira o ícone da bandeja (ao encerrar o programa).
pub fn stop() {
    let tray = TRAY.swap(0, Ordering::Relaxed);
    if tray != 0 {
        // SAFETY: remove o ícone que esta mesma janela criou.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd(tray)));
        }
    }
}
