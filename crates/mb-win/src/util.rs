//! Utilidades: elevação, mapa de dispositivos.

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, QueryDosDeviceW};
use windows::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows::Win32::UI::WindowsAndMessaging::{SHOW_WINDOW_CMD, SW_HIDE, SW_SHOWNORMAL};

/// Tira a pasta atual da busca de DLLs. As DLLs importadas pelo executável já
/// vêm só do System32 (marca de link `/DEPENDENTLOADFLAG`); isto cobre cargas
/// feitas depois, por nome.
pub fn harden_dll_search() {
    // SAFETY: string vazia válida; a chamada só altera a busca deste processo.
    let _ = unsafe { windows::Win32::System::LibraryLoader::SetDllDirectoryW(&HSTRING::new()) };
}

/// O processo atual está elevado (administrador)?
pub fn is_elevated() -> bool {
    // SAFETY: função sem parâmetros, só consulta o token do processo.
    unsafe { IsUserAnAdmin().as_bool() }
}

/// Executa `exe` elevado, com o aviso do UAC. `params` já deve estar com as
/// aspas certas (use `mb_core::cmdline::join_args`).
pub fn run_elevated(exe: &str, params: &str) -> Result<(), String> {
    shell_runas(exe, params, SW_HIDE)
}

/// Igual a `run_elevated`, mas para programa com janela (instalador).
pub fn run_elevated_window(exe: &str, params: &str) -> Result<(), String> {
    shell_runas(exe, params, SW_SHOWNORMAL)
}

fn shell_runas(exe: &str, params: &str, show: SHOW_WINDOW_CMD) -> Result<(), String> {
    let (op, file, args) = (HSTRING::from("runas"), HSTRING::from(exe), HSTRING::from(params));
    // SAFETY: todas as strings são HSTRING válidas e vivem até o fim da chamada.
    let r = unsafe { ShellExecuteW(None, &op, &file, &args, PCWSTR::null(), show) };
    // Pela documentação, valor > 32 é sucesso.
    if r.0 as usize > 32 {
        Ok(())
    } else {
        Err("a elevação foi recusada ou falhou".to_string())
    }
}

/// Discos fixos do computador: (raiz como `C:\\`, bytes em uso).
pub fn fixed_drives() -> Vec<(String, u64)> {
    const DRIVE_FIXED: u32 = 3;
    let mut out = Vec::new();
    // SAFETY: função sem parâmetros.
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let wide = HSTRING::from(root.as_str());
        // SAFETY: `wide` é uma string válida que vive até o fim das chamadas;
        // os ponteiros de saída apontam para variáveis locais.
        unsafe {
            if GetDriveTypeW(&wide) != DRIVE_FIXED {
                continue;
            }
            let (mut total, mut free) = (0u64, 0u64);
            if GetDiskFreeSpaceExW(&wide, None, Some(&mut total), Some(&mut free)).is_ok() {
                out.push((root, total.saturating_sub(free)));
            }
        }
    }
    out
}

/// Mapa (dispositivo, letra): `\Device\HarddiskVolume3` → `C:`.
pub fn dos_device_map() -> Vec<(String, String)> {
    let mut out = Vec::new();
    // SAFETY: função sem parâmetros.
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let drive = format!("{}:", (b'A' + i as u8) as char);
        let mut buf = [0u16; 512];
        // SAFETY: `buf` é um buffer válido; a API escreve no máximo `buf.len()` unidades.
        let n = unsafe { QueryDosDeviceW(&HSTRING::from(drive.as_str()), Some(&mut buf)) } as usize;
        if n == 0 {
            continue;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(n.min(buf.len()));
        out.push((String::from_utf16_lossy(&buf[..end]), drive));
    }
    out
}

/// Idioma de exibição do Windows para este usuário, como "pt-BR".
pub fn user_locale() -> String {
    let mut buf = [0u16; 85]; // LOCALE_NAME_MAX_LENGTH
    // SAFETY: o buffer é nosso e o tamanho passado é o dele.
    let n = unsafe { windows::Win32::Globalization::GetUserDefaultLocaleName(&mut buf) };
    String::from_utf16_lossy(&buf[..(n.max(1) as usize - 1).min(buf.len())])
}
