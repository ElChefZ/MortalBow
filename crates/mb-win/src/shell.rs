//! Atalhos (.lnk), pastas conhecidas do Windows e remoção adiada de arquivos.

use windows::core::{Interface, HSTRING, PCWSTR};
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows::Win32::UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_PublicDesktop, FOLDERID_Windows, IShellLinkW, SHGetKnownFolderPath, ShellLink, KNOWN_FOLDER_FLAG};

/// Pastas de todos os usuários (só administrador grava nelas).
#[derive(Clone, Copy)]
pub enum Folder {
    /// Menu Iniciar > Programas (de todos os usuários).
    StartMenu,
    /// Área de trabalho pública.
    Desktop,
    /// Arquivos de Programas.
    ProgramFiles,
    /// ProgramData.
    ProgramData,
    /// Pasta do Windows.
    Windows,
    /// Dados locais do usuário atual (AppData\\Local): só preferências de tela.
    LocalAppData,
}

/// Caminho real da pasta, perguntado ao Windows (não confia em variáveis de
/// ambiente, que o usuário comum pode trocar antes da elevação).
pub fn folder(which: Folder) -> Result<String, String> {
    let id = match which {
        Folder::StartMenu => &FOLDERID_CommonPrograms,
        Folder::Desktop => &FOLDERID_PublicDesktop,
        Folder::ProgramFiles => &FOLDERID_ProgramFiles,
        Folder::ProgramData => &FOLDERID_ProgramData,
        Folder::Windows => &FOLDERID_Windows,
        Folder::LocalAppData => &FOLDERID_LocalAppData,
    };
    // SAFETY: `id` aponta para um GUID estático; o ponteiro devolvido é
    // liberado logo abaixo com CoTaskMemFree, como a documentação exige.
    unsafe {
        let p = SHGetKnownFolderPath(id, KNOWN_FOLDER_FLAG(0), None).map_err(|e| format!("não achei a pasta do Windows: {e}"))?;
        let s = p.to_string().map_err(|e| e.to_string());
        CoTaskMemFree(Some(p.0 as *const _));
        s
    }
}

/// (pasta do Windows, pasta de dados do MortalBow), perguntadas ao Windows.
/// É o que os executáveis passam a `mb_core::store::set_trusted_paths`.
pub fn trusted_paths() -> (String, std::path::PathBuf) {
    let win = folder(Folder::Windows).unwrap_or_else(|_| "C:\\Windows".to_string());
    let pd = folder(Folder::ProgramData).unwrap_or_else(|_| "C:\\ProgramData".to_string());
    (win, std::path::Path::new(&pd).join("MortalBow"))
}

/// Pasta onde o MortalBow fica instalado.
pub fn program_dir() -> std::path::PathBuf {
    let pf = folder(Folder::ProgramFiles).unwrap_or_else(|_| "C:\\Program Files".to_string());
    std::path::Path::new(&pf).join("MortalBow")
}

/// Cria (ou substitui) o atalho `lnk` apontando para `target`. O ícone vem do
/// próprio executável.
pub fn create_shortcut(lnk: &str, target: &str, description: &str) -> Result<(), String> {
    let workdir = std::path::Path::new(target).parent().map(|p| p.display().to_string()).unwrap_or_default();
    // SAFETY: COM é iniciado e encerrado neste mesmo fio; todas as strings são
    // HSTRING válidas que vivem até o fim das chamadas; os objetos COM são
    // soltos antes do CoUninitialize.
    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let r = (|| -> windows::core::Result<()> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(target))?;
            link.SetWorkingDirectory(&HSTRING::from(workdir.as_str()))?;
            link.SetDescription(&HSTRING::from(description))?;
            link.SetIconLocation(&HSTRING::from(target), 0)?;
            link.cast::<IPersistFile>()?.Save(&HSTRING::from(lnk), true)
        })();
        if init.is_ok() {
            CoUninitialize();
        }
        r.map_err(|e| format!("não criei o atalho {lnk}: {e}"))
    }
}

/// Marca `path` para ser apagado na próxima reinicialização (arquivo em uso,
/// ou pasta que só fica vazia depois). Precisa de administrador.
pub fn delete_on_reboot(path: &str) -> Result<(), String> {
    // SAFETY: a string vive até o fim da chamada; destino nulo = apagar.
    unsafe { MoveFileExW(&HSTRING::from(path), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }.map_err(|e| format!("não agendei a remoção de {path}: {e}"))
}
