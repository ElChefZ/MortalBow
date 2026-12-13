//! Uma única consulta HTTPS (GET), usada só pelo aviso de versão nova.
//!
//! Usa o WinHTTP do próprio Windows: certificados e TLS do sistema, proxy do
//! sistema, nenhuma biblioteca de rede a mais. Sem redirecionamento (o
//! endereço não troca de servidor no meio), só TLS 1.2/1.3, tempo e tamanho
//! limitados.

use std::ffi::c_void;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Networking::WinHttp::*;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Fecha o identificador do WinHTTP ao sair do escopo.
struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: identificador devolvido pelo WinHTTP e fechado uma vez só.
            let _ = unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

/// GET `https://<host><path>`. Devolve o corpo se o status for 200.
pub fn https_get(host: &str, path: &str, user_agent: &str, accept: &str, max: usize) -> Result<Vec<u8>, String> {
    let fail = |what: &str| format!("{what} falhou");
    let (agent, host_w, verb, path_w) = (HSTRING::from(user_agent), HSTRING::from(host), HSTRING::from("GET"), HSTRING::from(path));
    // SAFETY: todas as strings são HSTRING válidas que vivem até o fim das
    // chamadas; os identificadores são conferidos antes do uso e fechados por `Handle`.
    unsafe {
        let session = Handle(WinHttpOpen(&agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0));
        if session.0.is_null() {
            return Err(fail("WinHttpOpen"));
        }
        let protocols = (WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3).to_ne_bytes();
        // TLS 1.3 não existe em Windows antigo: se recusar, fica só o 1.2.
        if WinHttpSetOption(Some(session.0), WINHTTP_OPTION_SECURE_PROTOCOLS, Some(&protocols)).is_err() {
            WinHttpSetOption(Some(session.0), WINHTTP_OPTION_SECURE_PROTOCOLS, Some(&WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2.to_ne_bytes())).map_err(|_| fail("TLS"))?;
        }
        let never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_ne_bytes();
        WinHttpSetOption(Some(session.0), WINHTTP_OPTION_REDIRECT_POLICY, Some(&never)).map_err(|_| fail("redirecionamento"))?;
        WinHttpSetTimeouts(session.0, 10_000, 10_000, 10_000, 15_000).map_err(|_| fail("tempo limite"))?;

        let conn = Handle(WinHttpConnect(session.0, &host_w, 443, 0));
        if conn.0.is_null() {
            return Err(fail("conexão"));
        }
        let req = Handle(WinHttpOpenRequest(conn.0, &verb, &path_w, PCWSTR::null(), PCWSTR::null(), std::ptr::null(), WINHTTP_FLAG_SECURE));
        if req.0.is_null() {
            return Err(fail("pedido"));
        }
        let headers: Vec<u16> = format!("Accept: {accept}\r\n").encode_utf16().collect();
        WinHttpAddRequestHeaders(req.0, &headers, WINHTTP_ADDREQ_FLAG_ADD).map_err(|_| fail("cabeçalho"))?;
        WinHttpSendRequest(req.0, None, None, 0, 0, 0).map_err(|e| format!("sem conexão ({})", e.code()))?;
        WinHttpReceiveResponse(req.0, std::ptr::null_mut()).map_err(|_| fail("resposta"))?;

        let mut status = 0u32;
        let mut len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(req.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, PCWSTR::null(), Some(&mut status as *mut u32 as *mut c_void), &mut len, std::ptr::null_mut())
            .map_err(|_| fail("status"))?;
        if status != 200 {
            return Err(format!("o servidor respondeu {status}"));
        }

        let mut body = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let mut read = 0u32;
            WinHttpReadData(req.0, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut read).map_err(|_| fail("leitura"))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&buf[..read as usize]);
            if body.len() > max {
                return Err("resposta grande demais".into());
            }
        }
        Ok(body)
    }
}

/// Abre um endereço `https://` no navegador padrão. Quem chama já conferiu
/// o endereço (ex.: `mb_core::release::valid_release_url`).
pub fn open_https(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") || url.bytes().any(|b| b <= b' ' || b == b'"') {
        return Err("endereço recusado".into());
    }
    let (op, file) = (HSTRING::from("open"), HSTRING::from(url));
    // SAFETY: strings HSTRING válidas que vivem até o fim da chamada.
    let r = unsafe { ShellExecuteW(None, &op, &file, PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    if r.0 as usize > 32 {
        Ok(())
    } else {
        Err("não consegui abrir o navegador".into())
    }
}
