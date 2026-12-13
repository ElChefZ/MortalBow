//! Leitura do Event Log por consulta (sem callbacks).

use windows::core::HSTRING;
use windows::Win32::System::EventLog::{EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE};

/// Fecha o handle ao sair do escopo.
struct Handle(EVT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: o handle veio de EvtQuery/EvtNext e só é fechado aqui.
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

fn render(ev: EVT_HANDLE) -> Option<String> {
    let (mut used, mut props) = (0u32, 0u32);
    // SAFETY: primeira chamada sem buffer, só para saber o tamanho (em bytes).
    unsafe {
        let _ = EvtRender(None, ev, EvtRenderEventXml.0, 0, None, &mut used, &mut props);
    }
    if used == 0 || used > 4 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
    let size = (buf.len() * 2) as u32;
    // SAFETY: `buf` tem `size` bytes graváveis; a API escreve UTF-16 com terminador.
    unsafe { EvtRender(None, ev, EvtRenderEventXml.0, size, Some(buf.as_mut_ptr().cast()), &mut used, &mut props).ok()? };
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn run_query(channel: &str, xpath: &str, max: usize, reverse: bool) -> Result<Vec<String>, String> {
    let dir = if reverse { EvtQueryReverseDirection.0 } else { EvtQueryForwardDirection.0 };
    // SAFETY: as duas strings são HSTRING válidas durante a chamada.
    let q = unsafe { EvtQuery(None, &HSTRING::from(channel), &HSTRING::from(xpath), EvtQueryChannelPath.0 | dir) }.map_err(|e| format!("consulta ao log '{channel}' falhou: {e}"))?;
    let q = Handle(q);
    let mut out = Vec::new();
    while out.len() < max {
        let mut batch = [0isize; 32];
        let mut got = 0u32;
        // SAFETY: `batch` recebe até 32 handles; `got` diz quantos vieram.
        // Erro aqui inclui "não há mais itens": encerra o laço.
        if unsafe { EvtNext(q.0, &mut batch, 1000, 0, &mut got) }.is_err() || got == 0 {
            break;
        }
        for h in batch.iter().take(got as usize) {
            let ev = Handle(EVT_HANDLE(*h));
            if out.len() < max {
                if let Some(xml) = render(ev.0) {
                    out.push(xml);
                }
            }
        }
    }
    Ok(out)
}

/// Eventos (XML) do canal que casam com `xpath`, do mais antigo ao mais novo.
pub fn query(channel: &str, xpath: &str, max: usize) -> Result<Vec<String>, String> {
    run_query(channel, xpath, max, false)
}

/// Número do registro mais recente do canal (0 se vazio).
pub fn last_record_id(channel: &str) -> Result<u64, String> {
    let v = run_query(channel, "*", 1, true)?;
    Ok(v.first().and_then(|x| mb_core::events::parse_event(x)).map(|e| e.record_id).unwrap_or(0))
}
