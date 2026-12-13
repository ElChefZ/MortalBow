//! Lista do Windows de arquivos a apagar na reinicialização
//! (`PendingFileRenameOperations`): pares origem/destino em UTF-16, cada um
//! terminado por zero; destino vazio significa "apagar".
//!
//! Ao desinstalar, o executável em uso entra nessa lista. Se o usuário
//! reinstalar antes de reiniciar, as entradas antigas apagariam o programa
//! novo: por isso a instalação as retira.

/// Retira os pares cuja origem está dentro de `dir`. Devolve `None` se nada
/// mudou. `dir` é um caminho comum (`C:\Program Files\MortalBow`).
pub fn without_dir(data: &[u16], dir: &str) -> Option<Vec<u16>> {
    let dir = dir.trim_end_matches('\\').to_lowercase();
    // Lê as cadeias na ordem; a última posição é o zero final da lista.
    let mut items: Vec<&[u16]> = Vec::new();
    let mut i = 0;
    let end = if data.last() == Some(&0) { data.len() - 1 } else { data.len() };
    while i < end {
        let j = data[i..end].iter().position(|c| *c == 0).map(|p| i + p).unwrap_or(end);
        items.push(&data[i..j]);
        i = j + 1;
    }
    let mut out: Vec<u16> = Vec::new();
    let mut changed = false;
    for pair in items.chunks(2) {
        let src = String::from_utf16_lossy(pair[0]).to_lowercase();
        let path = src.trim_start_matches('!').trim_start_matches("\\??\\");
        let inside = path == dir || path.strip_prefix(&dir).is_some_and(|rest| rest.starts_with('\\'));
        if inside {
            changed = true;
            continue;
        }
        for s in pair {
            out.extend_from_slice(s);
            out.push(0);
        }
        if pair.len() == 1 {
            out.push(0); // par incompleto: mantém a forma origem + destino vazio
        }
    }
    out.push(0);
    changed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(items: &[&str]) -> Vec<u16> {
        let mut v = Vec::new();
        for s in items {
            v.extend(s.encode_utf16());
            v.push(0);
        }
        v.push(0);
        v
    }

    const DIR: &str = "C:\\Program Files\\MortalBow";

    #[test]
    fn tira_so_as_entradas_da_pasta() {
        let data = enc(&["\\??\\C:\\Temp\\a.tmp", "", "\\??\\C:\\Program Files\\MortalBow\\mortalbow.exe", "", "\\??\\c:\\program files\\mortalbow", "", "\\??\\C:\\x\\old.dll", "\\??\\C:\\x\\new.dll"]);
        let out = without_dir(&data, DIR).unwrap();
        assert_eq!(out, enc(&["\\??\\C:\\Temp\\a.tmp", "", "\\??\\C:\\x\\old.dll", "\\??\\C:\\x\\new.dll"]));
    }

    #[test]
    fn pasta_de_nome_parecido_fica() {
        let data = enc(&["\\??\\C:\\Program Files\\MortalBowOutro\\x.exe", ""]);
        assert_eq!(without_dir(&data, DIR), None);
    }

    #[test]
    fn nada_a_tirar_devolve_none() {
        assert_eq!(without_dir(&enc(&["\\??\\C:\\a", ""]), DIR), None);
        assert_eq!(without_dir(&[], DIR), None);
        assert_eq!(without_dir(&[0], DIR), None);
    }

    #[test]
    fn tirar_tudo_deixa_lista_vazia() {
        let data = enc(&["\\??\\C:\\Program Files\\MortalBow\\mortalbow.exe", ""]);
        assert_eq!(without_dir(&data, DIR), Some(vec![0]));
    }
}
