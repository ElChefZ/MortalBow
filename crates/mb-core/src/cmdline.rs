//! Montagem de linha de comando do Windows.
//!
//! No Windows os argumentos viajam como UMA string que o programa filho
//! reparte de novo. Se a montagem errar as aspas, um caminho escolhido pelo
//! usuário (ou por um atacante) vira argumentos extras num processo elevado.
//! Regras: as do `CommandLineToArgvW` / runtime C da Microsoft.

/// Coloca um argumento entre aspas, escapando aspas e barras finais.
pub fn quote_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // Barras antes de aspas precisam ser dobradas, e a aspa escapada.
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
                continue;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(c);
                continue;
            }
        }
    }
    // Barras no fim ficariam grudadas na aspa de fechamento: dobra.
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

pub fn join_args(args: &[&str]) -> String {
    args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
}

/// Reparte uma linha de comando como o Windows faz (para testar `quote_arg`).
pub fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let (mut in_q, mut has, mut bs) = (false, false, 0usize);
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => bs += 1,
            '"' => {
                cur.extend(std::iter::repeat_n('\\', bs / 2));
                if bs % 2 == 1 {
                    cur.push('"');
                } else if in_q && chars.get(i + 1) == Some(&'"') {
                    cur.push('"');
                    i += 1;
                } else {
                    in_q = !in_q;
                }
                has = true;
                bs = 0;
            }
            ' ' | '\t' if !in_q => {
                cur.extend(std::iter::repeat_n('\\', bs));
                bs = 0;
                if has || !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            _ => {
                cur.extend(std::iter::repeat_n('\\', bs));
                bs = 0;
                cur.push(c);
            }
        }
        i += 1;
    }
    cur.extend(std::iter::repeat_n('\\', bs));
    if has || !cur.is_empty() {
        args.push(cur);
    }
    args
}

/// Palavras que indicam que o valor ao lado é segredo.
const SECRET_WORDS: &[&str] = &["pass", "pwd", "senha", "token", "secret", "apikey", "api-key", "api_key", "credential", "authorization", "bearer"];
/// Opções curtas cujo valor costuma ser senha.
const SECRET_FLAGS: &[&str] = &["-p", "/p", "-pw", "-pass", "/pass", "-password", "--password", "/password", "-pwd", "--token", "-token", "--secret", "/user:pass"];

fn is_secret_name(name: &str) -> bool {
    let n = name.trim_start_matches(['-', '/']).to_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Esconde valores com cara de senha ou token numa linha de comando antes de
/// ela ir para o histórico (que todos os usuários do computador leem).
/// Cobre `nome=valor`, `nome:valor` e `-opção valor`. Não é perfeito: é uma
/// redução de dano, não uma garantia.
pub fn redact(cmd: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut hide_next = false;
    for tok in cmd.split(' ') {
        if hide_next && !tok.is_empty() {
            hide_next = false;
            out.push("***".into());
            continue;
        }
        let low = tok.to_lowercase();
        if SECRET_FLAGS.contains(&low.as_str()) || (low.starts_with(['-', '/']) && !low.contains(['=', ':']) && is_secret_name(&low)) {
            hide_next = true;
            out.push(tok.into());
            continue;
        }
        // nome=valor ou nome:valor (mas não C:\caminho nem http://)
        let sep = tok.char_indices().find(|(i, c)| (*c == '=' || *c == ':') && *i > 1).map(|(i, _)| i);
        match sep {
            Some(i) if is_secret_name(&tok[..i]) && i + 1 < tok.len() => out.push(format!("{}***", &tok[..=i])),
            _ => out.push(tok.into()),
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_e_volta_com_entradas_hostis() {
        let casos = [
            "simples",
            "C:\\Program Files\\App\\a.exe",
            "termina com barra\\",
            "duas barras\\\\",
            "aspas \"no meio\"",
            "barra antes de aspa \\\" fim",
            "\" --isolar off \"",
            "a\" \"fw\" \"modo\" \"livre",
            "",
            "tab\taqui",
            "%PATH% & calc.exe | x > y",
        ];
        for a in casos {
            let line = join_args(&["fw", "permitir", a, "fim"]);
            assert_eq!(split_args(&line), vec!["fw", "permitir", a, "fim"], "caso: {a:?} linha: {line}");
        }
    }

    #[test]
    fn formato_esperado() {
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg("C:\\x\\"), "\"C:\\x\\\\\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
    }

    #[test]
    fn esconde_segredos_da_linha_de_comando() {
        assert_eq!(redact("net use Z: \\\\srv\\x /user:ana Segredo123"), "net use Z: \\\\srv\\x /user:ana Segredo123"); // sem marca de senha: fica
        assert_eq!(redact("mysql -u root -p Hunter2 banco"), "mysql -u root -p *** banco");
        assert_eq!(redact("tool --password  Hunter2"), "tool --password  ***");
        assert_eq!(redact("curl -H token=abc123 https://x"), "curl -H token=*** https://x");
        assert_eq!(redact("app /Password:abc /out:C:\\t"), "app /Password:*** /out:C:\\t");
        assert_eq!(redact("deploy --api-key=XYZ --region=us"), "deploy --api-key=*** --region=us");
        assert_eq!(redact("sc create X type= kernel binPath= C:\\a.sys"), "sc create X type= kernel binPath= C:\\a.sys");
        assert_eq!(redact("powershell -enc QUJD"), "powershell -enc QUJD");
    }
}
