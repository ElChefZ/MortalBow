//! Quarentena: guarda o arquivo embaralhado, para não poder ser executado
//! nem detectado de novo, com os dados necessários para restaurar.
//!
//! O embaralhamento NÃO é sigilo (a chave é fixa): serve só para neutralizar.

use crate::hash::{hex, parse_hex32, sha256_bytes};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"MBQ1\n";
const MAX_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub sha256: String,
    pub original: String,
    pub time: u64,
    pub reason: String,
    pub size: u64,
}

fn scramble(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= 0xA5u8.wrapping_add((i % 251) as u8);
    }
}

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

pub fn seal(original: &str, reason: &str, time: u64, data: &[u8]) -> (Meta, Vec<u8>) {
    let meta = Meta { sha256: hex(&sha256_bytes(data)), original: one_line(original), time, reason: one_line(reason), size: data.len() as u64 };
    let mut out = Vec::with_capacity(data.len() + 256);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(format!("sha256={}\noriginal={}\ntime={}\nreason={}\nsize={}\n\n", meta.sha256, meta.original, meta.time, meta.reason, meta.size).as_bytes());
    let start = out.len();
    out.extend_from_slice(data);
    scramble(&mut out[start..]);
    (meta, out)
}

fn parse_header(bytes: &[u8]) -> Result<(Meta, usize), String> {
    if !bytes.starts_with(MAGIC) {
        return Err("não é um arquivo de quarentena".into());
    }
    let end = bytes.windows(2).position(|w| w == b"\n\n").ok_or("cabeçalho incompleto")?;
    let head = std::str::from_utf8(&bytes[MAGIC.len()..end]).map_err(|_| "cabeçalho inválido")?;
    let mut m = Meta { sha256: String::new(), original: String::new(), time: 0, reason: String::new(), size: 0 };
    for l in head.lines() {
        if let Some((k, v)) = l.split_once('=') {
            match k {
                "sha256" => m.sha256 = v.to_string(),
                "original" => m.original = v.to_string(),
                "time" => m.time = v.parse().unwrap_or(0),
                "reason" => m.reason = v.to_string(),
                "size" => m.size = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    if parse_hex32(&m.sha256).is_none() {
        return Err("cabeçalho sem hash válido".into());
    }
    Ok((m, end + 2))
}

/// Abre um contêiner e confere o hash do conteúdo.
pub fn open(bytes: &[u8]) -> Result<(Meta, Vec<u8>), String> {
    let (meta, start) = parse_header(bytes)?;
    let mut data = bytes[start..].to_vec();
    scramble(&mut data);
    if hex(&sha256_bytes(&data)) != meta.sha256 {
        return Err("conteúdo corrompido (hash não confere)".into());
    }
    Ok((meta, data))
}

fn container(qdir: &Path, id: &str) -> io::Result<PathBuf> {
    // O id vira nome de arquivo: só aceita 64 dígitos hex (nada de "..\").
    if parse_hex32(id).is_none() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "id inválido"));
    }
    Ok(qdir.join(format!("{}.mbq", id.to_ascii_lowercase())))
}

/// Abre o arquivo que vai para a quarentena.
///
/// No Windows o serviço roda como SYSTEM e a pasta vigiada pertence ao
/// usuário. Ataque clássico contra antivírus: depois da varredura, trocar a
/// pasta por um atalho (junção) para `System32` e fazer o serviço apagar um
/// arquivo do sistema. Defesas aqui:
///   * o arquivo fica aberto do começo ao fim, e enquanto há um arquivo
///     aberto dentro dela o Windows não deixa renomear/trocar a pasta;
///   * `OPEN_REPARSE_POINT`: se o último componente for um link, abrimos o
///     link em si (e recusamos), não o destino;
///   * o conteúdo lido precisa ter o hash que a varredura viu.
fn open_source(src: &Path) -> io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_DELETE: u32 = 0x4;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        o.share_mode(FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    o.open(src)
}

/// Move `src` para a quarentena. Com `expect_sha256`, só move se o conteúdo
/// ainda for o que foi analisado. O original só é apagado depois que o
/// contêiner está gravado.
pub fn quarantine_file(src: &Path, qdir: &Path, reason: &str, now: u64, expect_sha256: Option<&str>) -> io::Result<Meta> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
    if fs::symlink_metadata(src)?.file_type().is_symlink() {
        return Err(bad("é um link, não um arquivo"));
    }
    let mut f = open_source(src)?;
    let md = f.metadata()?;
    if !md.is_file() || md.file_type().is_symlink() || md.len() > MAX_SIZE {
        return Err(bad("não é arquivo comum ou passa de 512 MB"));
    }
    let mut data = Vec::with_capacity(md.len() as usize);
    (&mut f).take(MAX_SIZE + 1).read_to_end(&mut data)?;
    // Caminho absoluto: restaurar não pode depender da pasta atual.
    let full = std::path::absolute(src).unwrap_or_else(|_| src.to_path_buf());
    let (meta, bytes) = seal(&full.display().to_string(), reason, now, &data);
    if let Some(want) = expect_sha256 {
        if !want.eq_ignore_ascii_case(&meta.sha256) {
            return Err(bad("o arquivo mudou depois da análise; nada foi movido"));
        }
    }
    fs::create_dir_all(qdir)?;
    let dest = container(qdir, &meta.sha256)?;
    let tmp = dest.with_extension("tmp");
    {
        let mut out = fs::File::create(&tmp)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
    }
    fs::rename(&tmp, &dest)?;
    // `f` continua aberto até aqui de propósito (ver `open_source`).
    let removed = fs::remove_file(src);
    drop(f);
    removed?;
    Ok(meta)
}

pub fn list(qdir: &Path) -> Vec<Meta> {
    let mut v = Vec::new();
    let Ok(rd) = fs::read_dir(qdir) else { return v };
    for p in rd.filter_map(|e| e.ok()).map(|e| e.path()) {
        if p.extension().and_then(|x| x.to_str()) != Some("mbq") {
            continue;
        }
        let mut head = vec![0u8; 8192];
        let Ok(mut f) = fs::File::open(&p) else { continue };
        let n = f.read(&mut head).unwrap_or(0);
        if let Ok((m, _)) = parse_header(&head[..n]) {
            v.push(m);
        }
    }
    v.sort_by(|a, b| b.time.cmp(&a.time).then(a.sha256.cmp(&b.sha256)));
    v
}

/// Restaura para `dest` (ou para o caminho original). Nunca sobrescreve.
pub fn restore(qdir: &Path, id: &str, dest: Option<&Path>) -> io::Result<PathBuf> {
    let c = container(qdir, id)?;
    let bytes = fs::read(&c)?;
    let (meta, data) = open(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let target = dest.map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from(&meta.original));
    // A restauração roda como administrador e o destino costuma ser pasta do
    // usuário: se a pasta virou atalho/junção para outro lugar, recusa.
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destino sem pasta"))?;
    if !same_dir(parent)? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "a pasta de destino é um atalho ou junção para outro lugar; restaure indicando outra pasta"));
    }
    let mut out = fs::OpenOptions::new().write(true).create_new(true).open(&target)?;
    out.write_all(&data)?;
    out.sync_all()?;
    drop(out);
    // Confere de novo depois de criar: se a pasta foi trocada no meio, desfaz.
    if !same_dir(parent)? {
        let _ = fs::remove_file(&target);
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "a pasta de destino mudou durante a restauração; nada foi restaurado"));
    }
    fs::remove_file(&c)?;
    Ok(target)
}

/// `dir` é ela mesma, sem atalho/junção em nenhum trecho do caminho?
fn same_dir(dir: &Path) -> io::Result<bool> {
    let real = fs::canonicalize(dir)?;
    let lexical = std::path::absolute(dir)?;
    let norm = |p: &Path| p.to_string_lossy().trim_start_matches("\\\\?\\").trim_end_matches(['\\', '/']).to_lowercase();
    Ok(norm(&real) == norm(&lexical))
}

pub fn delete(qdir: &Path, id: &str) -> io::Result<()> {
    fs::remove_file(container(qdir, id)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mb-q-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sela_e_abre() {
        let data = b"MZ conteudo perigoso".to_vec();
        let (meta, bytes) = seal("C:\\x\\a.exe", "motivo\ncom quebra", 42, &data);
        assert_eq!(meta.reason, "motivo com quebra");
        // O conteúdo original não aparece no contêiner.
        assert!(!bytes.windows(data.len()).any(|w| w == &data[..]));
        let (m2, d2) = open(&bytes).unwrap();
        assert_eq!((m2, d2), (meta, data));
    }

    #[test]
    fn corrompido_ou_estranho_da_erro() {
        let (_, mut bytes) = seal("a", "r", 1, b"abc");
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        assert!(open(&bytes).is_err());
        assert!(open(b"qualquer coisa").is_err());
        assert!(open(b"MBQ1\nsha256=zz\n\n").is_err());
        assert!(open(b"MBQ1\nsem fim").is_err());
    }

    #[test]
    fn ciclo_completo_em_disco() {
        let d = tmp("ciclo");
        let q = d.join("quarentena");
        let src = d.join("virus.exe");
        fs::write(&src, b"conteudo").unwrap();
        let meta = quarantine_file(&src, &q, "teste", 7, None).unwrap();
        assert!(!src.exists());
        assert_eq!(list(&q), vec![meta.clone()]);
        assert!(Path::new(&meta.original).is_absolute());

        // Não sobrescreve arquivo existente.
        fs::write(&src, b"outro").unwrap();
        assert!(restore(&q, &meta.sha256, None).is_err());
        fs::remove_file(&src).unwrap();

        let back = restore(&q, &meta.sha256, None).unwrap();
        assert_eq!(fs::read(&back).unwrap(), b"conteudo");
        assert!(list(&q).is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn arquivo_trocado_depois_da_analise_nao_e_movido() {
        let d = tmp("troca");
        let q = d.join("quarentena");
        let src = d.join("a.exe");
        fs::write(&src, b"conteudo analisado").unwrap();
        let visto = hex(&sha256_bytes(b"conteudo analisado"));
        fs::write(&src, b"outro conteudo, trocado pelo atacante").unwrap();
        assert!(quarantine_file(&src, &q, "t", 1, Some(&visto)).is_err());
        assert!(src.exists());
        assert!(list(&q).is_empty());
        fs::write(&src, b"conteudo analisado").unwrap();
        assert!(quarantine_file(&src, &q, "t", 1, Some(&visto.to_uppercase())).is_ok());
        assert!(!src.exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn link_simbolico_e_recusado() {
        let d = tmp("link");
        let alvo = d.join("importante.dll");
        fs::write(&alvo, b"arquivo do sistema").unwrap();
        let link = d.join("isca.exe");
        std::os::unix::fs::symlink(&alvo, &link).unwrap();
        assert!(quarantine_file(&link, &d.join("q"), "t", 1, None).is_err());
        assert!(alvo.exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn id_malicioso_e_recusado() {
        let d = tmp("id");
        fs::write(d.join("alvo.mbq"), b"x").unwrap();
        for id in ["..\\alvo", "../alvo", "alvo", "", &"g".repeat(64)] {
            assert!(delete(&d, id).is_err(), "{id}");
            assert!(restore(&d, id, None).is_err(), "{id}");
        }
        assert!(d.join("alvo.mbq").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn restauracao_recusa_pasta_que_virou_atalho() {
        let d = tmp("junc");
        let (q, home, outro) = (d.join("q"), d.join("home"), d.join("outro"));
        for p in [&q, &home, &outro] {
            fs::create_dir_all(p).unwrap();
        }
        let f = home.join("a.txt");
        fs::write(&f, b"conteudo").unwrap();
        let id = quarantine_file(&f, &q, "teste", 1, None).unwrap().sha256;
        // A pasta original é trocada por um atalho para outro lugar.
        fs::remove_dir(&home).unwrap();
        std::os::unix::fs::symlink(&outro, &home).unwrap();
        assert!(restore(&q, &id, None).is_err());
        assert!(!outro.join("a.txt").exists(), "nada pode ser gravado no destino do atalho");
        // Com destino explícito numa pasta de verdade, funciona.
        let ok = restore(&q, &id, Some(&outro.join("b.txt"))).unwrap();
        assert_eq!(fs::read(ok).unwrap(), b"conteudo");
    }
}
