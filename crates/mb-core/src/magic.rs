//! Tipo real do arquivo pelo cabeçalho, e detecção de "camaleão":
//! arquivo cuja extensão diz uma coisa e o conteúdo é outra.

use crate::report::{Finding, Level};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Pe,
    Elf,
    MachO,
    Lnk,
    Ole, // .msi, .doc antigo
    Zip, // também docx/xlsx/jar/apk
    Rar,
    SevenZip,
    Gzip,
    Pdf,
    Png,
    Jpeg,
    Gif,
    Script, // começa com #!
    Unknown,
}

impl FileKind {
    pub fn label(self) -> &'static str {
        match self {
            FileKind::Pe => "executável Windows (PE)",
            FileKind::Elf => "executável Linux (ELF)",
            FileKind::MachO => "executável macOS (Mach-O)",
            FileKind::Lnk => "atalho do Windows (LNK)",
            FileKind::Ole => "documento OLE/instalador MSI",
            FileKind::Zip => "arquivo ZIP",
            FileKind::Rar => "arquivo RAR",
            FileKind::SevenZip => "arquivo 7z",
            FileKind::Gzip => "arquivo gzip",
            FileKind::Pdf => "PDF",
            FileKind::Png => "imagem PNG",
            FileKind::Jpeg => "imagem JPEG",
            FileKind::Gif => "imagem GIF",
            FileKind::Script => "script",
            FileKind::Unknown => "desconhecido",
        }
    }

    /// Conteúdo que executa código ao ser aberto.
    pub fn is_executable(self) -> bool {
        matches!(self, FileKind::Pe | FileKind::Elf | FileKind::MachO | FileKind::Lnk | FileKind::Ole | FileKind::Script)
    }
}

/// Detecta o tipo pelos primeiros bytes (`head` pode ser o arquivo inteiro).
pub fn detect(head: &[u8]) -> FileKind {
    let s = |m: &[u8]| head.starts_with(m);
    if s(b"MZ") {
        return FileKind::Pe;
    }
    if s(b"\x7fELF") {
        return FileKind::Elf;
    }
    if s(&[0xcf, 0xfa, 0xed, 0xfe]) || s(&[0xce, 0xfa, 0xed, 0xfe]) || s(&[0xfe, 0xed, 0xfa, 0xcf]) || s(&[0xfe, 0xed, 0xfa, 0xce]) {
        return FileKind::MachO;
    }
    if s(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        return FileKind::Lnk;
    }
    if s(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        return FileKind::Ole;
    }
    if s(b"PK\x03\x04") || s(b"PK\x05\x06") {
        return FileKind::Zip;
    }
    if s(b"Rar!\x1a\x07") {
        return FileKind::Rar;
    }
    if s(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]) {
        return FileKind::SevenZip;
    }
    if s(&[0x1f, 0x8b]) {
        return FileKind::Gzip;
    }
    if s(b"%PDF-") {
        return FileKind::Pdf;
    }
    if s(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return FileKind::Png;
    }
    if s(&[0xff, 0xd8, 0xff]) {
        return FileKind::Jpeg;
    }
    if s(b"GIF87a") || s(b"GIF89a") {
        return FileKind::Gif;
    }
    if s(b"#!") {
        return FileKind::Script;
    }
    FileKind::Unknown
}

/// Extensões que as pessoas abrem sem medo. Conteúdo executável com uma
/// destas é disfarce.
const HARMLESS_EXT: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "ico", "svg", "pdf", "txt", "rtf", "csv", "log", "md", "json", "xml", "html", "htm",
    "docx", "xlsx", "pptx", "odt", "ods", "mp3", "mp4", "avi", "mkv", "mov", "wav", "flac", "zip", "rar", "7z", "gz", "srt",
];

/// Extensões que executam ao dar dois cliques no Windows.
const RUN_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "msi", "cpl", "jar", "reg",
];

/// Caracteres Unicode que invertem ou escondem texto no nome do arquivo.
const BIDI: &[char] = &['\u{202a}', '\u{202b}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{200e}', '\u{200f}'];

fn ext_lower(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.trim_end_matches([' ', '.']).to_ascii_lowercase())
}

/// Analisa nome + tipo real. `name` é só o nome do arquivo, sem pasta.
pub fn chameleon(name: &str, kind: FileKind) -> Vec<Finding> {
    let mut out = Vec::new();
    let ext = ext_lower(name);

    if name.chars().any(|c| BIDI.contains(&c)) {
        out.push(
            Finding::new(Level::High, "nome.bidi", "Nome de arquivo com caractere que inverte o texto")
                .detail("Truque usado para um .exe aparecer como .pdf ou .jpg no Explorer.")
                .fix("Não abra. Apague ou envie para quarentena."),
        );
    }

    if let Some(e) = ext.as_deref() {
        if kind.is_executable() && kind != FileKind::Ole && HARMLESS_EXT.contains(&e) {
            out.push(
                Finding::new(Level::High, "camaleao.executavel", format!("Arquivo .{e} que na verdade é {}", kind.label()))
                    .detail("A extensão diz que é inofensivo, mas o conteúdo executa código.")
                    .fix("Não abra. Apague ou envie para quarentena."),
            );
        }

        // "fatura.pdf.exe": penúltima extensão inofensiva, última executável.
        if RUN_EXT.contains(&e) {
            if let Some((stem, _)) = name.rsplit_once('.') {
                if let Some(prev) = ext_lower(stem) {
                    if HARMLESS_EXT.contains(&prev.as_str()) {
                        out.push(
                            Finding::new(Level::Medium, "nome.extensao-dupla", format!("Extensão dupla: .{prev}.{e}"))
                                .detail("Com 'ocultar extensões' ligado no Windows, este arquivo aparece como se fosse só o primeiro tipo.")
                                .fix("Confirme a origem antes de abrir."),
                        );
                    }
                }
            }
            // Muitos espaços antes da extensão real empurram o ".exe" para fora da tela.
            if name.contains("      ") {
                out.push(
                    Finding::new(Level::Medium, "nome.espacos", "Nome com muitos espaços antes da extensão executável")
                        .fix("Confirme a origem antes de abrir."),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detecta_tipos() {
        assert_eq!(detect(b"MZ\x90\x00"), FileKind::Pe);
        assert_eq!(detect(b"\x7fELF\x02"), FileKind::Elf);
        assert_eq!(detect(b"%PDF-1.7"), FileKind::Pdf);
        assert_eq!(detect(b"PK\x03\x04...."), FileKind::Zip);
        assert_eq!(detect(&[0xff, 0xd8, 0xff, 0xe0]), FileKind::Jpeg);
        assert_eq!(detect(b"#!/bin/sh\n"), FileKind::Script);
        assert_eq!(detect(b""), FileKind::Unknown);
        assert_eq!(detect(b"texto comum"), FileKind::Unknown);
    }

    fn codes(name: &str, kind: FileKind) -> Vec<&'static str> {
        chameleon(name, kind).into_iter().map(|f| f.code).collect()
    }

    #[test]
    fn executavel_disfarcado_de_imagem() {
        assert_eq!(codes("foto.jpg", FileKind::Pe), vec!["camaleao.executavel"]);
        assert_eq!(codes("FATURA.PDF", FileKind::Pe), vec!["camaleao.executavel"]);
        assert_eq!(codes("nota.txt", FileKind::Lnk), vec!["camaleao.executavel"]);
    }

    #[test]
    fn arquivos_normais_nao_alertam() {
        assert!(codes("foto.jpg", FileKind::Jpeg).is_empty());
        assert!(codes("setup.exe", FileKind::Pe).is_empty());
        assert!(codes("lib.dll", FileKind::Pe).is_empty());
        assert!(codes("planilha.xlsx", FileKind::Zip).is_empty());
        assert!(codes("antigo.doc", FileKind::Ole).is_empty());
        assert!(codes("sem_extensao", FileKind::Pe).is_empty());
        assert!(codes(".gitignore", FileKind::Unknown).is_empty());
        assert!(codes("relatorio.v2.final.pdf", FileKind::Pdf).is_empty());
    }

    #[test]
    fn extensao_dupla() {
        assert_eq!(codes("fatura.pdf.exe", FileKind::Pe), vec!["nome.extensao-dupla"]);
        assert_eq!(codes("foto.jpg.scr", FileKind::Pe), vec!["nome.extensao-dupla"]);
        assert!(codes("app.v2.exe", FileKind::Pe).is_empty());
    }

    #[test]
    fn inversao_de_texto() {
        // "fatura\u{202e}fdp.exe" aparece como "faturaexe.pdf".
        let c = codes("fatura\u{202e}fdp.exe", FileKind::Pe);
        assert!(c.contains(&"nome.bidi"));
    }

    #[test]
    fn espacos_antes_da_extensao() {
        let c = codes("fatura.pdf                    .exe", FileKind::Pe);
        assert!(c.contains(&"nome.espacos"));
    }
}
