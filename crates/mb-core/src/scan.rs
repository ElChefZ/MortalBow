//! Varredura de arquivos e pastas.
//!
//! Camadas, na ordem: nome suspeito → tipo real × extensão (camaleão) →
//! hash contra malware conhecido → hash/Authentihash contra drivers
//! vulneráveis → regras YARA.
//!
//! Limites (lição do ClamAV/phpMussel: scanner sem limite vira alvo):
//! tamanho máximo, profundidade de pastas, nº de arquivos, tempo por arquivo.
//! Links simbólicos e junções nunca são seguidos.

use crate::drivers::{driver_finding, match_driver};
use crate::hash::{hex, sha256_bytes};
use crate::hashdb::HashDb;
use crate::magic::{chameleon, detect, FileKind};
use crate::report::{json_str, Finding, Level};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Acima disto o arquivo é pulado.
    pub max_file_size: u64,
    /// Até aqui o arquivo é lido inteiro na memória e passa por todas as
    /// camadas. Entre este valor e `max_file_size`: só nome, tipo e SHA-256.
    pub full_scan_size: u64,
    pub max_depth: usize,
    pub max_files: u64,
    pub yara_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_size: 2 * 1024 * 1024 * 1024,
            full_scan_size: 64 * 1024 * 1024,
            max_depth: 64,
            max_files: 5_000_000,
            yara_timeout: Duration::from_secs(20),
        }
    }
}

#[derive(Debug)]
pub struct FileReport {
    pub path: PathBuf,
    pub size: u64,
    pub kind: FileKind,
    pub sha256: Option<String>,
    pub findings: Vec<Finding>,
    /// Motivo, se o arquivo não foi analisado (ou só em parte).
    pub note: Option<String>,
}

impl FileReport {
    pub fn worst(&self) -> Option<Level> {
        self.findings.iter().map(|f| f.level).max()
    }

    pub fn to_json(&self) -> String {
        let f: Vec<String> = self.findings.iter().map(|x| x.to_json()).collect();
        format!(
            "{{\"arquivo\":{},\"tamanho\":{},\"tipo\":{},\"sha256\":{},\"nota\":{},\"achados\":[{}]}}",
            json_str(&self.path.display().to_string()),
            self.size,
            json_str(self.kind.label()),
            self.sha256.as_deref().map(json_str).unwrap_or_else(|| "null".into()),
            self.note.as_deref().map(json_str).unwrap_or_else(|| "null".into()),
            f.join(",")
        )
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub files: u64,
    pub flagged: u64,
    pub skipped: u64,
    pub errors: u64,
    /// true se a varredura parou por `max_files`.
    pub truncated: bool,
}

/// Cache de arquivos já analisados e limpos, indexado pelo CONTEÚDO
/// (SHA-256). Caminho, tamanho e data não entram: tudo isso um malware
/// falsifica. O arquivo ainda é lido e tem o hash calculado; o que se
/// economiza é a parte cara (análise de PE e regras YARA).
/// Vale só para a mesma base de assinaturas (`fingerprint`).
#[derive(Debug, Default)]
pub struct CleanCache {
    fingerprint: [u8; 32],
    clean: std::collections::HashSet<[u8; 32]>,
    pub hits: u64,
}

impl CleanCache {
    pub const MAX: usize = 300_000;

    pub fn new(fingerprint: [u8; 32]) -> CleanCache {
        CleanCache { fingerprint, ..Default::default() }
    }

    /// Carrega do disco. Base diferente ou arquivo quebrado = cache vazio.
    pub fn load(bytes: &[u8], fingerprint: [u8; 32]) -> CleanCache {
        let mut c = CleanCache::new(fingerprint);
        if bytes.len() >= 32 && bytes.len().is_multiple_of(32) && bytes[..32] == fingerprint {
            for ch in bytes[32..].chunks_exact(32).take(Self::MAX) {
                let mut h = [0u8; 32];
                h.copy_from_slice(ch);
                c.clean.insert(h);
            }
        }
        c
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + self.clean.len() * 32);
        v.extend_from_slice(&self.fingerprint);
        for h in &self.clean {
            v.extend_from_slice(h);
        }
        v
    }

    pub fn len(&self) -> usize {
        self.clean.len()
    }
    pub fn is_empty(&self) -> bool {
        self.clean.is_empty()
    }
}

pub struct Engine {
    pub malware: HashDb,
    pub drivers: HashDb,
    pub limits: Limits,
    #[cfg(feature = "yara")]
    pub rules: Option<crate::yara::RuleSet>,
}

impl Engine {
    /// Motor com as bases embutidas e sem regras YARA.
    pub fn builtin() -> Engine {
        Engine {
            malware: crate::hashdb::builtin_malware(),
            drivers: crate::hashdb::builtin_drivers(),
            limits: Limits::default(),
            #[cfg(feature = "yara")]
            rules: None,
        }
    }

    /// Identifica a base de assinaturas em uso (listas + regras).
    pub fn fingerprint(&self) -> [u8; 32] {
        #[cfg(feature = "yara")]
        let rules = self.rules.as_ref().map(|r| crate::hash::hex(&r.source_hash())).unwrap_or_default();
        #[cfg(not(feature = "yara"))]
        let rules = "sem-yara";
        sha256_bytes(format!("mb1|{}|{}|{}|{}", crate::VERSION, self.malware.len(), self.drivers.len(), rules).as_bytes())
    }

    pub fn session(&self) -> Session<'_> {
        Session {
            engine: self,
            cache: None,
            #[cfg(feature = "yara")]
            yara: self.rules.as_ref().map(|r| r.scanner(self.limits.yara_timeout)),
        }
    }
}

pub struct Session<'e> {
    engine: &'e Engine,
    /// Opcional. Use `CleanCache::new(engine.fingerprint())` ou `load`.
    pub cache: Option<CleanCache>,
    #[cfg(feature = "yara")]
    yara: Option<crate::yara::Scanner<'e>>,
}

/// Tira os achados de nome/tipo que são o normal do Windows naquele lugar:
/// - `...\Microsoft\Windows\Recent\foto.jpg.lnk`: o Windows cria um atalho
///   assim para cada arquivo aberto ("Itens recentes");
/// - `C:\Windows\Installer\{GUID}\x.ico`: o Windows Installer guarda os
///   ícones dos programas como executável só de recursos, com extensão `.ico`
///   (pasta que só administrador grava).
///
/// Achados de conteúdo (malware conhecido, YARA, driver) nunca são tirados.
pub fn drop_expected(path: &str, findings: &mut Vec<Finding>) {
    if findings.is_empty() {
        return;
    }
    let p = path.to_lowercase().replace('/', "\\");
    let recent = p.ends_with(".lnk") && (p.contains("\\microsoft\\windows\\recent\\") || p.contains("\\microsoft\\office\\recent\\"));
    let msi_icon = p.get(1..).is_some_and(|r| r.starts_with(":\\windows\\installer\\{")) && [".ico", ".exe"].iter().any(|e| p.ends_with(e));
    findings.retain(|f| !((recent && f.code == "nome.extensao-dupla") || (msi_icon && f.code == "camaleao.executavel")));
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

impl Session<'_> {
    /// Analisa bytes já em memória (todas as camadas).
    pub fn scan_bytes(&mut self, name: &str, data: &[u8]) -> (FileKind, String, Vec<Finding>) {
        let kind = detect(data);
        let mut findings = chameleon(name, kind);
        let sum = sha256_bytes(data);
        // Achados só de nome não dizem nada sobre o conteúdo.
        let name_findings = findings.len();

        if let Some(e) = self.engine.malware.by_file_hash(&sum) {
            let (level, what) = if e.category == "teste" { (Level::High, "Arquivo de teste de antivírus") } else { (Level::Critical, "Malware conhecido") };
            findings.push(
                Finding::new(level, "malware.hash", format!("{what}: {}", e.name))
                    .detail(format!("SHA-256 {}", hex(&sum)))
                    .fix("Apague ou envie para quarentena."),
            );
        }
        if let Some(c) = self.cache.as_mut() {
            if c.clean.contains(&sum) {
                c.hits += 1;
                return (kind, hex(&sum), findings);
            }
        }
        if kind == FileKind::Pe {
            if let Some(m) = match_driver(&self.engine.drivers, data) {
                findings.push(driver_finding(&m, name, None));
            }
        }
        #[cfg(feature = "yara")]
        if let Some(y) = self.yara.as_mut() {
            match y.scan(data) {
                Ok(mut f) => findings.append(&mut f),
                Err(e) => findings.push(Finding::new(Level::Info, "yara.erro", "YARA não concluiu neste arquivo").detail(e)),
            }
        }
        // Nada achado no conteúdo: da próxima vez pula a parte cara.
        if findings.len() == name_findings {
            if let Some(c) = self.cache.as_mut() {
                if c.clean.len() < CleanCache::MAX {
                    c.clean.insert(sum);
                }
            }
        }
        (kind, hex(&sum), findings)
    }

    /// Analisa um arquivo. Erros de leitura voltam em `Err`.
    pub fn scan_file(&mut self, path: &Path) -> std::io::Result<FileReport> {
        let mut r = self.scan_file_raw(path)?;
        drop_expected(&path.to_string_lossy(), &mut r.findings);
        Ok(r)
    }

    fn scan_file_raw(&mut self, path: &Path) -> std::io::Result<FileReport> {
        let lim = &self.engine.limits;
        let name = file_name(path);
        // Abre primeiro e mede pelo handle: evita trocar o arquivo entre a
        // checagem e a leitura.
        let mut f = File::open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Ok(FileReport { path: path.into(), size: 0, kind: FileKind::Unknown, sha256: None, findings: vec![], note: Some("não é arquivo comum".into()) });
        }
        let size = meta.len();
        if size > lim.max_file_size {
            let findings = chameleon(&name, FileKind::Unknown);
            return Ok(FileReport { path: path.into(), size, kind: FileKind::Unknown, sha256: None, findings, note: Some("maior que o limite; não analisado".into()) });
        }
        if size <= lim.full_scan_size {
            let mut data = Vec::with_capacity(size as usize);
            // `take` garante o teto mesmo se o arquivo crescer durante a leitura.
            f.take(lim.full_scan_size + 1).read_to_end(&mut data)?;
            if data.len() as u64 > lim.full_scan_size {
                return Ok(FileReport { path: path.into(), size, kind: detect(&data), sha256: None, findings: chameleon(&name, detect(&data)), note: Some("arquivo cresceu durante a leitura; não analisado".into()) });
            }
            let (kind, sha, findings) = self.scan_bytes(&name, &data);
            return Ok(FileReport { path: path.into(), size: data.len() as u64, kind, sha256: Some(sha), findings, note: None });
        }
        // Grande: cabeçalho + SHA-256 em fluxo.
        let mut head = vec![0u8; 4096];
        let n = f.read(&mut head)?;
        head.truncate(n);
        drop(f);
        let kind = detect(&head);
        let mut findings = chameleon(&name, kind);
        let sum = crate::hash::sha256_file(path)?;
        if let Some(e) = self.engine.malware.by_file_hash(&sum) {
            findings.push(Finding::new(Level::Critical, "malware.hash", format!("Malware conhecido: {}", e.name)).fix("Apague ou envie para quarentena."));
        }
        if let Some(e) = self.engine.drivers.by_file_hash(&sum) {
            findings.push(Finding::new(Level::Medium, "driver.hash", format!("Driver vulnerável conhecido: {}", e.name)));
        }
        Ok(FileReport { path: path.into(), size, kind, sha256: Some(hex(&sum)), findings, note: Some("arquivo grande: só nome, tipo e hash".into()) })
    }

    /// Varre um arquivo ou uma pasta inteira. `on_file` recebe cada relatório;
    /// `on_error` recebe caminho + erro de leitura.
    pub fn scan_tree(&mut self, root: &Path, on_file: &mut dyn FnMut(&FileReport), on_error: &mut dyn FnMut(&Path, &std::io::Error)) -> Summary {
        let mut sum = Summary::default();
        let max_depth = self.engine.limits.max_depth;
        let max_files = self.engine.limits.max_files;
        // Pilha explícita: profundidade de pastas não vira profundidade de chamadas.
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
        while let Some((path, depth)) = stack.pop() {
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    sum.errors += 1;
                    on_error(&path, &e);
                    continue;
                }
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                sum.skipped += 1;
                continue;
            }
            if ft.is_dir() {
                if depth >= max_depth {
                    sum.skipped += 1;
                    continue;
                }
                match std::fs::read_dir(&path) {
                    Ok(rd) => {
                        let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
                        children.sort();
                        for c in children.into_iter().rev() {
                            stack.push((c, depth + 1));
                        }
                    }
                    Err(e) => {
                        sum.errors += 1;
                        on_error(&path, &e);
                    }
                }
                continue;
            }
            if !ft.is_file() {
                sum.skipped += 1;
                continue;
            }
            if sum.files >= max_files {
                sum.truncated = true;
                break;
            }
            match self.scan_file(&path) {
                Ok(rep) => {
                    sum.files += 1;
                    if rep.note.is_some() && rep.sha256.is_none() {
                        sum.skipped += 1;
                    }
                    if rep.worst().map(|l| l >= Level::Low).unwrap_or(false) {
                        sum.flagged += 1;
                    }
                    on_file(&rep);
                }
                Err(e) => {
                    sum.errors += 1;
                    on_error(&path, &e);
                }
            }
        }
        sum
    }
}

/// Achado lido de volta da saída `scan --json` (usado pela interface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonFinding {
    pub level: Level,
    /// Código estável do achado (ex.: "malware.hash").
    pub code: String,
    pub title: String,
    pub detail: String,
    pub fix: String,
}

/// Uma linha da saída `scan --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanLine {
    File { path: String, findings: Vec<JsonFinding> },
    /// Andamento: arquivos vistos e a soma dos tamanhos deles.
    Progress { files: u64, bytes: u64 },
    Summary(Summary),
}

/// Linha de andamento da saída `scan --json`.
pub fn progress_json(files: u64, bytes: u64) -> String {
    format!("{{\"progresso\":{{\"arquivos\":{files},\"bytes\":{bytes}}}}}")
}

/// Lê uma linha de `scan --json`. Linha que não é desse formato → `None`.
pub fn parse_scan_line(line: &str) -> Option<ScanLine> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if let Some(r) = v.get("resumo") {
        let n = |k: &str| r.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        return Some(ScanLine::Summary(Summary { files: n("arquivos"), flagged: n("com_achado"), skipped: n("pulados"), errors: n("erros"), truncated: r.get("interrompido").and_then(|x| x.as_bool()).unwrap_or(false) }));
    }
    if let Some(r) = v.get("progresso") {
        let n = |k: &str| r.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        return Some(ScanLine::Progress { files: n("arquivos"), bytes: n("bytes") });
    }
    let path = v.get("arquivo")?.as_str()?.to_string();
    let findings = v
        .get("achados")?
        .as_array()?
        .iter()
        .filter_map(|f| {
            let s = |k: &str| f.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            Some(JsonFinding { level: Level::parse(&s("nivel"))?, code: s("codigo"), title: s("titulo"), detail: s("detalhe"), fix: s("correcao") })
        })
        .collect();
    Some(ScanLine::File { path, findings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mb-scan-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn eicar() -> Vec<u8> {
        [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
    }

    fn run(engine: &Engine, root: &Path) -> (Summary, Vec<(String, Vec<&'static str>)>) {
        let mut seen = Vec::new();
        let mut s = engine.session();
        let sum = s.scan_tree(root, &mut |r| seen.push((file_name(&r.path), r.findings.iter().map(|f| f.code).collect())), &mut |_, _| {});
        (sum, seen)
    }

    #[test]
    fn lugares_onde_o_windows_cria_esses_nomes_nao_viram_alerta() {
        fn left(path: &str, code: &'static str) -> Vec<&'static str> {
            let mut v = vec![Finding::new(Level::Medium, code, "x"), Finding::new(Level::Critical, "malware.hash", "y")];
            drop_expected(path, &mut v);
            v.into_iter().map(|f| f.code).collect()
        }
        // Itens recentes do Windows e do Office.
        assert_eq!(left("C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\foto.jpg.lnk", "nome.extensao-dupla"), vec!["malware.hash"]);
        assert_eq!(left("C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Office\\Recent\\a.xlsx.LNK", "nome.extensao-dupla"), vec!["malware.hash"]);
        // Ícones guardados pelo Windows Installer.
        assert_eq!(left("C:\\Windows\\Installer\\{AC76BA86-1033-FF00-7760-BC15014EA700}\\_APIFile.ico", "camaleao.executavel"), vec!["malware.hash"]);
        // Fora desses lugares continua alertando.
        assert_eq!(left("C:\\Users\\a\\Downloads\\foto.jpg.lnk", "nome.extensao-dupla").len(), 2);
        assert_eq!(left("C:\\Users\\a\\Downloads\\Recent\\foto.jpg.lnk", "nome.extensao-dupla").len(), 2);
        assert_eq!(left("C:\\Users\\a\\Windows\\Installer\\{x}\\a.ico", "camaleao.executavel").len(), 2);
        assert_eq!(left("C:\\Windows\\Installer\\a.ico", "camaleao.executavel").len(), 2);
        // Em "Recentes", só o achado de extensão dupla sai.
        assert_eq!(left("C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\foto.jpg.lnk", "camaleao.executavel").len(), 2);
    }

    #[test]
    fn detecta_eicar_e_camaleao_e_deixa_limpos_em_paz() {
        let d = tmpdir("basico");
        fs::write(d.join("eicar.com"), eicar()).unwrap();
        fs::write(d.join("foto.jpg"), b"MZ\x90\x00 isto e um executavel").unwrap();
        fs::write(d.join("limpo.txt"), b"ola mundo").unwrap();
        fs::create_dir_all(d.join("sub/mais")).unwrap();
        fs::write(d.join("sub/mais/fatura.pdf.exe"), b"MZ....").unwrap();

        let (sum, seen) = run(&Engine::builtin(), &d);
        fs::remove_dir_all(&d).unwrap();

        assert_eq!(sum.files, 4);
        assert_eq!(sum.flagged, 3);
        assert_eq!(sum.errors, 0);
        let get = |n: &str| seen.iter().find(|(x, _)| x == n).unwrap().1.clone();
        assert_eq!(get("eicar.com"), vec!["malware.hash"]);
        assert_eq!(get("foto.jpg"), vec!["camaleao.executavel"]);
        assert_eq!(get("fatura.pdf.exe"), vec!["nome.extensao-dupla"]);
        assert!(get("limpo.txt").is_empty());
    }

    #[test]
    fn respeita_tamanho_maximo() {
        let d = tmpdir("limite");
        fs::write(d.join("grande.bin"), vec![0u8; 5000]).unwrap();
        fs::write(d.join("medio.bin"), vec![1u8; 2000]).unwrap();
        fs::write(d.join("pequeno.bin"), vec![2u8; 10]).unwrap();
        let mut e = Engine::builtin();
        e.limits.max_file_size = 4000;
        e.limits.full_scan_size = 1000;
        let mut notes = Vec::new();
        let mut s = e.session();
        let sum = s.scan_tree(&d, &mut |r| notes.push((file_name(&r.path), r.sha256.is_some(), r.note.is_some())), &mut |_, _| {});
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(sum.files, 3);
        assert_eq!(sum.skipped, 1);
        assert!(notes.contains(&("grande.bin".into(), false, true))); // pulado
        assert!(notes.contains(&("medio.bin".into(), true, true))); // só hash
        assert!(notes.contains(&("pequeno.bin".into(), true, false))); // completo
    }

    #[test]
    fn respeita_profundidade_e_numero_de_arquivos() {
        let d = tmpdir("prof");
        fs::create_dir_all(d.join("a/b/c")).unwrap();
        fs::write(d.join("r.txt"), b"1").unwrap();
        fs::write(d.join("a/1.txt"), b"1").unwrap();
        fs::write(d.join("a/b/2.txt"), b"1").unwrap();
        fs::write(d.join("a/b/c/3.txt"), b"1").unwrap();
        let mut e = Engine::builtin();
        e.limits.max_depth = 2; // raiz=0, a=1, b=2 (não entra em b)
        let (sum, seen) = run(&e, &d);
        assert_eq!(seen.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["1.txt", "r.txt"]);
        assert_eq!(sum.skipped, 1);

        let mut e = Engine::builtin();
        e.limits.max_files = 2;
        let (sum, seen) = run(&e, &d);
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(seen.len(), 2);
        assert!(sum.truncated);
    }

    #[cfg(unix)]
    #[test]
    fn nao_segue_link_simbolico() {
        let d = tmpdir("link");
        let fora = tmpdir("link-fora");
        fs::write(fora.join("eicar.com"), eicar()).unwrap();
        std::os::unix::fs::symlink(&fora, d.join("atalho")).unwrap();
        std::os::unix::fs::symlink(fora.join("eicar.com"), d.join("arq")).unwrap();
        let (sum, seen) = run(&Engine::builtin(), &d);
        fs::remove_dir_all(&d).unwrap();
        fs::remove_dir_all(&fora).unwrap();
        assert!(seen.is_empty());
        assert_eq!(sum.skipped, 2);
    }

    #[test]
    fn caminho_inexistente_conta_erro() {
        let (sum, seen) = run(&Engine::builtin(), Path::new("/nao/existe/mb"));
        assert_eq!((sum.files, sum.errors, seen.len()), (0, 1, 0));
    }

    #[test]
    fn driver_conhecido_e_detectado_em_qualquer_pasta() {
        use crate::pe::tests::pe_falso;
        let drv = pe_falso(b"driver da lista", b"CERT", 0);
        let h = hex(&sha256_bytes(&drv));
        let mut e = Engine::builtin();
        e.drivers = HashDb::parse(&format!("{h}\tvulnerable\tfalso.sys\n")).0;
        let mut s = e.session();
        let (kind, _, f) = s.scan_bytes("qualquer.sys", &drv);
        assert_eq!(kind, FileKind::Pe);
        assert_eq!(f.iter().map(|x| x.code).collect::<Vec<_>>(), vec!["driver.hash"]);
    }

    #[cfg(feature = "yara")]
    #[test]
    fn yara_entra_na_varredura() {
        let mut e = Engine::builtin();
        e.rules = Some(crate::yara::RuleSet::compile(&[("t".into(), r#"rule T { strings: $a = "MB-MARCADOR" condition: $a }"#.into())]).unwrap());
        let mut s = e.session();
        let (_, _, f) = s.scan_bytes("x.bin", b"...MB-MARCADOR...");
        assert_eq!(f.iter().map(|x| x.code).collect::<Vec<_>>(), vec!["yara"]);
        let (_, _, f) = s.scan_bytes("y.bin", b"nada");
        assert!(f.is_empty());
    }

    #[test]
    fn cache_por_conteudo_nao_esconde_malware() {
        let e = Engine::builtin();
        let mut s = e.session();
        s.cache = Some(CleanCache::new(e.fingerprint()));
        assert!(s.scan_bytes("a.txt", b"conteudo limpo").2.is_empty());
        assert!(s.scan_bytes("b.txt", b"conteudo limpo").2.is_empty());
        assert_eq!(s.cache.as_ref().unwrap().hits, 1);
        // Mesmo nome, conteúdo trocado por malware: o cache não ajuda o atacante.
        let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        assert_eq!(s.scan_bytes("a.txt", eicar.as_bytes()).2.len(), 1);
        assert_eq!(s.scan_bytes("a.txt", eicar.as_bytes()).2.len(), 1);
        // Conteúdo em cache mas com nome suspeito: o alerta de nome continua.
        assert_eq!(s.scan_bytes("fatura.pdf.exe", b"conteudo limpo").2.len(), 1);
        // Grava, relê; base diferente invalida tudo.
        let bytes = s.cache.as_ref().unwrap().to_bytes();
        assert_eq!(CleanCache::load(&bytes, e.fingerprint()).len(), 1);
        assert_eq!(CleanCache::load(&bytes, [9u8; 32]).len(), 0);
        assert_eq!(CleanCache::load(b"lixo", e.fingerprint()).len(), 0);
    }

    #[test]
    fn json_do_relatorio_e_valido_na_forma() {
        let r = FileReport { path: "a\"b".into(), size: 3, kind: FileKind::Pdf, sha256: None, findings: vec![Finding::new(Level::High, "x", "t")], note: None };
        let j = r.to_json();
        assert!(j.starts_with("{\"arquivo\":\"a\\\"b\",\"tamanho\":3,"));
        assert!(j.contains("\"sha256\":null"));
        assert!(j.ends_with("]}"));
    }

    #[test]
    fn linha_json_do_scan_volta_igual() {
        let r = FileReport { path: "C:\\Users\\a\\x \"y\".jpg".into(), size: 3, kind: FileKind::Pe, sha256: None, note: None, findings: vec![Finding::new(Level::High, "camaleao", "Arquivo disfarçado").detail("linha 1\nlinha 2").fix("apague")] };
        let ScanLine::File { path, findings } = parse_scan_line(&r.to_json()).unwrap() else { panic!("esperava arquivo") };
        assert_eq!(path, "C:\\Users\\a\\x \"y\".jpg");
        assert_eq!(findings, vec![JsonFinding { level: Level::High, code: "camaleao".into(), title: "Arquivo disfarçado".into(), detail: "linha 1\nlinha 2".into(), fix: "apague".into() }]);
        let s = parse_scan_line("{\"resumo\":{\"arquivos\":10,\"com_achado\":1,\"pulados\":2,\"erros\":0,\"interrompido\":false}}").unwrap();
        assert_eq!(s, ScanLine::Summary(Summary { files: 10, flagged: 1, skipped: 2, errors: 0, truncated: false }));
        assert_eq!(parse_scan_line("texto solto"), None);
        assert_eq!(parse_scan_line(&progress_json(12, 3456)), Some(ScanLine::Progress { files: 12, bytes: 3456 }));
    }
}
