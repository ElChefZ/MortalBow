//! Plataforma de Filtragem do Windows (WFP), em modo usuário.
//!
//! Recebe o plano de `mb_core::fw::plan` e deixa o Windows igual a ele:
//! apaga os filtros nossos que sobraram, cria os que faltam. Tudo dentro de
//! uma transação: ou aplica inteiro, ou não muda nada.
//!
//! Os filtros são PERSISTENTES: quem aplica é o serviço de filtragem do
//! próprio Windows, então continuam valendo com o MortalBow parado ou morto.

use crate::wide;
use mb_core::fw::{Action, Cidr, Cond, FilterSpec, Layer};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

const PROVIDER: GUID = GUID::from_u128(0x8f2a4c1e_6b3d_4f7a_9c21_d5e8a7b3c601);
const SUBLAYER: GUID = GUID::from_u128(0x8f2a4c1e_6b3d_4f7a_9c21_d5e8a7b3c602);
const RPC_C_AUTHN_DEFAULT: u32 = 0xffff_ffff;
const E_ALREADY_EXISTS: u32 = 0x8032_0009;
const E_NOT_FOUND: u32 = 0x8032_0003;
const E_IN_USE: u32 = 0x8032_000A;

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Engine, String> {
        let mut h = HANDLE::default();
        // SAFETY: `h` recebe o handle; os demais parâmetros são opcionais/nulos.
        let r = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_DEFAULT, None, None, &mut h) };
        if r != 0 {
            return Err(format!("não abri o motor de filtragem (erro 0x{r:08X}). Precisa de administrador."));
        }
        Ok(Engine(h))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: handle válido, fechado uma única vez.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn ensure_base(e: &Engine) -> Result<(), String> {
    let mut name = wide("MortalBow");
    let mut desc = wide("Filtros do MortalBow");
    let provider = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) }, flags: FWPM_PROVIDER_FLAG_PERSISTENT, ..Default::default() };
    // SAFETY: `provider` e as strings apontadas vivem até o fim da chamada.
    let r = unsafe { FwpmProviderAdd0(e.0, &provider, None) };
    if r != 0 && r != E_ALREADY_EXISTS {
        return Err(format!("não registrei o provedor (erro 0x{r:08X})"));
    }
    let mut pk = PROVIDER;
    let sub = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) }, flags: FWPM_SUBLAYER_FLAG_PERSISTENT, providerKey: &mut pk, weight: 0x7fff, ..Default::default() };
    // SAFETY: idem; `pk` vive até o fim da chamada.
    let r = unsafe { FwpmSubLayerAdd0(e.0, &sub, None) };
    if r != 0 && r != E_ALREADY_EXISTS {
        return Err(format!("não registrei a subcamada (erro 0x{r:08X})"));
    }
    Ok(())
}

/// GUIDs dos filtros que pertencem ao nosso provedor.
fn our_filters(e: &Engine) -> Result<Vec<GUID>, String> {
    let mut en = HANDLE::default();
    // SAFETY: sem modelo (lista todos); `en` recebe o handle de enumeração.
    let r = unsafe { FwpmFilterCreateEnumHandle0(e.0, None, &mut en) };
    if r != 0 {
        return Err(format!("não listei os filtros (erro 0x{r:08X})"));
    }
    let mut out = Vec::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut n = 0u32;
        // SAFETY: a API aloca `entries` (vetor de `n` ponteiros), liberado abaixo.
        let r = unsafe { FwpmFilterEnum0(e.0, en, 256, &mut entries, &mut n) };
        if r != 0 || entries.is_null() {
            break;
        }
        for i in 0..n as usize {
            // SAFETY: `entries` tem `n` ponteiros válidos enquanto não for liberado.
            let f = unsafe { &**entries.add(i) };
            // SAFETY: `providerKey` é nulo ou aponta para um GUID válido.
            if !f.providerKey.is_null() && unsafe { *f.providerKey } == PROVIDER {
                out.push(f.filterKey);
            }
        }
        // SAFETY: libera a memória que a API alocou para `entries`.
        unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void) };
        if n < 256 {
            break;
        }
    }
    // SAFETY: fecha o handle de enumeração aberto acima.
    unsafe {
        FwpmFilterDestroyEnumHandle0(e.0, en);
    }
    Ok(out)
}

fn layer_guid(l: Layer) -> GUID {
    match l {
        Layer::OutV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::OutV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::InV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::InV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

fn spec_guid(s: &FilterSpec) -> GUID {
    GUID::from_u128(u128::from_be_bytes(s.key))
}

/// Cria um filtro. `Err` traz o motivo (ex.: executável não existe).
fn add_filter(e: &Engine, s: &FilterSpec) -> Result<(), String> {
    let mut name = wide(&s.name);
    let mut pk = PROVIDER;

    // Dados que as condições apontam: precisam viver até FwpmFilterAdd0 voltar.
    let mut v4 = FWP_V4_ADDR_AND_MASK::default();
    let mut v6 = FWP_V6_ADDR_AND_MASK::default();
    let mut sys_name: Vec<u16> = Vec::new();
    let mut sys_blob = FWP_BYTE_BLOB::default();
    let mut app_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();

    let mut v4s: Vec<FWP_V4_ADDR_AND_MASK> = Vec::new();
    let mut v6s: Vec<FWP_V6_ADDR_AND_MASK> = Vec::new();

    let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    match &s.cond {
        Cond::RemoteSet(list) => {
            // Condições com o mesmo campo são combinadas com "ou" pelo Windows.
            // Os vetores são preenchidos por inteiro ANTES de guardar ponteiros
            // para os itens: depois disso não crescem mais.
            for c in list {
                match c {
                    Cidr::V4 { addr, prefix } => v4s.push(FWP_V4_ADDR_AND_MASK { addr: *addr, mask: Cidr::v4_mask(*prefix) }),
                    Cidr::V6 { addr, prefix } => v6s.push(FWP_V6_ADDR_AND_MASK { addr: *addr, prefixLength: *prefix }),
                }
            }
            for m in v4s.iter_mut() {
                conds.push(FWPM_FILTER_CONDITION0 { fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: FWP_MATCH_EQUAL, conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_V4_ADDR_MASK, Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: m } } });
            }
            for m in v6s.iter_mut() {
                conds.push(FWPM_FILTER_CONDITION0 { fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: FWP_MATCH_EQUAL, conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_V6_ADDR_MASK, Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: m } } });
            }
        }
        Cond::Proto { proto, local_port } => {
            conds.push(FWPM_FILTER_CONDITION0 { fieldKey: FWPM_CONDITION_IP_PROTOCOL, matchType: FWP_MATCH_EQUAL, conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *proto } } });
            if let Some(port) = local_port {
                conds.push(FWPM_FILTER_CONDITION0 { fieldKey: FWPM_CONDITION_IP_LOCAL_PORT, matchType: FWP_MATCH_EQUAL, conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port } } });
            }
        }
        Cond::All => {}
        Cond::Loopback => conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT32, Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK } },
        }),
        Cond::Remote(c) => {
            let (ty, val) = match c {
                Cidr::V4 { addr, prefix } => {
                    v4 = FWP_V4_ADDR_AND_MASK { addr: *addr, mask: Cidr::v4_mask(*prefix) };
                    (FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut v4 })
                }
                Cidr::V6 { addr, prefix } => {
                    v6 = FWP_V6_ADDR_AND_MASK { addr: *addr, prefixLength: *prefix };
                    (FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut v6 })
                }
            };
            conds.push(FWPM_FILTER_CONDITION0 { fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: FWP_MATCH_EQUAL, conditionValue: FWP_CONDITION_VALUE0 { r#type: ty, Anonymous: val } });
        }
        Cond::App(path) => {
            let blob: *mut FWP_BYTE_BLOB = if path == "System" {
                // Tráfego do kernel: o identificador é o texto "System" em UTF-16.
                sys_name = wide("System");
                sys_blob = FWP_BYTE_BLOB { size: (sys_name.len() * 2) as u32, data: sys_name.as_mut_ptr().cast() };
                &mut sys_blob
            } else {
                let w = wide(path);
                // SAFETY: `w` termina em zero; a API aloca `app_blob`, liberado no fim.
                let r = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(w.as_ptr()), &mut app_blob) };
                if r != 0 || app_blob.is_null() {
                    return Err(format!("executável não encontrado: {path}"));
                }
                app_blob
            };
            conds.push(FWPM_FILTER_CONDITION0 { fieldKey: FWPM_CONDITION_ALE_APP_ID, matchType: FWP_MATCH_EQUAL, conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_BYTE_BLOB_TYPE, Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob } } });
        }
    }

    let filter = FWPM_FILTER0 {
        filterKey: spec_guid(s),
        displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() },
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        providerKey: &mut pk,
        layerKey: layer_guid(s.layer),
        subLayerKey: SUBLAYER,
        weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: s.weight.min(15) } },
        numFilterConditions: conds.len() as u32,
        filterCondition: if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() },
        action: FWPM_ACTION0 { r#type: if s.action == Action::Block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT }, ..Default::default() },
        ..Default::default()
    };
    // SAFETY: `filter` e tudo que ele aponta (nome, condições, máscaras, blobs,
    // `pk`) estão vivos neste escopo até a chamada voltar.
    let r = unsafe { FwpmFilterAdd0(e.0, &filter, None, None) };
    if !app_blob.is_null() {
        // SAFETY: libera o blob alocado por FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0(&mut app_blob as *mut _ as *mut *mut c_void) };
    }
    // Mantém vivos até aqui os buffers referenciados por ponteiro.
    let _ = (&v4, &v6, &v4s, &v6s, &sys_name, &sys_blob);
    if r != 0 && r != E_ALREADY_EXISTS {
        return Err(format!("erro 0x{r:08X}"));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct ApplyReport {
    pub added: usize,
    pub removed: usize,
    pub kept: usize,
    /// Filtros que não entraram, com o motivo.
    pub skipped: Vec<String>,
}

/// Deixa os filtros do Windows iguais ao plano.
pub fn apply(plan: &[FilterSpec]) -> Result<ApplyReport, String> {
    let e = Engine::open()?;
    ensure_base(&e)?;
    let existing: HashSet<u128> = our_filters(&e)?.iter().map(|g| g.to_u128()).collect();
    let wanted: HashMap<u128, &FilterSpec> = plan.iter().map(|s| (u128::from_be_bytes(s.key), s)).collect();

    // SAFETY: handle válido; a transação é confirmada ou abortada abaixo.
    let r = unsafe { FwpmTransactionBegin0(e.0, 0) };
    if r != 0 {
        return Err(format!("não iniciei a transação (erro 0x{r:08X})"));
    }
    let mut rep = ApplyReport::default();
    for k in existing.iter().filter(|k| !wanted.contains_key(k)) {
        let g = GUID::from_u128(*k);
        // SAFETY: `g` vive durante a chamada.
        let r = unsafe { FwpmFilterDeleteByKey0(e.0, &g) };
        if r == 0 || r == E_NOT_FOUND {
            rep.removed += 1;
        } else {
            // SAFETY: desfaz tudo o que a transação fez.
            unsafe { FwpmTransactionAbort0(e.0) };
            return Err(format!("não removi um filtro antigo (erro 0x{r:08X}); nada foi alterado"));
        }
    }
    // Ordem estável: mesma entrada, mesma sequência de chamadas.
    let mut to_add: Vec<&FilterSpec> = plan.iter().filter(|s| !existing.contains(&u128::from_be_bytes(s.key))).collect();
    to_add.sort_by_key(|s| s.key);
    for s in to_add {
        match add_filter(&e, s) {
            Ok(()) => rep.added += 1,
            Err(why) => rep.skipped.push(format!("{}: {why}", s.name)),
        }
    }
    rep.kept = wanted.keys().filter(|k| existing.contains(k)).count();
    // SAFETY: confirma a transação aberta acima.
    let r = unsafe { FwpmTransactionCommit0(e.0) };
    if r != 0 {
        return Err(format!("não confirmei a transação (erro 0x{r:08X}); nada foi alterado"));
    }
    Ok(rep)
}

/// Quantos filtros nossos existem agora.
pub fn count() -> Result<usize, String> {
    let e = Engine::open()?;
    Ok(our_filters(&e)?.len())
}

/// Remove todos os filtros, a subcamada e o provedor (desinstalação).
pub fn remove_all() -> Result<usize, String> {
    let e = Engine::open()?;
    let ours = our_filters(&e)?;
    let mut n = 0;
    for g in &ours {
        // SAFETY: `g` vive durante a chamada.
        if unsafe { FwpmFilterDeleteByKey0(e.0, g) } == 0 {
            n += 1;
        }
    }
    // SAFETY: chaves constantes; "não existe" e "em uso" são tolerados.
    let r1 = unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUBLAYER) };
    let r2 = unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER) };
    for r in [r1, r2] {
        if r != 0 && r != E_NOT_FOUND && r != E_IN_USE && r != 0x8032_0008 && r != 0x8032_0005 {
            return Err(format!("filtros removidos, mas a limpeza final falhou (erro 0x{r:08X})"));
        }
    }
    Ok(n)
}
