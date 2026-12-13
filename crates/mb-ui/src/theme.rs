//! Aparência e componentes da interface.
//!
//! Vidro fosco sobre um fundo desfocado: cartões translúcidos com contorno
//! claro e sombra suave, linhas em pílulas, barra lateral flutuante, títulos
//! grandes e leves. Tudo cabe na janela: cartões posicionados por retângulo
//! (nada empurra nada para fora) e listas com página em vez de rolagem.
//!
//! O egui não desfoca o que está atrás de uma superfície. O efeito vem de o
//! fundo já ser uma imagem desfocada: o translúcido por cima lê como fosco.
//!
//! Tudo que é cor, raio ou espaçamento sai daqui (tokens).

use eframe::egui::{self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Layout, Pos2, Rect, RichText, Sense, Shape, Stroke, StrokeKind, Vec2};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

pub use mb_core::i18n::{tr, trs};

/// Traduz qualquer texto (literal, `String`, `&String`) para mostrar na tela.
pub fn t(text: impl AsRef<str>) -> String {
    trs(text.as_ref())
}

// ---------- tokens ----------

pub struct Palette {
    /// Cor de fundo se a imagem não cobrir.
    pub bg: Color32,
    /// Cartão de vidro, o contorno claro e a sombra.
    pub glass: Color32,
    pub glass_border: Color32,
    pub shadow: Color32,
    /// Pílula de linha e de controle; e sob o cursor.
    pub fill: Color32,
    pub fill_hover: Color32,
    /// Folhas e avisos (opacos, para leitura).
    pub elevated: Color32,
    pub separator: Color32,
    pub label: Color32,
    pub label2: Color32,
    pub label3: Color32,
    /// Destaque em texto e ícones.
    pub tint: Color32,
    /// Botão principal, item escolhido na barra, e o texto sobre eles.
    pub accent: Color32,
    pub on_accent: Color32,
    /// Estado: cor de preenchimento e cor de texto com contraste.
    pub green: Color32,
    pub green_text: Color32,
    pub orange: Color32,
    pub orange_text: Color32,
    pub red: Color32,
    pub red_text: Color32,
    pub blue: Color32,
    pub purple: Color32,
    pub gray: Color32,
    pub gold: Color32,
    pub scrim: Color32,
    pub switch_off: Color32,
    pub segment: Color32,
    /// Tema escuro (texto claro sobre vidro escuro)?
    pub dark: bool,
    /// Cores do fundo em movimento, já ajustadas para o texto ler bem por cima.
    pub blobs: [Color32; 4],
}

/// A curvatura de canto do MortalBow. Tudo usa este mesmo raio: cartões,
/// folhas, barra lateral, linhas, botões, pílulas e blocos. Peças mais baixas
/// que o dobro dele ficam com o raio possível (metade da altura), e uma peça
/// encaixada dentro de outra desconta o respiro (`rr_in`).
pub const R: u8 = 14;
pub const R_CARD: u8 = R;
pub const R_CONTROL: u8 = R;
pub const R_SHEET: u8 = R;

/// Raio padrão para uma peça com a altura (ou o menor lado) dada.
pub fn rr(side: f32) -> CornerRadius {
    CornerRadius::same((R as f32).min(side / 2.0).round() as u8)
}

/// Raio de uma peça encaixada a `gap` pixels de dentro de outra de raio `R`.
pub fn rr_in(gap: f32, side: f32) -> CornerRadius {
    CornerRadius::same(((R as f32 - gap).max(4.0)).min(side / 2.0).round() as u8)
}
/// Respiro interno dos cartões, espaço entre cartões e margem da página.
pub const PAD: f32 = 18.0;
pub const GAP: f32 = 18.0;
pub const PAGE: i8 = 22;
/// Altura de linha de lista e de botão principal.
pub const ROW: f32 = 54.0;
/// Fundo de botão que apaga ou remove (branco por cima, com contraste).
pub const DESTRUCTIVE: Color32 = Color32::from_rgb(200, 36, 36);

// ---------- temas ----------

/// Um tema: quatro cores de base e como usá-las.
pub struct ThemeSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub dark: bool,
    /// As quatro cores da paleta, como aparecem no seletor.
    pub colors: [u32; 4],
    /// Tema escuro: o tom mais profundo (base dos cartões).
    /// Tema claro: a cor do texto.
    pub ink: u32,
    /// Cor de destaque (botão principal, seleção, ícones).
    pub accent: u32,
}

/// O primeiro é o padrão.
pub const THEMES: [ThemeSpec; 10] = [
    ThemeSpec { id: "ocean", name: "Ocean Depths", dark: true, colors: [0xD7F9EE, 0x36D9C6, 0x0D7F7B, 0x062A4A], ink: 0x062A4A, accent: 0x36D9C6 },
    ThemeSpec { id: "mint", name: "Mint Breeze", dark: false, colors: [0xE8FFF1, 0xB8F2D6, 0x3ED3A4, 0x0E8F6E], ink: 0x0D3F35, accent: 0x0E8F6E },
    ThemeSpec { id: "aurora", name: "Aurora Blend", dark: false, colors: [0xFFE3E8, 0xE7D6FF, 0xC6CFFF, 0x8EB7FF], ink: 0x3D2F5C, accent: 0x6F86F2 },
    ThemeSpec { id: "coral", name: "Coral Velvet", dark: false, colors: [0xFFF3E6, 0xFFC6A8, 0xFF7B6B, 0xB14E3C], ink: 0x5A2218, accent: 0xB14E3C },
    ThemeSpec { id: "serene", name: "Serene Mist", dark: false, colors: [0xB9D8FF, 0xD8C5FF, 0xD8F8E7, 0xE6E9F0], ink: 0x33365C, accent: 0x7E8FEA },
    ThemeSpec { id: "olive", name: "Earthy Olive", dark: true, colors: [0x3E4A22, 0x9BAF88, 0xE8D9C1, 0x8B5E3C], ink: 0x2C3518, accent: 0xB9CC98 },
    ThemeSpec { id: "sunset", name: "Sunset Drift", dark: true, colors: [0xFFD8B4, 0xE76A3C, 0xC0809B, 0x4B2145], ink: 0x4B2145, accent: 0xF08A5E },
    ThemeSpec { id: "ivory", name: "Ivory Taupe", dark: false, colors: [0xFAF6EC, 0xE6D8C8, 0xA89A8C, 0x3A3732], ink: 0x3A3732, accent: 0x6E5D4E },
    ThemeSpec { id: "arctic", name: "Arctic Bloom", dark: false, colors: [0xE6FBFF, 0x7EE6FF, 0x2861FF, 0xC9A6FF], ink: 0x2B2A5E, accent: 0x2861FF },
    ThemeSpec { id: "terracotta", name: "Terracotta Dusk", dark: true, colors: [0xFFE6D9, 0xFF8A6B, 0xC85A49, 0x5B2E56], ink: 0x5B2E56, accent: 0xFF8A6B },
];

pub fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

/// Mistura de duas cores opacas (t = 0 dá `a`, t = 1 dá `b`).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t.clamp(0.0, 1.0)).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

/// Luminância relativa (WCAG).
pub fn lum(c: Color32) -> f32 {
    let f = |v: u8| {
        let x = v as f32 / 255.0;
        if x <= 0.04045 {
            x / 12.92
        } else {
            ((x + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
}

/// Contraste entre duas cores opacas (WCAG): 1 a 21.
pub fn contrast(a: Color32, b: Color32) -> f32 {
    let (x, y) = (lum(a), lum(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

fn alpha(c: Color32, a: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (a.clamp(0.0, 1.0) * 255.0).round() as u8)
}

/// Leva `c` na direção de `toward` até a condição valer (no máximo 40 passos).
fn until(mut c: Color32, toward: Color32, ok: impl Fn(Color32) -> bool) -> Color32 {
    for _ in 0..40 {
        if ok(c) {
            break;
        }
        c = mix(c, toward, 0.08);
    }
    c
}

/// Monta todas as cores da interface a partir das quatro do tema. O contraste
/// do texto é garantido aqui, contra o pior ponto do fundo em movimento.
pub fn derive(t: &ThemeSpec) -> Palette {
    let cols = t.colors.map(rgb);
    let lightest = *cols.iter().max_by(|a, b| lum(**a).total_cmp(&lum(**b))).unwrap_or(&cols[0]);
    let (white, black) = (Color32::WHITE, Color32::BLACK);
    if t.dark {
        let base = rgb(t.ink);
        let bg = mix(base, black, 0.52);
        let card = mix(base, black, 0.40);
        let elevated = mix(base, black, 0.24);
        let label = mix(lightest, white, 0.35);
        // O fundo nunca passa de um tom escuro: há texto direto sobre ele.
        let blobs = cols.map(|c| until(c, bg, |x| lum(x) <= 0.115));
        let worst = *blobs.iter().max_by(|a, b| lum(**a).total_cmp(&lum(**b))).unwrap_or(&bg);
        let label3 = until(mix(label, card, 0.42), label, |x| contrast(x, mix(worst, card, 0.62)) >= 4.6);
        let label2 = until(mix(label, card, 0.26), label, |x| contrast(x, worst) >= 4.6 && contrast(x, mix(worst, card, 0.62)) >= 5.5);
        let mut accent = until(rgb(t.accent), white, |x| contrast(x, mix(worst, card, 0.62)) >= 4.6);
        let dark_ink = mix(base, black, 0.45);
        accent = until(accent, white, |x| contrast(x, dark_ink) >= 4.6);
        Palette {
            bg,
            glass: alpha(card, 0.62),
            glass_border: alpha(lightest, 0.13),
            shadow: Color32::from_rgba_premultiplied(0, 0, 0, 70),
            fill: alpha(white, 0.075),
            fill_hover: alpha(white, 0.145),
            elevated,
            separator: mix(elevated, label, 0.16),
            label,
            label2,
            label3,
            tint: accent,
            accent,
            on_accent: dark_ink,
            green: Color32::from_rgb(61, 217, 160),
            green_text: Color32::from_rgb(98, 228, 181),
            orange: Color32::from_rgb(245, 170, 50),
            orange_text: Color32::from_rgb(250, 190, 96),
            red: Color32::from_rgb(244, 98, 98),
            red_text: Color32::from_rgb(255, 134, 134),
            blue: accent,
            purple: mix(accent, lightest, 0.45),
            gray: mix(card, label, 0.42),
            gold: Color32::from_rgb(222, 186, 98),
            scrim: Color32::from_rgba_premultiplied(0, 0, 0, 140),
            switch_off: mix(elevated, label, 0.22),
            segment: mix(elevated, label, 0.26),
            dark: true,
            blobs,
        }
    } else {
        let ink = rgb(t.ink);
        let card = mix(lightest, white, 0.72);
        let elevated = mix(lightest, white, 0.84);
        // O fundo nunca passa de um tom claro: há texto direto sobre ele.
        let blobs = cols.map(|c| until(c, white, |x| lum(x) >= 0.56));
        let worst = *blobs.iter().min_by(|a, b| lum(**a).total_cmp(&lum(**b))).unwrap_or(&card);
        let under = mix(worst, card, 0.5);
        let label3 = until(mix(ink, card, 0.36), ink, |x| contrast(x, under) >= 4.6);
        let label2 = until(mix(ink, card, 0.24), ink, |x| contrast(x, worst) >= 4.6 && contrast(x, under) >= 5.5);
        let accent = until(rgb(t.accent), ink, |x| contrast(x, white) >= 4.6 && contrast(x, under) >= 4.6);
        Palette {
            bg: lightest,
            glass: alpha(card, 0.5),
            glass_border: alpha(white, 0.78),
            shadow: alpha(ink, 0.12),
            fill: alpha(white, 0.55),
            fill_hover: alpha(white, 0.82),
            elevated,
            separator: mix(elevated, ink, 0.14),
            label: ink,
            label2,
            label3,
            tint: accent,
            accent,
            on_accent: white,
            green: Color32::from_rgb(31, 169, 113),
            green_text: Color32::from_rgb(11, 104, 68),
            orange: Color32::from_rgb(224, 138, 0),
            orange_text: Color32::from_rgb(140, 78, 0),
            red: Color32::from_rgb(224, 72, 61),
            red_text: Color32::from_rgb(170, 32, 26),
            blue: accent,
            purple: mix(accent, ink, 0.35),
            gray: mix(card, ink, 0.5),
            gold: Color32::from_rgb(176, 124, 24),
            scrim: alpha(mix(ink, black, 0.4), 0.3),
            switch_off: mix(elevated, ink, 0.22),
            segment: white,
            dark: false,
            blobs,
        }
    }
}

static CURRENT: AtomicUsize = AtomicUsize::new(0);
/// Tema cujo estilo já foi aplicado ao egui (usize::MAX = nenhum).
static APPLIED: AtomicUsize = AtomicUsize::new(usize::MAX);
static PALETTES: OnceLock<Vec<Palette>> = OnceLock::new();

pub fn c() -> &'static Palette {
    let all = PALETTES.get_or_init(|| THEMES.iter().map(derive).collect());
    &all[CURRENT.load(Ordering::Relaxed).min(all.len() - 1)]
}

/// Índice do tema em uso.
pub fn current() -> usize {
    CURRENT.load(Ordering::Relaxed)
}

/// Índice do tema pelo identificador gravado (`"ocean"`, `"mint"`...).
#[allow(dead_code)] // o instalador usa sempre o padrão
pub fn index_of(id: &str) -> Option<usize> {
    THEMES.iter().position(|t| t.id == id.trim())
}

/// Troca o tema. O estilo é reaplicado no próximo `sync`.
#[allow(dead_code)]
pub fn set_theme(i: usize) {
    CURRENT.store(i.min(THEMES.len() - 1), Ordering::Relaxed);
}

/// Chame no início de cada quadro: aplica o tema escolhido quando ele muda.
pub fn sync(ctx: &egui::Context) {
    let cur = current();
    if APPLIED.swap(cur, Ordering::Relaxed) != cur {
        let p = c();
        ctx.set_theme(if p.dark { egui::ThemePreference::Dark } else { egui::ThemePreference::Light });
        ctx.style_mut_of(egui::Theme::Dark, |s| style(s, p));
        ctx.style_mut_of(egui::Theme::Light, |s| style(s, p));
        ctx.request_repaint();
    }
}

// Inter (SIL Open Font License), reduzida aos caracteres latinos. Embutida para
// o texto ficar igual em qualquer computador.
const F_REGULAR: &[u8] = include_bytes!("../../../assets/fontes/Inter-Regular.ttf");
const F_MEDIUM: &[u8] = include_bytes!("../../../assets/fontes/Inter-Medium.ttf");
const F_SEMIBOLD: &[u8] = include_bytes!("../../../assets/fontes/Inter-SemiBold.ttf");
const F_LIGHT: &[u8] = include_bytes!("../../../assets/fontes/InterDisplay-Light.ttf");

fn family(name: &str) -> FontFamily {
    FontFamily::Name(name.into())
}

/// Escala tipográfica. Tudo que é texto sai de uma destas funções.
pub fn f_regular(size: f32) -> FontId {
    FontId::proportional(size)
}
pub fn f_medium(size: f32) -> FontId {
    FontId::new(size, family("medium"))
}
pub fn f_semibold(size: f32) -> FontId {
    FontId::new(size, family("semibold"))
}
pub fn f_light(size: f32) -> FontId {
    FontId::new(size, family("light"))
}

/// Título grande e leve (o estado em destaque).
pub fn display(text: &str, size: f32) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text).font(f_light(size)).color(c().label)
}

/// Texto de título (peso semibold).
pub fn sb(text: &str, size: f32) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text).font(f_semibold(size)).color(c().label)
}

/// Texto de botão e de rótulo com peso médio.
pub fn md(text: &str, size: f32) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text).font(f_medium(size)).color(c().label)
}

fn fonts(ctx: &egui::Context) {
    let mut defs = egui::FontDefinitions::default();
    let fallback = defs.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    for (name, data) in [("inter", F_REGULAR), ("inter-medium", F_MEDIUM), ("inter-semibold", F_SEMIBOLD), ("inter-light", F_LIGHT)] {
        defs.font_data.insert(name.to_string(), std::sync::Arc::new(egui::FontData::from_static(data)));
    }
    // Cada peso tem a Inter regular e as fontes embutidas do egui como reserva
    // (símbolos que a Inter reduzida não tem).
    let chain = |first: &str| -> Vec<String> {
        let mut v = vec![first.to_string(), "inter".to_string()];
        v.extend(fallback.iter().cloned());
        v.dedup();
        v
    };
    defs.families.insert(FontFamily::Proportional, chain("inter"));
    defs.families.insert(family("medium"), chain("inter-medium"));
    defs.families.insert(family("semibold"), chain("inter-semibold"));
    defs.families.insert(family("light"), chain("inter-light"));
    ctx.set_fonts(defs);
}

fn style(s: &mut egui::Style, p: &Palette) {
    let v = &mut s.visuals;
    v.panel_fill = p.bg;
    v.window_fill = p.elevated;
    v.extreme_bg_color = p.fill;
    v.faint_bg_color = p.fill;
    v.hyperlink_color = p.tint;
    v.selection.bg_fill = p.accent.gamma_multiply(0.45);
    v.selection.stroke = Stroke::new(1.0, p.label);
    let r = CornerRadius::same(R_CONTROL);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.label2);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.separator);
    v.widgets.noninteractive.corner_radius = r;
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = r;
        w.fg_stroke = Stroke::new(1.0, p.label);
        w.bg_stroke = Stroke::NONE;
        w.expansion = 0.0;
    }
    v.widgets.inactive.weak_bg_fill = p.fill;
    v.widgets.inactive.bg_fill = p.fill;
    v.widgets.hovered.weak_bg_fill = p.fill_hover;
    v.widgets.hovered.bg_fill = p.fill_hover;
    v.widgets.active.weak_bg_fill = p.fill_hover;
    v.widgets.active.bg_fill = p.fill_hover;
    v.widgets.open.weak_bg_fill = p.fill_hover;
    s.spacing.item_spacing = Vec2::new(8.0, 6.0);
    s.spacing.button_padding = Vec2::new(16.0, 0.0);
    s.spacing.interact_size.y = 36.0;
    // Barra de rolagem sempre visível e larga o bastante para arrastar. Só
    // aparece quando a janela fica menor que o mínimo de uma tela.
    let mut scroll = egui::style::ScrollStyle::solid();
    scroll.bar_width = 10.0;
    s.spacing.scroll = scroll;
    s.animation_time = 0.16;
    s.text_styles.insert(egui::TextStyle::Body, f_regular(14.0));
    s.text_styles.insert(egui::TextStyle::Button, f_medium(13.5));
    s.text_styles.insert(egui::TextStyle::Heading, f_semibold(22.0));
    s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(12.5));
    s.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(12.5));
}

pub fn apply(ctx: &egui::Context) {
    fonts(ctx);
    // Fora do Windows (onde só serve para conferir as telas), dá para forçar o tema.
    #[cfg(not(windows))]
    if let Some(i) = std::env::var("MORTALBOW_UI_TEMA").ok().and_then(|v| index_of(&v)) {
        set_theme(i);
    }
    APPLIED.store(usize::MAX, Ordering::Relaxed);
    sync(ctx);
}

// ---------- fundo em movimento ----------

const BW: usize = 72;
const BH: usize = 45;

/// Fundo da janela: manchas de cor do tema que se movem devagar, com uma
/// dobra de luz em curva. É calculado pequeno e ampliado (fica desfocado).
pub struct Backdrop {
    tex: Option<egui::TextureHandle>,
    drawn_at: f64,
    theme: usize,
    phase: f32,
}

impl Default for Backdrop {
    fn default() -> Self {
        // Fase inicial fixa: a primeira imagem já nasce bem distribuída.
        Backdrop { tex: None, drawn_at: 0.0, theme: usize::MAX, phase: 40.0 }
    }
}

fn backdrop_image(p: &Palette, t: f32) -> egui::ColorImage {
    let f = |c: Color32| [c.r() as f32, c.g() as f32, c.b() as f32];
    // (velocidade x, velocidade y, fase x, fase y) de cada mancha.
    const K: [(f32, f32, f32, f32); 4] = [(0.21, 0.16, 0.0, 1.3), (0.13, 0.22, 2.1, 0.4), (0.17, 0.11, 4.0, 2.6), (0.10, 0.19, 5.2, 3.9)];
    let centers: Vec<(f32, f32)> = K.iter().map(|(fx, fy, px, py)| (0.5 + 0.42 * (t * fx + px).sin(), 0.5 + 0.40 * (t * fy + py).cos())).collect();
    let blobs: Vec<[f32; 3]> = p.blobs.iter().map(|c| f(*c)).collect();
    let bg = f(p.bg);
    // A dobra puxa para o tom mais luminoso permitido no tema.
    let ridge = if p.dark { f(*p.blobs.iter().max_by(|a, b| lum(**a).total_cmp(&lum(**b))).unwrap_or(&p.bg)) } else { [255.0, 255.0, 255.0] };
    let sway = 0.35 * (t * 0.09).sin();
    let mut px = Vec::with_capacity(BW * BH);
    for y in 0..BH {
        let v = (y as f32 + 0.5) / BH as f32;
        for x in 0..BW {
            let u = (x as f32 + 0.5) / BW as f32;
            let (mut acc, mut sum) = ([bg[0] * 0.30, bg[1] * 0.30, bg[2] * 0.30], 0.30);
            for (i, (cx, cy)) in centers.iter().enumerate() {
                let d2 = (u - cx) * (u - cx) + (v - cy) * (v - cy);
                let wgt = (-d2 / (2.0 * 0.30 * 0.30)).exp();
                for k in 0..3 {
                    acc[k] += blobs[i][k] * wgt;
                }
                sum += wgt;
            }
            // Dobra em S: luz que some devagar para cima e corta rápido embaixo.
            let curve = 0.60 - 0.22 * ((u - 0.5) * 3.2 + sway).tanh();
            let d = v - curve;
            let g = if d < 0.0 { (-(d * d) / (2.0 * 0.17 * 0.17)).exp() } else { (-(d * d) / (2.0 * 0.03 * 0.03)).exp() } * 0.50;
            let ch = |k: usize| {
                let base = acc[k] / sum;
                (base + (ridge[k] - base) * g).round().clamp(0.0, 255.0) as u8
            };
            px.push(Color32::from_rgb(ch(0), ch(1), ch(2)));
        }
    }
    egui::ColorImage::new([BW, BH], px)
}

impl Backdrop {
    /// Pinta o fundo em `rect`. `animate`: move as manchas (só com a janela
    /// em uso, para não gastar processador à toa).
    pub fn paint(&mut self, ui: &egui::Ui, rect: Rect, animate: bool) {
        let ctx = ui.ctx();
        let now = ctx.input(|i| i.time);
        let moving = animate && ctx.input(|i| i.focused);
        let stale = self.tex.is_none() || self.theme != current() || (moving && now - self.drawn_at >= 0.066);
        if stale {
            if moving {
                self.phase += ((now - self.drawn_at) as f32).clamp(0.0, 0.2);
            }
            let img = backdrop_image(c(), self.phase);
            match &mut self.tex {
                Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                None => self.tex = Some(ctx.load_texture("fundo", img, egui::TextureOptions::LINEAR)),
            }
            self.drawn_at = now;
            self.theme = current();
        }
        if moving {
            ctx.request_repaint_after(std::time::Duration::from_millis(66));
        }
        ui.painter().rect_filled(rect, 0, c().bg);
        if let Some(t) = &self.tex {
            // Meio pixel para dentro: a borda não repete a cor do outro lado.
            let (du, dv) = (0.5 / BW as f32, 0.5 / BH as f32);
            ui.painter().image(t.id(), rect, Rect::from_min_max(Pos2::new(du, dv), Pos2::new(1.0 - du, 1.0 - dv)), Color32::WHITE);
        }
    }
}

/// Amostra de um tema para o seletor: degradê com as quatro cores, nome e
/// marca de escolhido. Devolve `true` no clique.
#[allow(dead_code)] // o instalador não tem seletor
pub fn theme_swatch(ui: &mut egui::Ui, rect: Rect, index: usize, selected: bool) -> bool {
    let t = &THEMES[index];
    let resp = ui.interact(rect, ui.scope_id().with(("tema", index)), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, true, selected, t.name));
    let h = hover_t(ui, &resp);
    let r = pressed(&resp, rect.translate(Vec2::new(0.0, -2.0 * h)));
    let p = ui.painter();
    let rad = CornerRadius::same(R);
    // Degradê liso com as quatro cores (malha com cor por vértice).
    let cols = t.colors.map(rgb);
    let art = Rect::from_min_max(r.min, Pos2::new(r.right(), r.bottom() - 26.0));
    p.rect_filled(r, CornerRadius::ZERO, if t.dark { mix(rgb(t.ink), Color32::BLACK, 0.4) } else { mix(cols[0], Color32::WHITE, 0.7) });
    let mut mesh = egui::Mesh::default();
    for (i, col) in cols.iter().enumerate() {
        let x = art.left() + art.width() * i as f32 / 3.0;
        mesh.colored_vertex(Pos2::new(x, art.top()), *col);
        mesh.colored_vertex(Pos2::new(x, art.bottom()), *col);
        if i > 0 {
            let k = (i as u32 - 1) * 2;
            mesh.add_triangle(k, k + 1, k + 2);
            mesh.add_triangle(k + 1, k + 2, k + 3);
        }
    }
    p.add(Shape::mesh(mesh));
    // Moldura na cor da folha: arredonda os cantos da amostra.
    p.rect_stroke(r, rad, Stroke::new(7.0, c().elevated), StrokeKind::Outside);
    let ink = if t.dark { mix(cols.iter().copied().max_by(|a, b| lum(*a).total_cmp(&lum(*b))).unwrap_or(Color32::WHITE), Color32::WHITE, 0.35) } else { rgb(t.ink) };
    let g = p.layout_no_wrap(t.name.to_owned(), f_medium(11.5), ink);
    p.galley(Pos2::new((r.center().x - g.size().x / 2.0).round(), (r.bottom() - 13.0 - g.size().y / 2.0).round()), g, ink);
    let sel = ui.ctx().animate_bool_with_time(resp.id.with("escolhido"), selected, 0.18);
    if sel > 0.0 {
        p.rect_stroke(r, rad, Stroke::new(2.0, c().accent.gamma_multiply(sel)), StrokeKind::Inside);
        let b = Pos2::new(r.right() - 13.0, r.top() + 13.0);
        p.circle_filled(b, 9.0 * spring(sel), c().accent);
        paint_icon(p, Rect::from_center_size(b, Vec2::splat(11.0 * sel)), Icon::Check, c().on_accent);
    }
    if resp.has_focus() {
        p.rect_stroke(r, rad, Stroke::new(1.5, c().tint), StrokeKind::Outside);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

// ---------- texto ----------

#[allow(dead_code)] // usado pelo instalador
pub fn body(text: &str) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text).font(f_regular(14.0)).color(c().label)
}

pub fn secondary(text: &str) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text).font(f_regular(13.0)).color(c().label2)
}

pub fn caption(text: &str) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text).font(f_regular(12.0)).color(c().label3)
}

/// Rótulo de seção (caixa alta discreta).
#[allow(dead_code)] // usado pelo instalador
pub fn overline(text: &str) -> RichText {
    let text = tr(text);
    let text = text.as_ref();
    RichText::new(text.to_uppercase()).font(f_semibold(11.0)).extra_letter_spacing(0.8).color(c().label3)
}

/// Uma linha de texto medida, com reticências se não couber em `max_w`.
pub fn one_line(p: &egui::Painter, text: &str, font: FontId, color: Color32, max_w: f32) -> std::sync::Arc<egui::Galley> {
    let text = tr(text);
    let text = text.as_ref();
    let mut job = egui::text::LayoutJob::single_section(text.to_owned(), egui::TextFormat { font_id: font, color, ..Default::default() });
    job.wrap = egui::text::TextWrapping { max_width: max_w.max(8.0), max_rows: 1, break_anywhere: true, overflow_character: Some('…') };
    p.layout_job(job)
}

/// Pinta `galley` centralizado na vertical em `y`, começando em `x`.
fn put(p: &egui::Painter, galley: std::sync::Arc<egui::Galley>, x: f32, y_center: f32) {
    let h = galley.size().y;
    p.galley(Pos2::new(x, (y_center - h / 2.0).round()), galley, Color32::PLACEHOLDER);
}

// ---------- movimento ----------

/// 0→1 enquanto o cursor (ou o foco) está sobre o controle.
pub fn hover_t(ui: &egui::Ui, resp: &egui::Response) -> f32 {
    ui.ctx().animate_bool_with_time(resp.id.with("sobre"), resp.hovered() || resp.has_focus(), 0.14)
}

/// Mistura duas cores com transparência (pré-multiplicadas).
pub fn blend(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_premultiplied(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()), l(a.a(), b.a()))
}

/// Encolhe um pouco enquanto o botão do mouse está apertado.
fn pressed(resp: &egui::Response, rect: Rect) -> Rect {
    if resp.is_pointer_button_down_on() {
        rect.shrink(1.5)
    } else {
        rect
    }
}

/// Curva de mola: passa um pouco do ponto e volta (interruptor, seletor).
pub fn spring(t: f32) -> f32 {
    const C1: f32 = 1.35;
    let u = t.clamp(0.0, 1.0) - 1.0;
    1.0 + (C1 + 1.0) * u * u * u + C1 * u * u
}

// Entrada escalonada dos cartões: cada `pane` aparece um pouco depois do
// anterior quando a tela muda.
static PAGE_T0: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PANE_N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Início do desenho de uma tela. `restart`: a tela acabou de mudar.
/// Devolve o progresso 0..1 da entrada da tela como um todo.
pub fn begin_page(ctx: &egui::Context, restart: bool) -> f32 {
    let now = ctx.input(|i| i.time);
    if restart {
        PAGE_T0.store(now.to_bits(), Ordering::Relaxed);
    }
    PANE_N.store(0, Ordering::Relaxed);
    let age = (now - f64::from_bits(PAGE_T0.load(Ordering::Relaxed))) as f32;
    if age < 1.0 {
        ctx.request_repaint();
    }
    ease(age / 0.34)
}

/// Fim do desenho da tela: volta a opacidade ao normal.
pub fn end_page(ui: &mut egui::Ui) {
    ui.set_opacity(1.0);
}

fn pane_opacity(ui: &egui::Ui) -> f32 {
    let i = PANE_N.fetch_add(1, Ordering::Relaxed) as f32;
    let age = (ui.input(|x| x.time) - f64::from_bits(PAGE_T0.load(Ordering::Relaxed))) as f32;
    ease((age - i * 0.06) / 0.36)
}

/// Curva de entrada suave para um progresso 0..1.
pub fn ease(t: f32) -> f32 {
    egui::emath::easing::cubic_out(t.clamp(0.0, 1.0))
}

// ---------- grade ----------

/// Divide `r` em colunas com as proporções dadas, com `GAP` entre elas.
pub fn cols<const N: usize>(r: Rect, parts: [f32; N]) -> [Rect; N] {
    let total: f32 = parts.iter().sum();
    let usable = r.width() - GAP * (N as f32 - 1.0);
    let mut x = r.left();
    parts.map(|p| {
        let w = usable * p / total;
        let out = Rect::from_min_size(Pos2::new(x, r.top()), Vec2::new(w, r.height()));
        x += w + GAP;
        out
    })
}

/// Tira `h` do topo de `r` (com `GAP` entre as partes): (topo, resto).
pub fn top(r: Rect, h: f32) -> (Rect, Rect) {
    let h = h.min(r.height());
    (Rect::from_min_size(r.min, Vec2::new(r.width(), h)), Rect::from_min_max(Pos2::new(r.left(), (r.top() + h + GAP).min(r.bottom())), r.max))
}

/// Ui filho preso a `rect` (o que passar do retângulo é cortado, não empurra).
pub fn at<R>(ui: &mut egui::Ui, rect: Rect, layout: Layout, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(layout), |ui| {
        ui.set_clip_rect(rect.expand(1.0).intersect(ui.clip_rect()));
        add(ui)
    })
    .inner
}

/// Pinta um cartão de vidro: sombra suave, preenchimento translúcido e
/// contorno claro.
pub fn glass(p: &egui::Painter, rect: Rect, radius: u8) {
    p.add(egui::Shadow { offset: [0, 10], blur: 30, spread: 0, color: c().shadow }.as_shape(rect, CornerRadius::same(radius)));
    p.rect(rect, CornerRadius::same(radius), c().glass, Stroke::new(1.0, c().glass_border), StrokeKind::Inside);
}

/// Cartão no retângulo dado, com título opcional. Devolve a área útil.
pub fn pane(ui: &mut egui::Ui, rect: Rect, title: &str) -> Rect {
    let title = tr(title);
    let title = title.as_ref();
    // Vale para o cartão e para tudo que for desenhado depois, até o próximo.
    let a = pane_opacity(ui);
    ui.set_opacity(a);
    // Entra subindo um pouco enquanto aparece.
    let rect = rect.translate(Vec2::new(0.0, (1.0 - a) * 14.0));
    glass(ui.painter(), rect, R_CARD);
    let mut inner = rect.shrink(PAD);
    if !title.is_empty() {
        ui.painter().text(Pos2::new(inner.left() + 2.0, inner.top() + 9.0), Align2::LEFT_CENTER, title, f_semibold(15.0), c().label);
        inner.min.y += 34.0;
    }
    inner
}

/// Botão pequeno no canto superior direito de um cartão ("Ver tudo"),
/// alinhado pelo centro com o título.
pub fn pane_action(ui: &mut egui::Ui, rect: Rect, label: &str) -> bool {
    let label = tr(label);
    let label = label.as_ref();
    let g = ui.painter().layout_no_wrap(label.to_owned(), f_medium(12.5), c().label);
    let size = Vec2::new(g.size().x + 22.0, 26.0);
    let r = Rect::from_min_size(Pos2::new(rect.right() - PAD - size.x, rect.top() + PAD + 9.0 - size.y / 2.0), size);
    let resp = ui.interact(r, ui.scope_id().with(("acao", label, rect.min.x as i32)), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
    let r = pressed(&resp, r);
    let p = ui.painter();
    p.rect_filled(r, rr(r.height()), blend(c().fill, c().fill_hover, hover_t(ui, &resp)));
    if resp.has_focus() {
        p.rect_stroke(r, rr(r.height()), Stroke::new(1.5, c().tint), StrokeKind::Inside);
    }
    p.galley((r.center() - g.size() / 2.0).round(), g, c().label);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

// ---------- ícones ----------

#[derive(Clone, Copy, PartialEq)]
pub enum Icon {
    Home,
    Search,
    Shield,
    Box,
    Clock,
    Gear,
    Lock,
    Globe,
    Wifi,
    Camera,
    EyeOff,
    Bolt,
    Folder,
    Doc,
    Check,
    Alert,
    Info,
    Drive,
    Palette,
}

fn arc(center: Pos2, r: f32, from_deg: f32, to_deg: f32) -> Vec<Pos2> {
    (0..=14)
        .map(|i| {
            let a = (from_deg + (to_deg - from_deg) * i as f32 / 14.0).to_radians();
            center + Vec2::new(a.cos(), a.sin()) * r
        })
        .collect()
}

/// Ícone em dois tons: uma área translúcida na cor (o volume) e o traço por
/// cima (o contorno). O desenho é do MortalBow, sempre na mesma grade.
pub fn paint_icon(p: &egui::Painter, r: Rect, icon: Icon, color: Color32) {
    let s = Stroke::new((r.width() / 11.5).clamp(1.5, 2.3), color);
    let soft = color.gamma_multiply(0.28);
    let (c0, w, h) = (r.center(), r.width(), r.height());
    let at = |x: f32, y: f32| Pos2::new(r.left() + w * x, r.top() + h * y);
    let line = |pts: Vec<Pos2>| {
        p.add(Shape::line(pts, s));
    };
    // Área cheia (só polígonos convexos) e o contorno fechado por cima.
    let area = |pts: Vec<Pos2>| {
        p.add(Shape::convex_polygon(pts, soft, Stroke::NONE));
    };
    let closed = |pts: Vec<Pos2>| {
        p.add(Shape::convex_polygon(pts.clone(), soft, Stroke::NONE));
        p.add(Shape::closed_line(pts, s));
    };
    let boxed = |a: Pos2, b: Pos2, rad: u8| {
        let q = Rect::from_min_max(a, b);
        p.rect_filled(q, CornerRadius::same(rad), soft);
        p.rect_stroke(q, CornerRadius::same(rad), s, StrokeKind::Middle);
    };
    let disc = |c: Pos2, rad: f32| {
        p.circle_filled(c, rad, soft);
        p.circle_stroke(c, rad, s);
    };
    match icon {
        Icon::Home => {
            area(vec![at(0.22, 0.46), at(0.50, 0.20), at(0.78, 0.46), at(0.78, 0.86), at(0.22, 0.86)]);
            line(vec![at(0.10, 0.50), at(0.50, 0.14), at(0.90, 0.50)]);
            line(vec![at(0.22, 0.44), at(0.22, 0.86), at(0.78, 0.86), at(0.78, 0.44)]);
            line(vec![at(0.50, 0.86), at(0.50, 0.64)]);
        }
        Icon::Search => {
            disc(at(0.44, 0.44), w * 0.27);
            line(vec![at(0.64, 0.64), at(0.88, 0.88)]);
        }
        Icon::Shield => {
            closed(vec![at(0.50, 0.10), at(0.84, 0.24), at(0.84, 0.52), at(0.70, 0.76), at(0.50, 0.90), at(0.30, 0.76), at(0.16, 0.52), at(0.16, 0.24)]);
            line(vec![at(0.36, 0.50), at(0.47, 0.61), at(0.66, 0.38)]);
        }
        Icon::Box => {
            p.rect_filled(Rect::from_min_max(at(0.18, 0.40), at(0.82, 0.84)), CornerRadius::same(2), soft);
            p.rect_stroke(Rect::from_min_max(at(0.12, 0.18), at(0.88, 0.40)), CornerRadius::same(2), s, StrokeKind::Middle);
            line(vec![at(0.18, 0.40), at(0.18, 0.84), at(0.82, 0.84), at(0.82, 0.40)]);
            line(vec![at(0.40, 0.56), at(0.60, 0.56)]);
        }
        Icon::Clock => {
            disc(c0, w * 0.38);
            line(vec![at(0.50, 0.28), c0, at(0.66, 0.60)]);
        }
        Icon::Gear => {
            p.circle_filled(c0, w * 0.30, soft);
            p.circle_stroke(c0, w * 0.13, s);
            p.circle_stroke(c0, w * 0.30, s);
            for i in 0..8 {
                let a = (i as f32 * 45.0).to_radians();
                let d = Vec2::new(a.cos(), a.sin());
                p.line_segment([c0 + d * w * 0.30, c0 + d * w * 0.42], s);
            }
        }
        Icon::Lock => {
            boxed(at(0.22, 0.46), at(0.78, 0.86), 3);
            let mut pts = vec![at(0.32, 0.46)];
            pts.extend(arc(at(0.50, 0.32), w * 0.18, 180.0, 360.0));
            pts.push(at(0.68, 0.46));
            line(pts);
            p.circle_filled(at(0.50, 0.66), w * 0.05, color);
        }
        Icon::Globe => {
            disc(c0, w * 0.38);
            line(vec![at(0.12, 0.50), at(0.88, 0.50)]);
            line(arc(at(0.50, 0.50), w * 0.38, 0.0, 360.0).into_iter().map(|q| Pos2::new(c0.x + (q.x - c0.x) * 0.45, q.y)).collect());
        }
        Icon::Wifi => {
            // Três arcos com o mesmo centro (o ponto), abrindo em leque.
            let o = at(0.50, 0.80);
            for rr_ in [0.66, 0.45, 0.24] {
                line(arc(o, w * rr_, 228.0, 312.0));
            }
            p.circle_filled(o, w * 0.07, color);
        }
        Icon::Camera => {
            boxed(at(0.10, 0.30), at(0.90, 0.80), 3);
            p.circle_stroke(at(0.50, 0.55), w * 0.14, s);
            line(vec![at(0.36, 0.30), at(0.42, 0.20), at(0.58, 0.20), at(0.64, 0.30)]);
        }
        Icon::EyeOff => {
            let mut lens = arc(at(0.50, 0.72), w * 0.46, 215.0, 325.0);
            lens.extend(arc(at(0.50, 0.28), w * 0.46, 35.0, 145.0));
            area(lens);
            line(arc(at(0.50, 0.72), w * 0.46, 215.0, 325.0));
            line(arc(at(0.50, 0.28), w * 0.46, 35.0, 145.0));
            p.circle_stroke(c0, w * 0.10, s);
            line(vec![at(0.18, 0.84), at(0.82, 0.16)]);
        }
        Icon::Bolt => {
            area(vec![at(0.58, 0.10), at(0.24, 0.56), at(0.48, 0.56), at(0.52, 0.42)]);
            area(vec![at(0.48, 0.56), at(0.40, 0.90), at(0.76, 0.42), at(0.52, 0.42)]);
            p.add(Shape::closed_line(vec![at(0.58, 0.10), at(0.24, 0.56), at(0.48, 0.56), at(0.40, 0.90), at(0.76, 0.42), at(0.52, 0.42)], s));
        }
        Icon::Folder => {
            p.rect_filled(Rect::from_min_max(at(0.10, 0.34), at(0.90, 0.80)), CornerRadius::same(2), soft);
            p.add(Shape::closed_line(vec![at(0.10, 0.24), at(0.40, 0.24), at(0.48, 0.34), at(0.90, 0.34), at(0.90, 0.80), at(0.10, 0.80)], s));
        }
        Icon::Doc => {
            closed(vec![at(0.22, 0.10), at(0.60, 0.10), at(0.80, 0.30), at(0.80, 0.90), at(0.22, 0.90)]);
            line(vec![at(0.36, 0.50), at(0.66, 0.50)]);
            line(vec![at(0.36, 0.68), at(0.66, 0.68)]);
        }
        Icon::Check => {
            line(vec![at(0.22, 0.52), at(0.42, 0.72), at(0.78, 0.30)]);
        }
        Icon::Alert => {
            closed(vec![at(0.50, 0.12), at(0.92, 0.84), at(0.08, 0.84)]);
            line(vec![at(0.50, 0.38), at(0.50, 0.60)]);
            p.circle_filled(at(0.50, 0.72), w * 0.05, color);
        }
        Icon::Info => {
            disc(c0, w * 0.38);
            line(vec![at(0.50, 0.46), at(0.50, 0.70)]);
            p.circle_filled(at(0.50, 0.32), w * 0.055, color);
        }
        Icon::Drive => {
            boxed(at(0.10, 0.28), at(0.90, 0.72), 4);
            p.circle_filled(at(0.74, 0.50), w * 0.055, color);
            line(vec![at(0.24, 0.50), at(0.52, 0.50)]);
        }
        Icon::Palette => {
            disc(c0, w * 0.38);
            for (x, y) in [(0.34, 0.40), (0.52, 0.30), (0.68, 0.44)] {
                p.circle_filled(at(x, y), w * 0.065, color);
            }
            p.circle_stroke(at(0.56, 0.66), w * 0.09, s);
        }
    }
}

/// Ícone sobre um quadrado arredondado tingido com a mesma cor.
pub fn icon_tile(p: &egui::Painter, center: Pos2, size: f32, icon: Icon, color: Color32) {
    icon_tile_t(p, center, size, icon, color, 0.0);
}

/// Como `icon_tile`; `t` (0..1) é o quanto o cursor está sobre o item: o
/// quadrado cresce um pouco e ganha cor.
pub fn icon_tile_t(p: &egui::Painter, center: Pos2, size: f32, icon: Icon, color: Color32, t: f32) {
    let size = size * (1.0 + 0.07 * spring(t));
    let r = Rect::from_center_size(center, Vec2::splat(size));
    // Mesma curvatura do resto, na proporção do tamanho do quadrado.
    let rad = CornerRadius::same((size * R as f32 / 44.0).round() as u8);
    // No tema claro a cor escurece um pouco para o desenho ter contraste.
    let ink = if c().dark { color } else { mix(color, c().label, 0.30) };
    p.rect_filled(r, rad, color.gamma_multiply(0.20 + 0.12 * t));
    p.rect_stroke(r, rad, Stroke::new(1.0, color.gamma_multiply(0.42 + 0.3 * t)), StrokeKind::Inside);
    paint_icon(p, r.shrink(size * 0.22), icon, ink);
}

// ---------- linhas de lista ----------

pub struct RowSpec<'a> {
    pub icon: Option<(Icon, Color32)>,
    pub title: &'a str,
    pub sub: &'a str,
    /// Largura reservada à direita para o controle.
    pub trailing_w: f32,
    /// A linha inteira responde ao clique (não use com botões dentro).
    pub clickable: bool,
    /// Desenha o divisor embaixo.
    pub divider: bool,
}

impl<'a> RowSpec<'a> {
    pub fn new(title: &'a str, sub: &'a str) -> Self {
        RowSpec { icon: None, title, sub, trailing_w: 0.0, clickable: false, divider: true }
    }
    pub fn icon(mut self, icon: Icon, color: Color32) -> Self {
        self.icon = Some((icon, color));
        self
    }
    pub fn trailing(mut self, w: f32) -> Self {
        self.trailing_w = w;
        self
    }
    pub fn clickable(mut self) -> Self {
        self.clickable = true;
        self
    }
    pub fn last(mut self, last: bool) -> Self {
        self.divider = !last;
        self
    }
}

/// Linha de lista no retângulo dado, em pílula: ícone, título e explicação
/// (uma linha cada, com reticências e o texto inteiro ao passar o mouse),
/// controle à direita. O bloco de texto é medido e centralizado na altura.
pub fn row(ui: &mut egui::Ui, rect: Rect, spec: RowSpec<'_>, trailing: impl FnOnce(&mut egui::Ui)) -> egui::Response {
    let _ = spec.divider;
    let pill = rect.shrink2(Vec2::new(0.0, 3.0));
    let mut resp = ui.interact(pill, ui.scope_id().with(("linha", rect.min.x as i32, rect.min.y as i32)), if spec.clickable { Sense::click() } else { Sense::hover() });
    let mut fill = c().fill;
    let mut shape = pill;
    if spec.clickable {
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, spec.title));
        fill = blend(c().fill, c().fill_hover, hover_t(ui, &resp));
        shape = pressed(&resp, pill);
        resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    let p = ui.painter().clone();
    p.rect_filled(shape, CornerRadius::same(R_CONTROL), fill);
    if spec.clickable && resp.has_focus() {
        p.rect_stroke(shape, CornerRadius::same(R_CONTROL), Stroke::new(1.5, c().tint), StrokeKind::Inside);
    }
    let cy = pill.center().y;
    let mut x = pill.left() + 11.0;
    if let Some((icon, color)) = spec.icon {
        let size = (pill.height() - 16.0).clamp(22.0, 32.0);
        let lift = if spec.clickable { hover_t(ui, &resp) } else { 0.0 };
        icon_tile_t(&p, Pos2::new(x + size / 2.0, cy), size, icon, color, lift);
        x += size + 12.0;
    } else {
        x += 3.0;
    }
    let right = pill.right() - 12.0;
    let max_w = (right - spec.trailing_w - if spec.trailing_w > 0.0 { 10.0 } else { 0.0 } - x).max(40.0);
    let title = one_line(&p, spec.title, f_medium(14.0), c().label, max_w);
    let mut elided = title.elided;
    if spec.sub.is_empty() {
        put(&p, title, x, cy);
    } else {
        let sub = one_line(&p, spec.sub, f_regular(12.5), c().label2, max_w);
        elided |= sub.elided;
        const LEAD: f32 = 2.0;
        let total = title.size().y + LEAD + sub.size().y;
        let top = cy - total / 2.0;
        let (h1, h2) = (title.size().y, sub.size().y);
        put(&p, title, x, top + h1 / 2.0);
        put(&p, sub, x, top + h1 + LEAD + h2 / 2.0);
    }
    if spec.trailing_w > 0.0 {
        let slot = Rect::from_min_max(Pos2::new(right - spec.trailing_w, pill.top()), Pos2::new(right, pill.bottom()));
        at(ui, slot, Layout::right_to_left(Align::Center), trailing);
    }
    if elided {
        let full = if spec.sub.is_empty() { spec.title.to_string() } else { format!("{}\n{}", spec.title, spec.sub) };
        resp = resp.on_hover_text(trs(&full));
    }
    resp
}

/// Retângulo da `i`-ésima linha de altura `h` a partir do topo de `area`.
pub fn slot(area: Rect, i: usize, h: f32) -> Rect {
    Rect::from_min_size(Pos2::new(area.left(), area.top() + i as f32 * h), Vec2::new(area.width(), h))
}

pub fn chevron(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(7.0, 12.0), Sense::hover());
    let s = Stroke::new(1.7, c().label3);
    let m = Pos2::new(r.right(), r.center().y);
    ui.painter().line_segment([Pos2::new(r.left() + 1.0, r.top() + 1.0), m], s);
    ui.painter().line_segment([m, Pos2::new(r.left() + 1.0, r.bottom() - 1.0)], s);
}

/// Quantas linhas cabem em `area` e, se não couber tudo, a faixa da página
/// atual. Desenha "‹ 1 de 3 ›" no rodapé. Devolve (primeiro índice, quantas).
pub fn paginate(ui: &mut egui::Ui, area: Rect, total: usize, row_h: f32, page: &mut usize) -> (usize, usize) {
    let fits_all = (area.height() / row_h).floor() as usize;
    if total <= fits_all.max(1) {
        *page = 0;
        return (0, total);
    }
    const FOOT: f32 = 38.0;
    let per = (((area.height() - FOOT) / row_h).floor() as usize).max(1);
    let pages = total.div_ceil(per);
    *page = (*page).min(pages - 1);
    let foot = Rect::from_min_max(Pos2::new(area.left(), area.bottom() - FOOT + 6.0), area.max);
    at(ui, foot, Layout::right_to_left(Align::Center), |ui| {
        if ui.add_enabled(*page + 1 < pages, egui::Button::new(md("›", 15.0)).min_size(Vec2::new(32.0, 28.0))).on_hover_text(trs("Próxima página")).clicked() {
            *page += 1;
        }
        if ui.add_enabled(*page > 0, egui::Button::new(md("‹", 15.0)).min_size(Vec2::new(32.0, 28.0))).on_hover_text(trs("Página anterior")).clicked() {
            *page -= 1;
        }
        ui.label(caption(&format!("Página {} de {pages} · {total} itens", *page + 1)));
    });
    let first = *page * per;
    (first, per.min(total - first))
}

// ---------- controles ----------

/// Altura única dos botões de texto.
pub const BTN: f32 = 36.0;

/// Botão desenhado à mão: texto medido e centralizado, cor animada ao passar
/// o mouse, leve encolhida ao apertar.
fn button(ui: &mut egui::Ui, text: &str, font: FontId, fg: Color32, bg: Color32, bg_hover: Color32, min_w: f32) -> egui::Response {
    let text = tr(text);
    let text = text.as_ref();
    let g = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let size = Vec2::new((g.size().x + 32.0).max(min_w), BTN);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), text));
    let r = pressed(&resp, rect);
    let p = ui.painter();
    p.rect_filled(r, CornerRadius::same(R_CONTROL), blend(bg, bg_hover, hover_t(ui, &resp)));
    if resp.has_focus() {
        p.rect_stroke(r.expand(2.0), CornerRadius::same(R_CONTROL + 2), Stroke::new(1.5, c().tint), StrokeKind::Outside);
    }
    p.galley((r.center() - g.size() / 2.0).round(), g, fg);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Botão principal.
pub fn filled(ui: &mut egui::Ui, text: &str) -> egui::Response {
    let hover = blend(c().accent, c().label2, 0.28);
    button(ui, text, f_semibold(13.5), c().on_accent, c().accent, hover, 96.0)
}

/// Botão secundário.
pub fn gray(ui: &mut egui::Ui, text: &str) -> egui::Response {
    button(ui, text, f_medium(13.5), c().label, c().fill, c().fill_hover, 0.0)
}

/// Botão secundário com texto vermelho (ação que corta ou apaga).
pub fn danger(ui: &mut egui::Ui, text: &str) -> egui::Response {
    button(ui, text, f_medium(13.5), c().red_text, c().fill, c().fill_hover, 0.0)
}

/// Botão vermelho cheio (confirmar algo que apaga).
pub fn destructive(ui: &mut egui::Ui, text: &str) -> egui::Response {
    button(ui, text, f_semibold(13.5), Color32::WHITE, DESTRUCTIVE, Color32::from_rgb(224, 60, 60), 96.0)
}

/// Botão só de texto.
pub fn plain(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    button(ui, text, f_medium(13.5), color, Color32::TRANSPARENT, c().fill, 0.0)
}

/// Interruptor. Mostra o estado real; o clique devolve `true`.
pub fn switch(ui: &mut egui::Ui, on: bool, label: &str) -> bool {
    let label = tr(label);
    let label = label.as_ref();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(44.0, 26.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Switch, true, on, label));
    let t = ui.ctx().animate_bool_with_time_and_easing(resp.id, on, 0.30, spring);
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(13), mix(c().switch_off, c().accent, t.clamp(0.0, 1.0)));
    let x = rect.left() + 13.0 + (rect.width() - 26.0) * t;
    let center = Pos2::new(x, rect.center().y);
    p.circle_filled(center + Vec2::new(0.0, 1.0), 10.5, Color32::from_rgba_premultiplied(0, 0, 0, 40));
    p.circle_filled(center, 10.5, Color32::WHITE);
    if resp.has_focus() {
        p.rect_stroke(rect.expand(2.0), CornerRadius::same(15), Stroke::new(2.0, c().tint), StrokeKind::Outside);
    }
    resp.clicked()
}

/// Controle segmentado.
pub fn segmented<T: PartialEq + Copy>(ui: &mut egui::Ui, value: &mut T, opts: &[(T, &str)]) {
    const W: f32 = 116.0;
    const H: f32 = 30.0;
    const M: f32 = 3.0;
    let n = opts.len().max(1);
    let (outer, _) = ui.allocate_exact_size(Vec2::new(W * n as f32 + 2.0 * M, H + 2.0 * M), Sense::hover());
    let p = ui.painter().clone();
    p.rect_filled(outer, rr(outer.height()), c().fill);
    let cell = |i: f32| Rect::from_min_size(Pos2::new(outer.left() + M + i * W, outer.top() + M), Vec2::new(W, H));
    // Uma única pílula desliza até a opção escolhida.
    let sel = opts.iter().position(|(v, _)| *v == *value).unwrap_or(0);
    let pos = ui.ctx().animate_value_with_time(ui.scope_id().with(("seg", outer.min.x as i32, outer.min.y as i32)), sel as f32, 0.2);
    let glider = cell(pos);
    p.add(egui::Shadow { offset: [0, 2], blur: 8, spread: 0, color: c().shadow }.as_shape(glider, rr_in(3.0, glider.height())));
    p.rect_filled(glider, rr_in(3.0, glider.height()), c().segment);
    for (i, (v, name)) in opts.iter().enumerate() {
        let rect = cell(i as f32);
        let resp = ui.interact(rect, ui.scope_id().with(("seg-op", i, outer.min.x as i32)), Sense::click());
        let is = i == sel;
        let name = &trs(name);
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, true, is, name.as_str()));
        if resp.has_focus() {
            p.rect_stroke(rect, rr_in(3.0, rect.height()), Stroke::new(1.5, c().tint), StrokeKind::Inside);
        }
        p.text(rect.center(), Align2::CENTER_CENTER, name, if is { f_semibold(13.0) } else { f_medium(13.0) }, if is { c().label } else { c().label2 });
        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            *value = *v;
        }
    }
}

pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.5, color);
}

/// Emblema: a logo num disco de vidro com anel na cor do estado.
pub fn emblem(ui: &mut egui::Ui, tex: &egui::TextureHandle, size: f32, ring: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    emblem_at(ui.painter(), tex, rect, ring, None, 0.0);
}

/// `badge`: selo pequeno no canto (ícone de certo ou de alerta).
/// `pulse`: 0..1, onda que se afasta do anel (0 = sem onda).
pub fn emblem_at(p: &egui::Painter, tex: &egui::TextureHandle, rect: Rect, ring: Color32, badge: Option<Icon>, pulse: f32) {
    let (ctr, r) = (rect.center(), rect.width() / 2.0);
    if pulse > 0.0 {
        p.circle_stroke(ctr, r + 2.0 + 12.0 * pulse, Stroke::new(1.5, ring.gamma_multiply(0.45 * (1.0 - pulse))));
    }
    p.add(egui::Shadow { offset: [0, 8], blur: 24, spread: 0, color: c().shadow }.as_shape(rect, CornerRadius::same(r as u8)));
    p.circle_filled(ctr, r, c().glass);
    p.circle_filled(ctr, r, ring.gamma_multiply(0.10));
    p.circle_stroke(ctr, r - 1.25, Stroke::new(2.5, ring));
    p.image(tex.id(), rect.shrink(r * 0.30), Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
    if let Some(icon) = badge {
        let b = ctr + Vec2::splat(r * 0.72);
        let br = (r * 0.30).clamp(9.0, 14.0);
        p.circle_filled(b, br + 2.5, c().elevated);
        p.circle_filled(b, br, ring);
        paint_icon(p, Rect::from_center_size(b, Vec2::splat(br * 1.25)), icon, Color32::WHITE);
    }
}

/// Disco com o sinal de certo que cresce e se desenha (`t` 0..1).
pub fn check_pop(p: &egui::Painter, center: Pos2, t: f32) {
    let s = spring((t / 0.6).min(1.0));
    p.circle_filled(center, 30.0 * s, c().green.gamma_multiply(0.18));
    p.circle_stroke(center, 30.0 * s, Stroke::new(1.5, c().green.gamma_multiply(0.5)));
    let d = ((t - 0.25) / 0.6).clamp(0.0, 1.0);
    if d > 0.0 {
        let pts = [center + Vec2::new(-11.0, 1.0), center + Vec2::new(-3.0, 9.0), center + Vec2::new(12.0, -8.0)];
        let stroke = Stroke::new(2.6, c().green_text);
        let first = (d / 0.4).min(1.0);
        p.line_segment([pts[0], pts[0] + (pts[1] - pts[0]) * first], stroke);
        if d > 0.4 {
            let second = (d - 0.4) / 0.6;
            p.line_segment([pts[1], pts[1] + (pts[2] - pts[1]) * second], stroke);
        }
    }
}

/// Faixa de progresso sem fim, com um brilho que corre.
pub fn shimmer(ui: &mut egui::Ui, width: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 5.0), Sense::hover());
    let p = ui.painter().with_clip_rect(rect);
    p.rect_filled(rect, CornerRadius::same(3), c().fill_hover);
    let t = (ui.input(|i| i.time) as f32 * 0.75).fract();
    let w = width * 0.36;
    let x = rect.left() - w + (width + w) * ease_in_out(t);
    p.rect_filled(Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(w, 5.0)), CornerRadius::same(3), c().tint);
    ui.ctx().request_repaint();
}

/// Barra de progresso com valor (0..1), que avança suave.
pub fn progress(ui: &mut egui::Ui, width: f32, frac: f32) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 6.0), Sense::hover());
    let shown = ui.ctx().animate_value_with_time(resp.id, frac.clamp(0.0, 1.0), 0.6);
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(3), c().fill_hover);
    if shown > 0.0 {
        p.rect_filled(Rect::from_min_size(rect.min, Vec2::new((width * shown).max(6.0), 6.0)), CornerRadius::same(3), c().tint);
    }
}

fn ease_in_out(t: f32) -> f32 {
    egui::emath::easing::cubic_in_out(t)
}

/// Anel giratório de "em andamento".
pub fn spinner_ring(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let t = ui.input(|i| i.time) as f32;
    let (ctr, r) = (rect.center(), size / 2.0 - 3.0);
    let p = ui.painter();
    p.circle_stroke(ctr, r, Stroke::new(3.0, c().fill_hover));
    let start = (t * 300.0) % 360.0;
    let sweep = 90.0 + 50.0 * (t * 2.0).sin();
    p.add(Shape::line(arc(ctr, r, start, start + sweep), Stroke::new(3.0, c().tint)));
    ui.ctx().request_repaint();
}

/// Estado vazio centralizado num cartão.
pub fn empty(ui: &mut egui::Ui, area: Rect, icon: Icon, title: &str, text: &str) {
    let title = tr(title);
    let title = title.as_ref();
    let center = area.center() - Vec2::new(0.0, 26.0);
    let p = ui.painter();
    p.rect_filled(Rect::from_center_size(center, Vec2::splat(56.0)), CornerRadius::same(R), c().fill);
    paint_icon(p, Rect::from_center_size(center, Vec2::splat(26.0)), icon, c().label3);
    p.text(center + Vec2::new(0.0, 48.0), Align2::CENTER_CENTER, title, f_semibold(15.5), c().label);
    let w = (area.width() - 40.0).min(420.0);
    at(ui, Rect::from_center_size(center + Vec2::new(0.0, 84.0), Vec2::new(w, 44.0)), Layout::top_down(Align::Center), |ui| {
        ui.label(secondary(text));
    });
}

// ---------- barra lateral ----------

pub const NAV_W: f32 = 76.0;
pub const NAV_ITEM: f32 = 62.0;

/// Barra de navegação flutuante. O quadrado escuro desliza até o item
/// escolhido. O último item fica separado por um fio. Devolve o clicado.
pub fn nav_bar(ui: &mut egui::Ui, origin: Pos2, items: &[(Icon, &str, usize)], selected: usize) -> Option<usize> {
    const SEP: f32 = 13.0;
    const PADY: f32 = 9.0;
    let n = items.len();
    let rect = Rect::from_min_size(origin, Vec2::new(NAV_W, n as f32 * NAV_ITEM + SEP + 2.0 * PADY));
    let p = ui.painter().clone();
    glass(&p, rect, R);
    let top_of = |i: f32| rect.top() + PADY + i * NAV_ITEM + SEP * (i - (n as f32 - 2.0)).clamp(0.0, 1.0);
    // Fio antes do último item.
    let sy = rect.top() + PADY + (n as f32 - 1.0) * NAV_ITEM + SEP / 2.0;
    p.hline((rect.left() + 16.0)..=(rect.right() - 16.0), sy, Stroke::new(1.0, c().separator));
    // Seletor deslizante.
    let pos = ui.ctx().animate_value_with_time(ui.scope_id().with("nav-sel"), selected as f32, 0.22);
    let glider = Rect::from_center_size(Pos2::new(rect.center().x, top_of(pos) + 25.0), Vec2::splat(42.0));
    p.add(egui::Shadow { offset: [0, 4], blur: 12, spread: 0, color: c().shadow }.as_shape(glider, CornerRadius::same(R)));
    p.rect_filled(glider, CornerRadius::same(R), c().accent);
    let mut clicked = None;
    for (i, (icon, label, badge)) in items.iter().enumerate() {
        let item = Rect::from_min_size(Pos2::new(rect.left(), top_of(i as f32)), Vec2::new(NAV_W, NAV_ITEM));
        let resp = ui.interact(item, ui.scope_id().with(("nav", i)), Sense::click());
        let is = i == selected;
        let label = &trs(label);
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Tab, true, is, label.as_str()));
        // Quanto o seletor cobre este item (para a cor do ícone acompanhar).
        let cover = (1.0 - (pos - i as f32).abs()).clamp(0.0, 1.0);
        let h = hover_t(ui, &resp);
        let cx = item.center().x;
        let tile = pressed(&resp, Rect::from_center_size(Pos2::new(cx, item.top() + 25.0), Vec2::splat(42.0)));
        if cover < 1.0 {
            p.rect_filled(tile, CornerRadius::same(R), blend(Color32::TRANSPARENT, c().fill_hover, h * (1.0 - cover)));
        }
        if resp.has_focus() {
            p.rect_stroke(tile, CornerRadius::same(R), Stroke::new(1.5, c().tint), StrokeKind::Outside);
        }
        paint_icon(&p, Rect::from_center_size(tile.center(), Vec2::splat(20.0)), *icon, mix(c().label2, c().on_accent, cover));
        // O rótulo tem de caber na barra: se não couber, a letra encolhe.
        let ink = mix(c().label2, c().label, cover);
        let mut size = 10.5;
        let mut g = p.layout_no_wrap(label.clone(), if is { f_semibold(size) } else { f_medium(size) }, ink);
        while g.size().x > NAV_W - 10.0 && size > 8.0 {
            size -= 0.5;
            g = p.layout_no_wrap(label.clone(), if is { f_semibold(size) } else { f_medium(size) }, ink);
        }
        p.galley(Pos2::new((cx - g.size().x / 2.0).round(), (item.top() + 55.0 - g.size().y / 2.0).round()), g, ink);
        if *badge > 0 {
            let b = tile.right_top() + Vec2::new(-2.0, 2.0);
            p.circle_filled(b, 9.5, c().elevated);
            p.circle_filled(b, 8.0, c().red);
            p.text(b, Align2::CENTER_CENTER, (*badge).min(99).to_string(), f_semibold(10.0), Color32::WHITE);
        }
        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            clicked = Some(i);
        }
    }
    clicked
}

/// Bloco de ação rápida: ícone e nome formam um grupo centralizado no bloco.
pub fn tile(ui: &mut egui::Ui, rect: Rect, icon: Icon, color: Color32, label: &str, active: bool) -> egui::Response {
    let label = tr(label);
    let label = label.as_ref();
    let resp = ui.interact(rect, ui.scope_id().with(("bloco", label)), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
    let h = hover_t(ui, &resp);
    // Sobe um pouco ao passar o mouse.
    let r = pressed(&resp, rect.translate(Vec2::new(0.0, -2.0 * h)));
    let p = ui.painter();
    if h > 0.0 {
        p.add(egui::Shadow { offset: [0, 6], blur: 18, spread: 0, color: c().shadow.gamma_multiply(h) }.as_shape(r, CornerRadius::same(R)));
    }
    p.rect_filled(r, CornerRadius::same(R), blend(c().fill, c().fill_hover, h));
    if active {
        p.rect_stroke(r, CornerRadius::same(R), Stroke::new(1.5, color), StrokeKind::Inside);
    }
    if resp.has_focus() {
        p.rect_stroke(r, CornerRadius::same(R), Stroke::new(1.5, c().tint), StrokeKind::Inside);
    }
    let size = (r.height() * 0.34).clamp(26.0, 40.0);
    let g = one_line(p, label, f_medium(12.0), c().label, r.width() - 8.0);
    const SPACE: f32 = 10.0;
    let total = size + SPACE + g.size().y;
    let top = r.center().y - total / 2.0;
    icon_tile_t(p, Pos2::new(r.center().x, top + size / 2.0), size, icon, color, h);
    let gx = (r.center().x - g.size().x / 2.0).round();
    let elided = g.elided;
    p.galley(Pos2::new(gx, (top + size + SPACE).round()), g, c().label);
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if elided {
        resp.on_hover_text(label)
    } else {
        resp
    }
}

/// Barra larga em pílula, como um campo de busca: é o botão da ação principal.
pub fn action_bar(ui: &mut egui::Ui, rect: Rect, icon: Icon, text: &str, hint: &str) -> bool {
    let text = tr(text);
    let text = text.as_ref();
    let hint = tr(hint);
    let hint = hint.as_ref();
    let resp = ui.interact(rect, ui.scope_id().with("acao-principal"), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
    let h = hover_t(ui, &resp);
    let r = pressed(&resp, rect.translate(Vec2::new(0.0, -1.5 * h)));
    let radius = R.min((r.height() / 2.0) as u8);
    let p = ui.painter();
    glass(p, r, radius);
    p.rect_filled(r, CornerRadius::same(radius), blend(Color32::TRANSPARENT, c().fill_hover, h));
    if resp.has_focus() {
        p.rect_stroke(r, CornerRadius::same(radius), Stroke::new(1.5, c().tint), StrokeKind::Inside);
    }
    let cy = r.center().y;
    paint_icon(p, Rect::from_center_size(Pos2::new(r.left() + 30.0, cy), Vec2::splat(19.0)), icon, c().label2);
    let hint_g = p.layout_no_wrap(hint.to_owned(), f_regular(12.5), c().label3);
    let hint_w = hint_g.size().x;
    put(p, hint_g, r.right() - 24.0 - hint_w, cy);
    let main = one_line(p, text, f_medium(14.5), c().label, r.width() - 54.0 - 36.0 - hint_w);
    put(p, main, r.left() + 54.0, cy);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// Pílula de vidro com altura fixa (barra do topo): o conteúdo fica
/// centralizado na vertical.
pub fn pill<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::NONE
        .fill(c().glass)
        .stroke(Stroke::new(1.0, c().glass_border))
        .corner_radius(CornerRadius::same(R))
        .inner_margin(egui::Margin::symmetric(10, 0))
        .shadow(egui::Shadow { offset: [0, 6], blur: 20, spread: 0, color: c().shadow })
        .show(ui, |ui| {
            // `horizontal` encolhe até o conteúdo e centraliza na vertical.
            ui.horizontal(|ui| {
                ui.set_min_height(PILL);
                add(ui)
            })
            .inner
        })
        .inner
}

pub const PILL: f32 = 36.0;

// ---------- janela (sem a barra do Windows) ----------

#[derive(Clone, Copy, PartialEq)]
enum Ctl {
    Min,
    Max,
    Close,
}

fn window_button(ui: &mut egui::Ui, which: Ctl, maximized: bool) -> bool {
    let hint = match which {
        Ctl::Min => "Minimizar",
        Ctl::Max if maximized => "Restaurar",
        Ctl::Max => "Maximizar",
        Ctl::Close => "Fechar",
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(32.0, 26.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, hint));
    let h = hover_t(ui, &resp);
    let p = ui.painter();
    let danger = which == Ctl::Close;
    p.rect_filled(pressed(&resp, rect), rr_in(4.0, rect.height()), blend(Color32::TRANSPARENT, if danger { DESTRUCTIVE } else { c().fill_hover }, h));
    let color = if danger { mix(c().label2, Color32::WHITE, h) } else { c().label2 };
    let s = Stroke::new(1.4, color);
    let (ctr, d) = (rect.center(), 4.5);
    match which {
        Ctl::Min => {
            p.line_segment([ctr + Vec2::new(-d, 0.0), ctr + Vec2::new(d, 0.0)], s);
        }
        Ctl::Max if maximized => {
            p.rect_stroke(Rect::from_center_size(ctr + Vec2::new(-1.0, 1.0), Vec2::splat(7.0)), CornerRadius::same(2), s, StrokeKind::Middle);
            p.add(Shape::line(vec![ctr + Vec2::new(-1.5, -4.5), ctr + Vec2::new(4.5, -4.5), ctr + Vec2::new(4.5, 1.5)], s));
        }
        Ctl::Max => {
            p.rect_stroke(Rect::from_center_size(ctr, Vec2::splat(9.0)), CornerRadius::same(2), s, StrokeKind::Middle);
        }
        Ctl::Close => {
            p.line_segment([ctr + Vec2::new(-d, -d), ctr + Vec2::new(d, d)], s);
            p.line_segment([ctr + Vec2::new(-d, d), ctr + Vec2::new(d, -d)], s);
        }
    }
    resp.on_hover_text(trs(hint)).clicked()
}

/// Minimizar, maximizar e fechar, numa pílula. `can_max`: janelas de tamanho
/// fixo (instalador) não têm maximizar.
pub fn window_controls(ui: &mut egui::Ui, can_max: bool) {
    let ctx = ui.ctx().clone();
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    pill(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        // A pílula fica num trecho alinhado à direita, que desenha da
        // direita para a esquerda: o primeiro (fechar) fica na ponta.
        if window_button(ui, Ctl::Close, maximized) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if can_max && window_button(ui, Ctl::Max, maximized) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
        }
        if window_button(ui, Ctl::Min, maximized) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
    });
}

/// Faixa por onde se arrasta a janela. Dois cliques maximizam ou restauram.
/// Chame ANTES de desenhar os controles que ficam por cima dela.
pub fn drag_zone(ui: &mut egui::Ui, rect: Rect, can_max: bool) {
    let resp = ui.interact(rect, ui.scope_id().with("arrastar-janela"), Sense::click_and_drag());
    if can_max && resp.double_clicked() {
        let maximized = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
    } else if resp.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
}

/// Contorno fino da janela e, se `resizable`, as bordas que redimensionam.
/// Chame por ÚLTIMO no quadro, para as bordas ficarem por cima de tudo.
pub fn window_edges(ui: &mut egui::Ui, resizable: bool) {
    use egui::{CursorIcon as C, ResizeDirection as D};
    let screen = ui.ctx().content_rect();
    let maximized = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
    if maximized {
        return;
    }
    ui.painter().rect_stroke(screen, CornerRadius::ZERO, Stroke::new(1.0, c().separator), StrokeKind::Inside);
    if !resizable {
        return;
    }
    const E: f32 = 5.0;
    const K: f32 = 14.0;
    let (l, r, t, b) = (screen.left(), screen.right(), screen.top(), screen.bottom());
    let zones = [
        (Rect::from_min_max(Pos2::new(l + K, t), Pos2::new(r - K, t + E)), D::North, C::ResizeVertical),
        (Rect::from_min_max(Pos2::new(l + K, b - E), Pos2::new(r - K, b)), D::South, C::ResizeVertical),
        (Rect::from_min_max(Pos2::new(l, t + K), Pos2::new(l + E, b - K)), D::West, C::ResizeHorizontal),
        (Rect::from_min_max(Pos2::new(r - E, t + K), Pos2::new(r, b - K)), D::East, C::ResizeHorizontal),
        (Rect::from_min_max(Pos2::new(l, t), Pos2::new(l + K, t + K)), D::NorthWest, C::ResizeNwSe),
        (Rect::from_min_max(Pos2::new(r - K, t), Pos2::new(r, t + K)), D::NorthEast, C::ResizeNeSw),
        (Rect::from_min_max(Pos2::new(l, b - K), Pos2::new(l + K, b)), D::SouthWest, C::ResizeNeSw),
        (Rect::from_min_max(Pos2::new(r - K, b - K), Pos2::new(r, b)), D::SouthEast, C::ResizeNwSe),
    ];
    for (i, (rect, dir, cursor)) in zones.into_iter().enumerate() {
        let resp = ui.interact(rect, ui.scope_id().with(("borda", i)), Sense::drag()).on_hover_cursor(cursor);
        if resp.drag_started_by(egui::PointerButton::Primary) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
        }
    }
}

// ---------- folhas e avisos ----------

fn sheet_frame() -> egui::Frame {
    egui::Frame::NONE.fill(c().elevated).stroke(Stroke::new(1.0, c().glass_border)).corner_radius(CornerRadius::same(R_SHEET)).inner_margin(egui::Margin::same(22)).shadow(egui::Shadow { offset: [0, 14], blur: 44, spread: 0, color: Color32::from_rgba_premultiplied(0, 0, 0, 96) })
}

/// Folha sobre a tela, com fundo escurecido. `Some(())` quando pedem para
/// fechar (clique fora ou Esc).
pub fn sheet(ctx: &egui::Context, id: &str, width: f32, add: impl FnOnce(&mut egui::Ui)) -> bool {
    let r = egui::Modal::new(egui::Id::unique(id)).backdrop_color(c().scrim).frame(sheet_frame()).show(ctx, |ui| {
        ui.set_width(width);
        add(ui);
    });
    r.should_close()
}

/// Folha de confirmação. `Some(true)` = confirmou, `Some(false)` = cancelou.
pub fn confirm(ctx: &egui::Context, id: &str, title: &str, message: &str, action: &str, destructive: bool) -> Option<bool> {
    let mut out = None;
    let close = sheet(ctx, id, 340.0, |ui| {
        ui.label(sb(title, 17.0));
        ui.add_space(4.0);
        ui.label(secondary(message));
        ui.add_space(18.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let yes = if destructive { self::destructive(ui, action) } else { filled(ui, action) };
            if yes.clicked() {
                out = Some(true);
            }
            if gray(ui, "Cancelar").clicked() {
                out = Some(false);
            }
        });
    });
    if out.is_none() && close {
        out = Some(false);
    }
    out
}

/// Aviso flutuante na base da janela, que sobe e aparece aos poucos.
/// `age`: segundos desde que o aviso surgiu. Devolve `true` se foi dispensado.
pub fn toast(ctx: &egui::Context, text: &str, age: f32) -> bool {
    let text = tr(text);
    let text = text.as_ref();
    let mut closed = false;
    let t = ease(age / 0.28);
    if t < 1.0 {
        ctx.request_repaint();
    }
    egui::Area::new(egui::Id::unique("aviso")).anchor(Align2::CENTER_BOTTOM, [0.0, -22.0 + 18.0 * (1.0 - t)]).order(egui::Order::Foreground).show(ctx, |ui| {
        ui.set_opacity(t);
        sheet_frame().inner_margin(egui::Margin::symmetric(8, 6)).corner_radius(CornerRadius::same(R)).show(ui, |ui| {
            ui.set_max_width(540.0);
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                ui.label(md(text, 13.5));
                if plain(ui, "OK", c().tint).clicked() {
                    closed = true;
                }
            });
        });
    });
    closed
}

// ---------- telas simples em coluna (instalador, desinstalação) ----------

/// Cartão em fluxo normal, da largura disponível.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::NONE
        .fill(c().glass)
        .stroke(Stroke::new(1.0, c().glass_border))
        .corner_radius(CornerRadius::same(R_CARD))
        .inner_margin(egui::Margin::symmetric(12, 9))
        .shadow(egui::Shadow { offset: [0, 10], blur: 30, spread: 0, color: c().shadow })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.with_layout(Layout::top_down(Align::Min), add).inner
        })
        .inner
}

/// Linha de lista em fluxo normal (dentro de `card`).
pub fn flow_row(ui: &mut egui::Ui, spec: RowSpec<'_>, trailing: impl FnOnce(&mut egui::Ui)) -> egui::Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW), Sense::hover());
    row(ui, rect, spec, trailing)
}

/// Coluna central de largura fixa.
pub fn column<R>(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let avail = ui.available_width();
    let w = width.min(avail - 32.0).max(240.0);
    ui.horizontal_top(|ui| {
        ui.add_space(((avail - w) / 2.0).max(0.0));
        ui.vertical(|ui| {
            ui.set_width(w);
            add(ui)
        })
        .inner
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cor opaca que o vidro do cartão produz sobre uma cor de fundo.
    fn over(glass: Color32, under: Color32) -> Color32 {
        let a = glass.a() as f32 / 255.0;
        // `glass` é pré-multiplicada.
        let ch = |g: u8, u: u8| (g as f32 + u as f32 * (1.0 - a)).round().clamp(0.0, 255.0) as u8;
        Color32::from_rgb(ch(glass.r(), under.r()), ch(glass.g(), under.g()), ch(glass.b(), under.b()))
    }

    #[test]
    fn todo_tema_tem_texto_legivel_no_pior_ponto_do_fundo() {
        let mut bad: Vec<String> = Vec::new();
        for t in THEMES.iter() {
            let p = derive(t);
            assert_eq!(p.dark, t.dark);
            let mut need = |what: &str, a: Color32, b: Color32, min: f32| {
                let c = contrast(a, b);
                if c < min {
                    bad.push(format!("{}: {what} {c:.2} < {min}", t.name));
                }
            };
            for blob in p.blobs {
                let card = over(p.glass, blob);
                // Texto direto sobre o fundo: título grande e subtítulo.
                need("título sobre o fundo", p.label, blob, 4.5);
                need("subtítulo sobre o fundo", p.label2, blob, 4.5);
                // Texto dentro dos cartões de vidro.
                need("texto no cartão", p.label, card, 7.0);
                need("texto secundário", p.label2, card, 4.5);
                need("legenda", p.label3, card, 4.5);
                need("destaque", p.tint, card, 4.5);
                need("texto verde", p.green_text, card, 4.5);
                need("texto laranja", p.orange_text, card, 4.5);
                need("texto vermelho", p.red_text, card, 4.5);
            }
            need("botão principal", p.on_accent, p.accent, 4.5);
            need("folha", p.label, p.elevated, 7.0);
            need("folha, secundário", p.label2, p.elevated, 4.5);
            need("folha, legenda", p.label3, p.elevated, 4.5);
        }
        bad.sort();
        bad.dedup();
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
    }

    #[test]
    fn fundo_fica_dentro_das_cores_do_tema() {
        for t in THEMES.iter() {
            let p = derive(t);
            let lums: Vec<f32> = p.blobs.iter().map(|c| lum(*c)).collect();
            let (lo, hi) = (lums.iter().cloned().fold(f32::MAX, f32::min).min(lum(p.bg)), if p.dark { lums.iter().cloned().fold(0.0, f32::max).max(lum(p.bg)) } else { 1.0 });
            for t_ in [0.0, 17.0, 400.0] {
                let img = backdrop_image(&p, t_);
                assert_eq!(img.pixels().len(), BW * BH);
                for px in img.pixels() {
                    let l = lum(*px);
                    assert!(l >= lo - 0.02 && l <= hi + 0.02, "{}: pixel fora da faixa ({l:.3} em {lo:.3}..{hi:.3})", t.name);
                }
            }
        }
    }

    #[test]
    fn temas_tem_id_unico_e_o_padrao_e_ocean() {
        assert_eq!(THEMES[0].id, "ocean");
        for (i, t) in THEMES.iter().enumerate() {
            assert_eq!(index_of(t.id), Some(i));
        }
        assert_eq!(index_of("nao-existe"), None);
    }
}
