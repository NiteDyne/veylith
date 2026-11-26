//! Color palettes, system font loading, styling primitives, and error formatting for the desktop UI.

use std::fs;
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, RichText, Stroke,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThemeMode {
    Dark,
    Light,
}

pub(crate) struct Palette {
    pub(crate) bg: Color32,
    pub(crate) surface: Color32,
    pub(crate) subtle: Color32,
    pub(crate) input_bg: Color32,
    pub(crate) border: Color32,
    pub(crate) text: Color32,
    pub(crate) muted: Color32,
    pub(crate) accent: Color32,
    pub(crate) on_accent: Color32,
    pub(crate) success: Color32,
    pub(crate) danger: Color32,
}

impl Palette {
    pub(crate) fn for_theme(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                bg: Color32::from_rgb(11, 15, 23),
                surface: Color32::from_rgb(20, 26, 36),
                subtle: Color32::from_rgb(30, 38, 52),
                input_bg: Color32::from_rgb(13, 18, 28),
                border: Color32::from_rgb(44, 54, 72),
                text: Color32::from_rgb(241, 245, 249),
                muted: Color32::from_rgb(148, 163, 184),
                accent: Color32::from_rgb(59, 130, 246),
                on_accent: Color32::from_rgb(255, 255, 255),
                success: Color32::from_rgb(52, 211, 153),
                danger: Color32::from_rgb(248, 113, 113),
            },
            ThemeMode::Light => Self {
                bg: Color32::from_rgb(248, 250, 252),
                surface: Color32::from_rgb(255, 255, 255),
                subtle: Color32::from_rgb(241, 245, 249),
                input_bg: Color32::from_rgb(255, 255, 255),
                border: Color32::from_rgb(220, 227, 236),
                text: Color32::from_rgb(15, 23, 42),
                muted: Color32::from_rgb(100, 116, 139),
                accent: Color32::from_rgb(37, 99, 235),
                on_accent: Color32::from_rgb(255, 255, 255),
                success: Color32::from_rgb(22, 163, 74),
                danger: Color32::from_rgb(220, 38, 38),
            },
        }
    }
}

pub(crate) fn install_clean_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let sans_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
        "/System/Library/Fonts/SFNS.ttf",
    ];
    for path in sans_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                String::from("sys_sans"),
                Arc::new(FontData::from_owned(bytes)),
            );
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
                fam.insert(0, String::from("sys_sans"));
            }
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                String::from("sys_mono"),
                Arc::new(FontData::from_owned(bytes)),
            );
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
                fam.insert(0, String::from("sys_mono"));
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

pub(crate) fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let pal = Palette::for_theme(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    visuals.window_fill = pal.surface;
    visuals.panel_fill = pal.bg;
    visuals.faint_bg_color = pal.subtle;
    visuals.extreme_bg_color = pal.input_bg;
    visuals.selection.bg_fill = pal.accent;
    visuals.selection.stroke = Stroke::new(1.0, pal.on_accent);

    let r_widget = CornerRadius::same(8);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.widgets.noninteractive.bg_fill = pal.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, pal.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, pal.text);
    visuals.widgets.noninteractive.corner_radius = r_widget;

    visuals.widgets.inactive.bg_fill = pal.subtle;
    visuals.widgets.inactive.weak_bg_fill = pal.subtle;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, pal.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, pal.text);
    visuals.widgets.inactive.corner_radius = r_widget;

    visuals.widgets.hovered.bg_fill = pal.subtle;
    visuals.widgets.hovered.weak_bg_fill = pal.subtle;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, pal.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, pal.text);
    visuals.widgets.hovered.corner_radius = r_widget;

    visuals.widgets.active.bg_fill = pal.subtle;
    visuals.widgets.active.corner_radius = r_widget;
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size.y = 32.0;
    ctx.set_style(style);
}

pub(crate) fn card_frame(pal: &Palette) -> egui::Frame {
    egui::Frame::NONE
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(22))
}

pub(crate) fn nested_frame(pal: &Palette) -> egui::Frame {
    egui::Frame::NONE
        .fill(pal.bg)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(12))
}

pub(crate) fn primary_button(
    ui: &mut egui::Ui,
    pal: &Palette,
    enabled: bool,
    label: &str,
    full_width: bool,
) -> bool {
    let mut btn = egui::Button::new(RichText::new(label).color(pal.on_accent).strong())
        .fill(if enabled { pal.accent } else { pal.subtle })
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8));
    if full_width {
        btn = btn.min_size(egui::vec2(ui.available_width(), 38.0));
    } else {
        btn = btn.min_size(egui::vec2(120.0, 36.0));
    }
    ui.add_enabled(enabled, btn).clicked()
}

pub(crate) fn friendly_error(raw: String) -> String {
    if raw.contains("decrypt") || raw.contains("passphrase") || raw.contains("MAC") {
        String::from("Incorrect password. Please try again.")
    } else if raw.contains("Connection refused")
        || raw.contains("timed out")
        || raw.contains("TCP connect")
    {
        String::from(
            "Cannot reach the network right now. Make sure your node is running and click Refresh.",
        )
    } else {
        raw
    }
}
