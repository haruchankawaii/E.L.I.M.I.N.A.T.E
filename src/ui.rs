use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Button, Color32, FontData, FontFamily, FontId, Frame, Label, Layout, Margin,
    RichText, Stroke, StrokeKind, TextEdit, TextStyle, Ui, Vec2, pos2, vec2,
};

use crate::engine::{self, Event, Job};
use crate::model::{ExportFormat, RunSummary, Settings, StoredCandidate, URLSCAN_PAGE_LIMIT};
use crate::store::Store;

const BG: Color32 = Color32::from_rgb(15, 19, 29);
const CHROME: Color32 = Color32::from_rgb(18, 24, 36);
const PANEL: Color32 = Color32::from_rgb(23, 30, 45);
const HOVER: Color32 = Color32::from_rgb(36, 45, 64);
const BORDER: Color32 = Color32::from_rgb(46, 56, 77);
const TEXT: Color32 = Color32::from_rgb(242, 244, 251);
const MUTED: Color32 = Color32::from_rgb(166, 179, 200);
const ACCENT: Color32 = Color32::from_rgb(184, 174, 255);
const TEAL: Color32 = Color32::from_rgb(113, 228, 200);
const ERROR: Color32 = Color32::from_rgb(255, 164, 167);
const AMBER: Color32 = Color32::from_rgb(247, 204, 132);
const PREVIEW_LIMIT: usize = 250;
const CANDIDATE_ROW_HEIGHT: f32 = 34.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Search,
    Settings,
    History,
}

impl View {
    fn label(self) -> &'static str {
        match self {
            Self::Search => "Pencarian",
            Self::Settings => "Pengaturan",
            Self::History => "Riwayat",
        }
    }
}

struct Notice {
    text: String,
    error: bool,
    path: Option<PathBuf>,
}

type ExportResult = Result<(PathBuf, usize), String>;

pub struct DesktopApp {
    database: PathBuf,
    settings_path: PathBuf,
    settings: Settings,
    view: View,
    job: Option<Job>,
    active: Option<RunSummary>,
    stopping: bool,
    history: Vec<RunSummary>,
    selected: Option<RunSummary>,
    rows: Vec<StoredCandidate>,
    preview_run: Option<i64>,
    preview_after: Instant,
    filter: String,
    visible_rows: Vec<usize>,
    export_dir: String,
    show_export_dir: bool,
    export: Option<Receiver<ExportResult>>,
    notice: Option<Notice>,
    clipboard_feedback: Option<(&'static str, Instant)>,
}

impl DesktopApp {
    pub fn new(cc: &eframe::CreationContext<'_>, database: PathBuf) -> Self {
        install_theme(&cc.egui_ctx);
        let settings_path = database.with_file_name("preferences.json");
        let (mut settings, preference_error) = match fs::read(&settings_path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(settings) => (settings, None),
                Err(error) => (Settings::default(), Some(error.to_string())),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (Settings::default(), None)
            }
            Err(error) => (Settings::default(), Some(error.to_string())),
        };
        settings.upgrade_catalog();
        settings.use_public_feeds = Some(settings.public_feeds_enabled());
        let export_dir = database.with_file_name("exports").display().to_string();
        let mut app = Self {
            database,
            settings_path,
            settings,
            view: View::Search,
            job: None,
            active: None,
            stopping: false,
            history: Vec::new(),
            selected: None,
            rows: Vec::new(),
            preview_run: None,
            preview_after: Instant::now(),
            filter: String::new(),
            visible_rows: Vec::new(),
            export_dir,
            show_export_dir: false,
            export: None,
            notice: None,
            clipboard_feedback: None,
        };
        if let Some(error) = preference_error {
            app.message(
                format!("Pengaturan tidak terbaca. Memakai nilai bawaan. {error}"),
                true,
            );
        }
        app.reload_history(None);
        app
    }

    fn message(&mut self, text: impl Into<String>, error: bool) {
        self.notice = Some(Notice {
            text: text.into(),
            error,
            path: None,
        });
    }

    fn copy_text(&mut self, context: &egui::Context, text: String, feedback: &'static str) {
        context.copy_text(text);
        self.clipboard_feedback = Some((feedback, Instant::now() + Duration::from_secs(3)));
        context.request_repaint();
    }

    fn save_settings(&self) -> Result<(), String> {
        self.settings
            .validate()
            .map_err(|error| error.to_string())?;
        let bytes = serde_json::to_vec_pretty(&self.settings).map_err(|error| error.to_string())?;
        if let Some(parent) = self
            .settings_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let temp = self
            .settings_path
            .with_file_name(format!(".preferences-{}.tmp", std::process::id()));
        fs::write(&temp, bytes).map_err(|error| error.to_string())?;
        if let Err(error) = fs::rename(&temp, &self.settings_path) {
            let _ = fs::remove_file(&temp);
            return Err(error.to_string());
        }
        Ok(())
    }

    fn reload_history(&mut self, run_id: Option<i64>) {
        let result = Store::open(&self.database).and_then(|store| store.history(40));
        match result {
            Ok(history) => {
                self.history = history;
                if let Some(run) = run_id
                    .and_then(|id| self.history.iter().find(|run| run.id == id))
                    .or_else(|| self.history.first())
                    .cloned()
                {
                    self.load_run(run);
                } else {
                    self.selected = None;
                    self.rows.clear();
                    self.visible_rows.clear();
                }
            }
            Err(error) => self.message(format!("Riwayat tidak dapat dibuka. {error}"), true),
        }
    }

    fn load_run(&mut self, run: RunSummary) {
        self.preview_run = Some(run.id);
        let result =
            Store::open(&self.database).and_then(|store| store.preview(run.id, PREVIEW_LIMIT));
        self.selected = Some(run);
        self.filter.clear();
        match result {
            Ok(rows) => self.rows = rows,
            Err(error) => {
                self.rows.clear();
                self.message(format!("Hasil pencarian tidak dapat dibuka. {error}"), true);
            }
        }
        self.apply_filter();
    }

    fn apply_filter(&mut self) {
        let filter = self.filter.trim().to_lowercase();
        self.visible_rows = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                let candidate = &row.candidate;
                (filter.is_empty()
                    || candidate.url.to_lowercase().contains(&filter)
                    || candidate.source.to_lowercase().contains(&filter)
                    || candidate.matched_by.to_lowercase().contains(&filter))
                .then_some(index)
            })
            .collect();
    }

    fn begin(&mut self) {
        if let Err(error) = self.settings.validate() {
            self.view = View::Settings;
            self.message(error.to_string(), true);
            return;
        }

        self.view = View::Search;
        self.notice = None;
        self.preview_run = None;
        self.preview_after = Instant::now();
        self.rows.clear();
        self.visible_rows.clear();
        self.filter.clear();
        if let Err(error) = self.save_settings() {
            self.message(
                format!("Pencarian berjalan. Pengaturan tidak tersimpan. {error}"),
                true,
            );
        }
        self.active = Some(RunSummary {
            status: "running".into(),
            ..RunSummary::default()
        });
        self.stopping = false;
        self.job = Some(engine::start(self.settings.clone(), self.database.clone()));
    }

    fn tick(&mut self, context: &egui::Context) {
        if let Some((_, deadline)) = self.clipboard_feedback {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.clipboard_feedback = None;
            } else {
                context.request_repaint_after(remaining);
            }
        }

        for _ in 0..96 {
            let Some(job) = &self.job else { break };
            match job.events.try_recv() {
                Ok(Event::Update(run)) => self.active = Some(run),
                Ok(Event::Finished(run)) => {
                    self.job = None;
                    self.stopping = false;
                    self.active = None;
                    self.reload_history(Some(run.id));
                }
                Ok(Event::Failed(error)) => {
                    self.job = None;
                    self.stopping = false;
                    self.active = None;
                    self.reload_history(None);
                    self.message(format!("Pencarian gagal. {error}"), true);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.job = None;
                    self.stopping = false;
                    self.active = None;
                    self.reload_history(None);
                    self.message(
                        "Proses pencarian terhenti sebelum mengirim status akhir.",
                        true,
                    );
                }
            }
        }

        self.refresh_active_preview();

        if let Some(export) = &self.export {
            match export.try_recv() {
                Ok(Ok((path, count))) => {
                    self.export = None;
                    self.notice = Some(Notice {
                        text: format!("{} kandidat diekspor.", number(count)),
                        error: false,
                        path: Some(path),
                    });
                }
                Ok(Err(error)) => {
                    self.export = None;
                    self.message(format!("Ekspor gagal. {error}"), true);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.export = None;
                    self.message("Proses ekspor terhenti.", true);
                }
            }
        }

        if self.job.is_some() || self.export.is_some() {
            context.request_repaint_after(Duration::from_millis(180));
        }
    }

    fn refresh_active_preview(&mut self) {
        let Some(run) = self.active.as_ref().filter(|run| run.id > 0 && run.new > 0) else {
            return;
        };
        if Instant::now() < self.preview_after
            || (self.preview_run == Some(run.id) && self.rows.len() >= run.new.min(PREVIEW_LIMIT))
        {
            return;
        }
        self.preview_after = Instant::now() + Duration::from_secs(1);
        if let Ok(rows) =
            Store::open(&self.database).and_then(|store| store.preview(run.id, PREVIEW_LIMIT))
        {
            self.preview_run = Some(run.id);
            self.rows = rows;
            self.apply_filter();
        }
    }

    fn start_export(&mut self, run_id: i64, format: ExportFormat, ctx: &egui::Context) {
        let directory = self.export_dir.trim();
        if directory.is_empty() {
            self.message("Masukkan folder tujuan ekspor.", true);
            return;
        }
        let extension = format.extension();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let path = Path::new(directory).join(format!("eliminate-run-{run_id}-{time}.{extension}"));
        let database = self.database.clone();
        let context = ctx.clone();
        let (sender, receiver) = mpsc::channel();
        self.notice = None;
        match thread::Builder::new()
            .name("eliminate-export".into())
            .spawn(move || {
                let result = fs::create_dir_all(path.parent().unwrap_or_else(|| Path::new(".")))
                    .map_err(|error| error.to_string())
                    .and_then(|()| {
                        Store::open(&database)
                            .and_then(|store| store.export(run_id, format, &path))
                            .map_err(|error| error.to_string())
                    })
                    .map(|count| (path, count));
                let _ = sender.send(result);
                context.request_repaint();
            }) {
            Ok(_) => self.export = Some(receiver),
            Err(error) => self.message(format!("Tidak dapat memulai ekspor. {error}"), true),
        }
    }

    fn header(&self, ui: &mut Ui) {
        egui::Sides::new().height(35.0).show(
            ui,
            |ui| {
                ui.horizontal_centered(|ui| {
                    brand_mark(ui);
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new("E.L.I.M.I.N.A.T.E.")
                            .size(19.0)
                            .strong()
                            .color(TEXT),
                    );
                });
            },
            |ui| {
                let (status, color) = if let Some((feedback, _)) = self.clipboard_feedback {
                    (feedback, TEAL)
                } else if self.stopping {
                    ("Menghentikan", AMBER)
                } else if self.job.is_some() {
                    ("Pencarian aktif", TEAL)
                } else {
                    ("Siap mencari", MUTED)
                };
                status_dot(ui, status, color);
            },
        );
    }

    fn side_nav(&mut self, ui: &mut Ui) {
        ui.take_available_space();
        ui.add_space(6.0);
        for view in [View::Search, View::Settings, View::History] {
            let selected = self.view == view;
            let foreground = if selected { ACCENT } else { MUTED };
            let button = Button::new(
                RichText::new(view.label())
                    .size(15.0)
                    .strong()
                    .color(foreground),
            )
            .selected(selected)
            .fill(if selected {
                HOVER
            } else {
                Color32::TRANSPARENT
            })
            .stroke(if selected {
                Stroke::new(1.0, BORDER)
            } else {
                Stroke::NONE
            })
            .corner_radius(7);
            if ui.add_sized([ui.available_width(), 43.0], button).clicked() {
                self.view = view;
            }
        }

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(5.0);
            let database = self.database.display().to_string();
            if ui
                .button("Salin lokasi database")
                .on_hover_text(&database)
                .clicked()
            {
                self.copy_text(ui.ctx(), database, "Lokasi database disalin");
            }
            ui.label(RichText::new("Penyimpanan lokal").color(MUTED).size(12.0));
        });
    }

    fn compact_nav(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            for view in [View::Search, View::Settings, View::History] {
                if ui
                    .add(Button::selectable(self.view == view, view.label()))
                    .clicked()
                {
                    self.view = view;
                }
            }
        });
    }

    fn notice(&mut self, ui: &mut Ui) {
        let Some(notice) = &self.notice else { return };
        let tint = if notice.error { ERROR } else { TEAL };
        let mut dismiss = false;
        let mut copy_path = None;
        panel(8)
            .stroke(Stroke::new(1.0, tint.gamma_multiply(0.52)))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Tutup").clicked() {
                            dismiss = true;
                        }
                        if let Some(path) = &notice.path {
                            let path = path.display().to_string();
                            if ui.button("Salin lokasi").on_hover_text(&path).clicked() {
                                copy_path = Some(path);
                            }
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(
                                Label::new(RichText::new(&notice.text).color(tint))
                                    .truncate()
                                    .selectable(true),
                            )
                            .on_hover_text(&notice.text);
                        });
                    });
                });
            });
        if dismiss {
            self.notice = None;
        }
        if let Some(path) = copy_path {
            self.copy_text(ui.ctx(), path, "Lokasi ekspor disalin");
        }
        ui.add_space(5.0);
    }

    fn search(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Penemuan URL").size(24.0).strong());
            ui.add_space(6.0);
            if self.job.is_some() {
                if ui
                    .add_enabled(
                        !self.stopping,
                        Button::new(if self.stopping {
                            "Menghentikan…"
                        } else {
                            "Hentikan pencarian"
                        }),
                    )
                    .clicked()
                {
                    if let Some(job) = &self.job {
                        job.cancel.store(true, Ordering::Relaxed);
                        self.stopping = true;
                    }
                }
            } else if ui.add(primary_button("Mulai pencarian")).clicked() {
                self.begin();
            }
            if ui
                .add_enabled(self.job.is_none(), Button::new("Ubah pengaturan"))
                .clicked()
            {
                self.view = View::Settings;
            }
            let target = if self.settings.continuous {
                "Mode kontinu".into()
            } else {
                format!("Target {} URL baru", number(self.settings.target))
            };
            ui.label(RichText::new(target).color(MUTED));
            if self.settings.public_feeds_enabled() {
                ui.label(
                    RichText::new("Umpan domain publik aktif")
                        .size(12.0)
                        .color(TEAL),
                )
                .on_hover_text(
                    "Daftar judol Indonesia dan phishing dibaca saat pencarian dimulai.",
                );
            }
        });
        ui.add_space(5.0);
        let run = self.active.as_ref().or(self.selected.as_ref());
        self.metrics(ui, run);
        if let Some(run) = run {
            ui.horizontal(|ui| {
                let (label, color) = run_status(&run.status, self.stopping);
                status_dot(ui, label, color);
                if run.id > 0 {
                    ui.label(RichText::new(format!("Run #{}", run.id)).color(MUTED));
                }
                if run.invalid > 0 {
                    ui.label(
                        RichText::new(format!("{} format URL tidak valid", number(run.invalid)))
                            .color(MUTED),
                    );
                }
                if !run.note.is_empty() {
                    ui.add(
                        Label::new(RichText::new(&run.note).color(MUTED))
                            .truncate()
                            .selectable(true),
                    )
                    .on_hover_text(&run.note);
                }
            });
            if self.job.is_some() && !self.settings.continuous {
                let fraction = run.new as f32 / self.settings.target.max(1) as f32;
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .fill(ACCENT)
                        .desired_height(5.0),
                );
            }
        }

        ui.add_space(5.0);
        self.notice(ui);
        self.results(ui);
    }

    fn metrics(&self, ui: &mut Ui, run: Option<&RunSummary>) {
        let rows = [
            ("URL baru", run.map_or(0, |r| r.new), TEAL),
            ("Domain unik", run.map_or(0, |r| r.domains), TEXT),
            ("Entri mentah", run.map_or(0, |r| r.raw), TEXT),
            ("Duplikat", run.map_or(0, |r| r.duplicates), TEXT),
            ("API urlscan", run.map_or(0, |r| r.requests), TEXT),
            ("HTTP crawler", run.map_or(0, |r| r.crawl_requests), TEXT),
        ];
        let columns = if ui.available_width() >= 850.0 { 6 } else { 3 };
        for (index, chunk) in rows.chunks(columns).enumerate() {
            ui.columns(columns, |cells| {
                for (cell, (label, value, color)) in cells.iter_mut().zip(chunk.iter().copied()) {
                    panel(8).show(cell, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(RichText::new(label).size(12.0).color(MUTED));
                        if label == "HTTP crawler" && value == 0 && !self.settings.has_crawl_input() {
                            ui.label(RichText::new("Perlu URL awal").size(16.0).color(AMBER))
                                .on_hover_text("Isi URL awal di Pengaturan untuk membaca HTML dan sitemap dari host publik yang mengizinkan crawling.");
                        } else {
                            ui.label(RichText::new(number(value)).size(21.0).strong().color(color));
                        }
                    });
                }
            });
            if index + 1 < rows.len().div_ceil(columns) {
                ui.add_space(8.0);
            }
        }
    }

    fn results(&mut self, ui: &mut Ui) {
        let selected = self
            .active
            .as_ref()
            .or(self.selected.as_ref())
            .filter(|run| run.new > 0 && self.preview_run == Some(run.id))
            .map(|run| (run.id, run.new));
        panel(12).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut format = None;
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Kandidat URL").size(19.0).strong());
                let Some((_, total)) = selected else { return };
                ui.label(
                    RichText::new(format!(
                        "Pratinjau {} dari {} URL tersimpan",
                        number(self.rows.len()),
                        number(total)
                    ))
                    .color(MUTED),
                )
                .on_hover_text(
                    "Ekspor mengambil semua kandidat yang tersimpan saat ekspor dimulai.",
                );
                ui.add_space(6.0);
                let enabled = self.export.is_none();
                for (name, kind) in [
                    ("CSV", ExportFormat::Csv),
                    ("JSON", ExportFormat::Json),
                    ("Parquet", ExportFormat::Parquet),
                ] {
                    if ui
                        .add_enabled(enabled, Button::new(name))
                        .on_hover_text(format!("Ekspor {} URL ke {name}", number(total)))
                        .clicked()
                    {
                        format = Some(kind);
                    }
                }
                if !enabled {
                    ui.label(RichText::new("Mengekspor…").color(TEAL));
                }
                ui.toggle_value(&mut self.show_export_dir, "Folder ekspor");
            });

            let Some((run_id, _)) = selected else {
                let (heading, description) = if self.job.is_some() {
                    (
                        "Pencarian sedang berjalan.",
                        "Kandidat muncul di sini setelah batch pertama tersimpan.",
                    )
                } else if self.selected.is_none() {
                    (
                        "Belum ada hasil",
                        "Mulai pencarian untuk mengumpulkan kandidat dari sumber yang kamu pilih.",
                    )
                } else {
                    (
                        "Tidak ada URL baru pada run ini",
                        "Jumlah entri yang dibaca dan status sumber tersedia di ringkasan run.",
                    )
                };
                empty(ui, heading, description);
                return;
            };
            if self.show_export_dir {
                ui.add(
                    TextEdit::singleline(&mut self.export_dir)
                        .desired_width(ui.available_width())
                        .hint_text("Folder tujuan"),
                );
            }
            if let Some(format) = format {
                self.start_export(run_id, format, ui.ctx());
            }

            let filter_changed = ui
                .add(
                    TextEdit::singleline(&mut self.filter)
                        .desired_width(ui.available_width())
                        .hint_text("Saring pratinjau berdasarkan URL atau sumber"),
                )
                .changed();
            if filter_changed {
                self.apply_filter();
            }
            if self.visible_rows.is_empty() {
                ui.label(RichText::new("Pratinjau tidak memuat hasil yang cocok.").color(MUTED));
                return;
            }
            self.result_table(ui, run_id, filter_changed);
        });
    }

    fn result_table(&mut self, ui: &mut Ui, run_id: i64, reset_scroll: bool) {
        let mut copied = None;
        ui.scope(|ui| {
            ui.spacing_mut().scroll.floating = false;
            ui.spacing_mut().scroll.bar_width = 10.0;
            ui.spacing_mut().item_spacing.y = 2.0;
            let width = ui.available_width() - ui.spacing().scroll.allocated_width();
            let source_width = if width >= 490.0 { 132.0 } else { 0.0 };
            let actions_width = 173.0;
            let columns = if source_width > 0.0 { 3.0 } else { 2.0 };
            let url_width = (width
                - source_width
                - actions_width
                - (columns - 1.0) * ui.spacing().item_spacing.x)
                .max(72.0);
            ui.horizontal(|ui| {
                column_label(ui, url_width, "URL", MUTED);
                if source_width > 0.0 {
                    column_label(ui, source_width, "Sumber", MUTED);
                }
                column_label(ui, actions_width, "Tindakan", MUTED);
            });
            ui.separator();

            let mut area = egui::ScrollArea::vertical()
                .id_salt(("candidate-list", run_id))
                .max_height(ui.available_height().max(CANDIDATE_ROW_HEIGHT))
                .min_scrolled_height(0.0)
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible);
            if reset_scroll {
                area = area.vertical_scroll_offset(0.0);
            }
            area.show_rows(
                ui,
                CANDIDATE_ROW_HEIGHT,
                self.visible_rows.len(),
                |ui, range| {
                    for index in range {
                        let row = &self.rows[self.visible_rows[index]];
                        let candidate = &row.candidate;
                        ui.push_id(&row.url_key, |ui| {
                            let row_size = vec2(ui.available_width(), CANDIDATE_ROW_HEIGHT);
                            if index.is_multiple_of(2) {
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_size(ui.next_widget_position(), row_size),
                                    4,
                                    CHROME,
                                );
                            }
                            ui.allocate_ui_with_layout(
                                row_size,
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    let mut url = candidate.url.as_str();
                                    ui.add_sized(
                                        [url_width, 28.0],
                                        TextEdit::singleline(&mut url)
                                            .id_salt("url")
                                            .frame(Frame::NONE)
                                            .font(TextStyle::Monospace)
                                            .margin(Margin::symmetric(5, 3))
                                            .desired_width(url_width),
                                    )
                                    .on_hover_text_at_pointer(&candidate.url);
                                    if source_width > 0.0 {
                                        column_label(ui, source_width, &candidate.source, MUTED)
                                            .on_hover_text(format!(
                                                "{}\n{}",
                                                candidate.source,
                                                candidate
                                                    .observed_at
                                                    .as_deref()
                                                    .unwrap_or(&row.discovered_at)
                                            ));
                                    }
                                    if ui.button("Salin URL").clicked() {
                                        copied = Some((candidate.url.clone(), "URL disalin"));
                                    }
                                    if let Some(evidence) = &candidate.evidence_url {
                                        if ui
                                            .button("Salin arsip")
                                            .on_hover_text("Salin tautan arsip")
                                            .clicked()
                                        {
                                            copied =
                                                Some((evidence.clone(), "Tautan arsip disalin"));
                                        }
                                    }
                                },
                            );
                        });
                    }
                },
            );
        });
        if let Some((text, feedback)) = copied {
            self.copy_text(ui.ctx(), text, feedback);
        }
    }

    fn settings(&mut self, ui: &mut Ui) {
        title(
            ui,
            "Pengaturan pencarian",
            "Tentukan sumber kandidat dan batas kerja per run.",
        );
        ui.add_space(16.0);
        self.notice(ui);
        let busy = self.job.is_some();
        ui.add_enabled_ui(!busy, |ui| {
            if ui.available_width() > 800.0 {
                ui.columns(2, |columns| {
                    self.source_settings(&mut columns[0]);
                    self.batch_settings(&mut columns[1]);
                });
            } else {
                self.source_settings(ui);
                ui.add_space(10.0);
                self.batch_settings(ui);
            }
            ui.add_space(10.0);
            self.crawler_settings(ui);
            ui.add_space(15.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(primary_button("Simpan pengaturan")).clicked() {
                    match self.save_settings() {
                        Ok(()) => self.message("Pengaturan disimpan.", false),
                        Err(error) => self.message(format!("Pengaturan tidak tersimpan. {error}"), true),
                    }
                }
                if ui.button("Pulihkan bawaan").clicked() {
                    self.settings = Settings { use_public_feeds: Some(true), ..Settings::default() };
                    self.message("Nilai bawaan dimuat. Simpan untuk menggunakannya pada pembukaan berikutnya.", false);
                }
            });
        });
        if busy {
            ui.label(
                RichText::new("Pengaturan dapat diubah setelah pencarian selesai.").color(MUTED),
            );
        }
    }

    fn source_settings(&mut self, ui: &mut Ui) {
        panel(16).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Sumber kandidat").size(19.0).strong().color(TEXT));
            let mut public_feeds = self.settings.public_feeds_enabled();
            if ui.checkbox(&mut public_feeds, "Umpan domain publik").changed() {
                self.settings.use_public_feeds = Some(public_feeds);
            }
            ui.label(RichText::new("Daftar judol Indonesia dan phishing dari sumber publik. Kandidat disimpan sebagai URL akar domain.").size(12.0).color(MUTED));
            ui.checkbox(&mut self.settings.use_urlscan, "Arsip publik urlscan.io");
            ui.add_enabled_ui(self.settings.use_urlscan, |ui| {
                input_title(ui, "Kueri urlscan", "Satu ekspresi pencarian per baris.");
                ui.add(TextEdit::multiline(&mut self.settings.queries).font(TextStyle::Monospace)
                    .desired_rows(5).desired_width(ui.available_width()));
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{} kueri aktif", self.settings.query_list().len())).size(12.0).color(MUTED));
                    if ui.button("Tambah katalog bawaan").clicked() {
                        self.settings.add_default_queries();
                    }
                });
            });
            ui.add_space(4.0);
            input_title(ui, "Arsip lokal", "Berkas atau folder Parquet, JSONL, atau CSV. Masukkan shard Parquet Common Crawl yang sudah diunduh.");
            ui.add(TextEdit::singleline(&mut self.settings.archive_path).desired_width(ui.available_width()).hint_text("C:\\data\\arsip"));

            ui.add_space(5.0);
            input_title(ui, "Bahasa arsip", "Kode bahasa dipisahkan koma. Kosong untuk semua bahasa.");
            ui.add(TextEdit::singleline(&mut self.settings.archive_languages).desired_width(ui.available_width()).hint_text("id, ind"));

            ui.add_space(5.0);
            input_title(ui, "Istilah di URL arsip", "Pisahkan dengan koma. Kosong agar URL tidak disaring berdasarkan istilah.");
            ui.add(TextEdit::singleline(&mut self.settings.archive_terms).desired_width(ui.available_width()));
        });
    }

    fn crawler_settings(&mut self, ui: &mut Ui) {
        panel(16).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Crawler HTML dan sitemap").size(19.0).strong().color(TEXT));
            input_title(ui, "URL awal", "Satu URL per baris dari host publik yang mengizinkan crawling. Tautan keluar masuk daftar kandidat.");
            ui.add(TextEdit::multiline(&mut self.settings.crawl_seeds).font(TextStyle::Monospace).desired_rows(4)
                .desired_width(ui.available_width()).hint_text("https://sumber.example/sitemap.xml"));
            ui.checkbox(&mut self.settings.crawl_all_links, "Sertakan tautan keluar tanpa kecocokan frasa");
            ui.columns(3, |columns| {
                numeric_input(&mut columns[0], "Pekerja crawler", "Host berbeda yang boleh diproses bersamaan.", &mut self.settings.crawl_workers, 1..=4);
                input_title(&mut columns[1], "Jeda per host", "Crawler mengikuti jeda server yang lebih panjang.");
                columns[1].add(egui::DragValue::new(&mut self.settings.crawl_delay_ms).range(1000..=60_000).speed(50.0).suffix(" ms"));
                columns[2].add_enabled_ui(!self.settings.continuous, |ui| {
                    numeric_input(ui, "Batas HTTP crawler", "Jumlah permintaan pada run bertarget.", &mut self.settings.max_crawl_requests, 1..=100_000);
                });
            });
        });
    }

    fn batch_settings(&mut self, ui: &mut Ui) {
        panel(16).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Anggaran per run")
                    .size(19.0)
                    .strong()
                    .color(TEXT),
            );
            ui.checkbox(&mut self.settings.continuous, "Jalankan secara kontinu");
            ui.add_enabled_ui(!self.settings.continuous, |ui| {
                numeric_input(
                ui,
                "Target URL baru",
                "Pencarian berhenti saat target, batas kerja, atau akhir sumber tercapai.",
                &mut self.settings.target,
                1..=100_000,
                );
                numeric_input(
                    ui,
                    "Batas entri mentah",
                    "Pencarian berhenti setelah batch yang mencapai batas.",
                    &mut self.settings.max_rows,
                    1..=2_000_000,
                );
            });
            numeric_input(
                ui,
                "Ukuran batch",
                "Jumlah baris per batch arsip dan batas pembacaan per halaman urlscan.",
                &mut self.settings.batch_size,
                1..=4096,
            );
            numeric_input(
                ui,
                "Ukuran halaman urlscan",
                "Batasi hasil per permintaan untuk mengendalikan ukuran respons.",
                &mut self.settings.urlscan_page,
                1..=URLSCAN_PAGE_LIMIT,
            );
            numeric_input(
                ui,
                "Batas permintaan API",
                if self.settings.continuous { "Jumlah maksimum permintaan urlscan per jam." } else { "Jumlah maksimum permintaan urlscan dalam satu run." },
                &mut self.settings.max_requests,
                1..=500,
            );
            input_title(
                ui,
                "Jeda antarbatch",
                "Waktu tunggu tambahan antarbatch dalam milidetik.",
            );
            ui.add(
                egui::DragValue::new(&mut self.settings.pause_ms)
                    .range(0..=5000)
                    .speed(10.0)
                    .suffix(" ms"),
            );
            let online_limit = self
                .settings
                .urlscan_page_size()
                .saturating_mul(self.settings.max_requests)
                .min(self.settings.max_rows);
            if self.settings.use_urlscan
                && !self.settings.public_feeds_enabled()
                && !self.settings.continuous
                && self.settings.archive_path.trim().is_empty()
                && !self.settings.has_crawl_input()
                && self.settings.target > online_limit
            {
                ui.add_space(7.0);
                ui.label(
                    RichText::new(format!(
                        "Pengaturan ini mengizinkan hingga {} entri mentah dari urlscan. Tambahkan arsip lokal untuk mengejar target ini.",
                        number(online_limit)
                    ))
                    .size(12.0)
                    .color(AMBER),
                );
            }
        });
    }

    fn history_view(&mut self, ui: &mut Ui) {
        title(
            ui,
            "Riwayat pencarian",
            "Buka kembali hasil run untuk meninjau kandidat atau mengekspornya.",
        );
        ui.add_space(16.0);
        self.notice(ui);
        if ui
            .add_enabled(self.job.is_none(), Button::new("Muat ulang"))
            .clicked()
        {
            self.reload_history(self.selected.as_ref().map(|run| run.id));
        }
        ui.add_space(8.0);
        if self.history.is_empty() {
            panel(16).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                empty(
                    ui,
                    "Belum ada riwayat",
                    "Run yang tersimpan akan muncul di sini.",
                );
            });
            return;
        }

        let mut open = None;
        for run in &self.history {
            panel(12).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::Sides::new().show(
                    ui,
                    |ui| {
                        ui.label(
                            RichText::new(format!("Run #{}", run.id))
                                .size(15.0)
                                .strong()
                                .color(TEXT),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} kandidat · {} entri mentah",
                                number(run.new),
                                number(run.raw)
                            ))
                            .color(MUTED),
                        );
                    },
                    |ui| {
                        let (label, color) = run_status(&run.status, false);
                        ui.vertical(|ui| {
                            status_dot(ui, label, color);
                            if ui
                                .add_enabled(self.job.is_none(), Button::new("Buka hasil"))
                                .clicked()
                            {
                                open = Some(run.clone());
                            }
                        });
                    },
                );
                if !run.started_at.is_empty() {
                    ui.label(
                        RichText::new(&run.started_at)
                            .monospace()
                            .size(11.0)
                            .color(MUTED),
                    );
                }
            });
            ui.add_space(3.0);
        }
        if let Some(run) = open {
            self.load_run(run);
            self.view = View::Search;
        }
    }
}

impl eframe::App for DesktopApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let compact = ui.available_width() < 850.0;
        egui::Panel::top("app-header")
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(CHROME)
                    .inner_margin(Margin::symmetric(22, 12)),
            )
            .show(ui, |ui| self.header(ui));
        if compact {
            egui::Panel::top("app-tabs")
                .resizable(false)
                .frame(
                    Frame::NONE
                        .fill(CHROME)
                        .inner_margin(Margin::symmetric(12, 7)),
                )
                .show(ui, |ui| self.compact_nav(ui));
        } else {
            egui::Panel::left("app-sidebar")
                .resizable(false)
                .exact_size(191.0)
                .frame(
                    Frame::NONE
                        .fill(CHROME)
                        .inner_margin(Margin::symmetric(12, 14)),
                )
                .show(ui, |ui| self.side_nav(ui));
        }
        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(BG)
                    .inner_margin(Margin::symmetric(if compact { 13 } else { 25 }, 20)),
            )
            .show(ui, |ui| match self.view {
                View::Search => self.search(ui),
                View::Settings | View::History => {
                    egui::ScrollArea::vertical()
                        .id_salt(self.view.label())
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.view == View::Settings {
                                self.settings(ui);
                            } else {
                                self.history_view(ui);
                            }
                        });
                }
            });
    }
}

impl Drop for DesktopApp {
    fn drop(&mut self) {
        if let Some(job) = &self.job {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }
}

fn install_theme(ctx: &egui::Context) {
    let mut style = egui::Style {
        visuals: egui::Visuals::dark(),
        ..egui::Style::default()
    };
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = PANEL;
    style.visuals.extreme_bg_color = BG;
    style.visuals.faint_bg_color = CHROME;
    style.visuals.selection.bg_fill = HOVER;
    style.visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    let widgets = &mut style.visuals.widgets;
    widgets.inactive.bg_fill = CHROME;
    widgets.inactive.weak_bg_fill = CHROME;
    widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.hovered.bg_fill = HOVER;
    widgets.hovered.weak_bg_fill = HOVER;
    widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.active.bg_fill = HOVER;
    widgets.active.weak_bg_fill = HOVER;
    widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, MUTED);
    style.spacing.item_spacing = vec2(8.0, 7.0);
    style.spacing.interact_size = vec2(44.0, 31.0);
    style.spacing.button_padding = vec2(10.0, 5.0);
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(14.0));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(13.5));
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::monospace(12.5));
    ctx.set_global_style(style);

    if let Some(system_root) = std::env::var_os("WINDIR") {
        let font = PathBuf::from(system_root).join("Fonts").join("segoeui.ttf");
        if let Ok(bytes) = fs::read(font) {
            let mut fonts = egui::FontDefinitions::default();
            let name = "segoe-ui".to_owned();
            fonts
                .font_data
                .insert(name.clone(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, name);
            ctx.set_fonts(fonts);
        }
    }
}

fn brand_mark(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 8, HOVER);
    ui.painter()
        .rect_stroke(rect, 8, Stroke::new(1.0, BORDER), StrokeKind::Inside);
    let center = rect.center();
    for offset in [-7.0, 0.0, 7.0] {
        ui.painter().line_segment(
            [
                pos2(center.x - 6.0, center.y + 6.0 + offset * 0.55),
                pos2(center.x + 6.0, center.y - 6.0 + offset * 0.55),
            ],
            Stroke::new(1.7, ACCENT),
        );
    }
}

fn panel(padding: i8) -> Frame {
    Frame::NONE
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(10)
        .inner_margin(Margin::same(padding))
}

fn primary_button(caption: &'static str) -> Button<'static> {
    Button::new(RichText::new(caption).strong().color(BG))
        .fill(ACCENT)
        .stroke(Stroke::NONE)
        .min_size(vec2(138.0, 36.0))
        .corner_radius(7)
}

fn title(ui: &mut Ui, text: &str, subtext: &str) {
    ui.label(RichText::new(text).size(32.0).strong().color(TEXT));
    ui.label(RichText::new(subtext).size(14.0).color(MUTED));
}

fn empty(ui: &mut Ui, heading: &str, description: &str) {
    ui.add_space(15.0);
    ui.label(RichText::new(heading).size(15.0).strong().color(TEXT));
    ui.label(RichText::new(description).color(MUTED));
    ui.add_space(8.0);
}

fn column_label(ui: &mut Ui, width: f32, value: &str, color: Color32) -> egui::Response {
    ui.allocate_ui_with_layout(
        vec2(width, 24.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_width(width);
            ui.add(Label::new(RichText::new(value).color(color).size(12.5)).truncate())
        },
    )
    .inner
}

fn status_dot(ui: &mut Ui, label: &str, color: Color32) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.4, color);
        ui.label(RichText::new(label).size(12.5).strong().color(color));
    });
}

fn run_status(value: &str, stopping: bool) -> (&str, Color32) {
    if stopping {
        return ("Menghentikan", AMBER);
    }
    match value {
        "running" => ("Sedang mencari", TEAL),
        "waiting" => ("Menunggu sumber", AMBER),
        "completed" => ("Selesai", TEAL),
        "limited" => ("Terbatas kuota", AMBER),
        "stopped" => ("Dihentikan", AMBER),
        "failed" => ("Gagal", ERROR),
        "" => ("Siap", MUTED),
        unknown => (unknown, MUTED),
    }
}

fn input_title(ui: &mut Ui, name: &str, help: &str) {
    ui.label(RichText::new(name).strong().color(TEXT));
    ui.label(RichText::new(help).size(12.0).color(MUTED));
}

fn numeric_input(
    ui: &mut Ui,
    name: &str,
    help: &str,
    value: &mut usize,
    range: std::ops::RangeInclusive<usize>,
) {
    input_title(ui, name, help);
    ui.add(egui::DragValue::new(value).range(range).speed(1.0));
    ui.add_space(6.0);
}

fn number(value: usize) -> String {
    let digits = value.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push('.');
        }
        grouped.push(digit);
    }
    grouped
}
