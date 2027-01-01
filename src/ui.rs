//! Fenêtre principale, mode rapide et dialogue de profil.

use crate::clipboard::Clipboard;
use crate::crypto::{self, Rules, Secret, MAX_LENGTH, MIN_LENGTH};
use crate::fido;
use crate::import::{self, Parsed};
use crate::key::{self, KeyRing, KeySecret};
use crate::storage::{Config, Kind, Profile, Store};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::{Cell, RefCell};
use std::ffi::CStr;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Copie le texte d'un champ dans une mémoire effacée après usage.
/// `Editable::text()` laisserait une copie non effacée dans le tas.
fn read_secret(entry: &impl IsA<gtk::Editable>) -> Secret {
    // SAFETY: GTK renvoie une chaîne UTF-8 terminée par NUL, valide tant que le
    // champ n'est pas modifié ; elle est copiée aussitôt, dans le fil principal.
    let text = unsafe { CStr::from_ptr(gtk::ffi::gtk_editable_get_text(entry.as_ref().as_ptr())) };
    Zeroizing::new(text.to_str().unwrap_or_default().to_owned())
}

fn is_blank(entry: &impl IsA<gtk::Editable>) -> bool {
    read_secret(entry).is_empty()
}

/// Le titre standard d'un toast est tronqué et lu comme du balisage.
fn plain_toast(text: &str) -> adw::Toast {
    let label = gtk::Label::builder().label(text).wrap(true).css_classes(["heading"]).build();
    adw::Toast::builder().custom_title(&label).build()
}

fn icon_button(icon: &str, tooltip: &str) -> gtk::Button {
    gtk::Button::builder()
        .icon_name(icon)
        .tooltip_text(tooltip)
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build()
}

/// Page d'aide affichée à la place de la liste, avec ses boutons.
fn status_page(icon: &str, title: &str, text: &str, buttons: &[&gtk::Button]) -> adw::StatusPage {
    let column =
        gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(12).halign(gtk::Align::Center).build();
    buttons.iter().for_each(|b| column.append(*b));
    let page =
        adw::StatusPage::builder().icon_name(icon).title(title).description(text).child(&column).vexpand(true).build();
    page.add_css_class("compact");
    page
}

/// Bouton « ⋮ » ou « ☰ » et la colonne de choix qu'il ouvre.
struct Menu {
    button: gtk::MenuButton,
    popover: gtk::Popover,
    choices: gtk::Box,
}

impl Menu {
    fn new(icon: &str, tooltip: &str) -> Self {
        let choices = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let popover = gtk::Popover::builder().child(&choices).css_classes(["menu"]).build();
        let button = gtk::MenuButton::builder()
            .icon_name(icon)
            .tooltip_text(tooltip)
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .popover(&popover)
            .build();
        Menu { button, popover, choices }
    }

    fn add(&self, label: &str, ui: &Rc<Ui>, action: impl Fn(&Rc<Ui>) + 'static) {
        let text = gtk::Label::builder().label(label).xalign(0.0).build();
        let button = gtk::Button::builder().child(&text).css_classes(["flat"]).build();
        let (ui, popover) = (ui.clone(), self.popover.downgrade());
        button.connect_clicked(move |_| {
            if let Some(popover) = popover.upgrade() {
                popover.popdown();
            }
            action(&ui);
        });
        self.choices.append(&button);
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n > 1 { many } else { one })
}

fn key_switch(active: bool) -> adw::SwitchRow {
    adw::SwitchRow::builder()
        .title("Exiger la clé de sécurité")
        .subtitle("En plus du mot de passe maître")
        .active(active)
        .build()
}

const COPY_LABEL: &str = "Copier le mot de passe";
const HINT: &str = "Tape-le avec soin : Sibylle ne peut pas signaler une erreur de frappe.";

pub struct Ui {
    app: adw::Application,
    window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: gtk::Stack,
    /// « list », « welcome » (aucun site) ou « nothing » (recherche sans résultat).
    content: gtk::Stack,
    search: gtk::SearchEntry,
    list: gtk::ListBox,
    site: adw::EntryRow,
    login: adw::EntryRow,
    saved: gtk::ToggleButton,
    quick: gtk::ToggleButton,
    quick_key: adw::SwitchRow,
    recent: gtk::CheckButton,
    add_first: gtk::Button,
    add_query: gtk::Button,
    /// Zone du bas : n'apparaît que lorsqu'il y a un mot de passe à calculer.
    panel: gtk::Box,
    heading: gtk::Label,
    hint: gtk::Label,
    master: gtk::PasswordEntry,
    copy: gtk::Button,
    reveal: gtk::ToggleButton,
    output: gtk::Label,
    clipboard: Rc<Clipboard>,
    store: Store,
    config: RefCell<Config>,
    profiles: RefCell<Vec<Profile>>,
    /// Clés de sécurité enregistrées, s'il y en a.
    keys: RefCell<Option<KeyRing>>,
    /// Indices de `profiles` affichés, dans l'ordre des lignes.
    shown: RefCell<Vec<usize>>,
    /// Champs secrets du dialogue ouvert, vidés eux aussi après inactivité.
    dialog_secrets: RefCell<Vec<gtk::Editable>>,
    launcher: Cell<bool>,
    busy: Cell<bool>,
    /// Liste en cours de reconstruction : masquer la zone du bas ferait perdre le focus.
    refreshing: Cell<bool>,
    /// Incrémenté à chaque effacement : un calcul lancé avant est abandonné.
    epoch: Cell<u32>,
    last_activity: Cell<Instant>,
}

impl Ui {
    pub fn new(app: &adw::Application) -> Rc<Self> {
        let store = Store::new(glib::user_config_dir().join("sibylle"));
        let loaded = store.load_config().and_then(|c| Ok((c, store.load_profiles()?, store.load_keys()?)));
        let (config, profiles, keys, error) = match loaded {
            Ok((config, profiles, keys)) => (config, profiles, keys, None),
            Err(e) => (Config::default(), Vec::new(), None, Some(e)),
        };

        let add = icon_button("list-add-symbolic", "Ajouter un site (Ctrl+N)");
        let saved = gtk::ToggleButton::builder().label("Mes sites").active(true).build();
        let quick = gtk::ToggleButton::builder()
            .label("Rapide")
            .tooltip_text("Calculer un mot de passe sans rien enregistrer (Ctrl+D)")
            .group(&saved)
            .build();
        let tabs = gtk::Box::builder().css_classes(["linked"]).build();
        tabs.append(&saved);
        tabs.append(&quick);
        let recent = gtk::CheckButton::builder().label("Derniers utilisés d'abord").active(config.sort_recent).build();
        let menu = Menu::new("open-menu-symbolic", "Menu");
        let header = adw::HeaderBar::builder().title_widget(&tabs).decoration_layout(":close").build();
        header.pack_start(&add);
        header.pack_end(&menu.button);

        let search =
            gtk::SearchEntry::builder().placeholder_text("Rechercher un site, un identifiant…").search_delay(0).build();
        let list = gtk::ListBox::builder().css_classes(["boxed-list"]).valign(gtk::Align::Start).build();
        let scroll =
            gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&list).build();
        let browse = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let add_first =
            gtk::Button::builder().label("Ajouter un site").css_classes(["pill", "suggested-action"]).build();
        let try_quick = gtk::Button::builder().label("Essayer sans enregistrer").css_classes(["pill"]).build();
        let import = gtk::Button::builder().label("Importer d'une autre application").css_classes(["pill"]).build();
        let add_query = gtk::Button::builder().can_shrink(true).css_classes(["pill", "suggested-action"]).build();
        let welcome = status_page(
            "dialog-password-symbolic",
            "Bienvenue",
            "Retiens un seul mot de passe maître : Sibylle recalcule ceux de tous tes sites, sans jamais les stocker.",
            &[&add_first, &import, &try_quick],
        );
        let nothing = status_page("system-search-symbolic", "Aucun résultat", "", &[&add_query]);
        let content = gtk::Stack::new();
        content.add_named(&scroll, Some("list"));
        content.add_named(&welcome, Some("welcome"));
        content.add_named(&nothing, Some("nothing"));
        browse.append(&search);
        browse.append(&content);

        let site = adw::EntryRow::builder().title("Site ou service").build();
        let login = adw::EntryRow::builder().title("Identifiant (e-mail, pseudo…)").build();
        let fields = adw::PreferencesGroup::builder()
            .title("Sans rien enregistrer")
            .description("Retape les mêmes informations pour retrouver le même mot de passe.")
            .build();
        fields.add(&site);
        fields.add(&login);
        let quick_key = key_switch(false);
        quick_key.set_visible(keys.is_some());
        fields.add(&quick_key);
        let stack = gtk::Stack::builder()
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .transition_type(gtk::StackTransitionType::Crossfade)
            .build();
        stack.add_named(&browse, Some("browse"));
        stack.add_named(&fields, Some("quick"));

        let master = gtk::PasswordEntry::builder()
            .placeholder_text("Mot de passe maître")
            .show_peek_icon(true)
            .hexpand(true)
            .build();
        master.update_property(&[gtk::accessible::Property::Label("Mot de passe maître")]);
        let copy = gtk::Button::builder()
            .label(COPY_LABEL)
            .hexpand(true)
            .height_request(40)
            .css_classes(["suggested-action"])
            .build();
        let reveal = gtk::ToggleButton::builder()
            .icon_name("view-reveal-symbolic")
            .tooltip_text("Afficher le mot de passe du site")
            .build();
        let output = gtk::Label::builder()
            .css_classes(["monospace", "title-4"])
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::Char)
            .visible(false)
            .build();
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.append(&copy);
        buttons.append(&reveal);

        let heading = gtk::Label::builder()
            .css_classes(["heading"])
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .build();
        let hint =
            gtk::Label::builder().label(HINT).css_classes(["caption", "dim-label"]).xalign(0.0).wrap(true).build();
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        panel.append(&heading);
        panel.append(&master);
        panel.append(&hint);
        panel.append(&output);
        panel.append(&buttons);
        // Autour de la liste seulement : un message ne recouvre pas le bouton Copier.
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&stack));
        let toolbar = adw::ToolbarView::builder().bottom_bar_style(adw::ToolbarStyle::RaisedBorder).build();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&toasts));
        toolbar.add_bottom_bar(&panel);
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Sibylle")
            .default_width(440)
            .default_height(560)
            .content(&toolbar)
            .build();

        let ui = Rc::new(Ui {
            app: app.clone(),
            clipboard: Clipboard::new(window.clipboard()),
            window,
            toasts,
            stack,
            content,
            search,
            list,
            site,
            login,
            saved,
            quick,
            quick_key,
            recent,
            add_first,
            add_query,
            panel,
            heading,
            hint,
            master,
            copy,
            reveal,
            output,
            store,
            config: RefCell::new(config),
            profiles: RefCell::new(profiles),
            keys: RefCell::new(keys),
            shown: RefCell::default(),
            dialog_secrets: RefCell::default(),
            launcher: Cell::new(false),
            busy: Cell::new(false),
            refreshing: Cell::new(false),
            epoch: Cell::new(0),
            last_activity: Cell::new(Instant::now()),
        });
        ui.connect(&add, &import, &try_quick);
        menu.add("Importer d'une autre application…", &ui, |ui| ui.choose_import());
        menu.button.set_primary(true); // F10
        menu.add("Clé de sécurité…", &ui, |ui| ui.manage_keys());
        menu.choices.append(&ui.recent);
        ui.refresh();
        if let Some(error) = error {
            ui.fatal(&error);
        }
        ui
    }

    fn connect(self: &Rc<Self>, add: &gtk::Button, import: &gtk::Button, try_quick: &gtk::Button) {
        let ui = self.clone();
        add.connect_clicked(move |_| ui.edit(None, ""));
        let ui = self.clone();
        self.add_first.connect_clicked(move |_| ui.edit(None, ""));
        let ui = self.clone();
        self.add_query.connect_clicked(move |_| ui.edit(None, &ui.search.text()));
        let ui = self.clone();
        import.connect_clicked(move |_| ui.choose_import());
        let ui = self.clone();
        try_quick.connect_clicked(move |_| ui.set_quick(true));
        let ui = self.clone();
        self.quick.connect_toggled(move |b| {
            ui.stack.set_visible_child_name(if b.is_active() { "quick" } else { "browse" });
            ui.update();
            ui.focus_first();
        });
        let ui = self.clone();
        self.recent.connect_toggled(move |b| {
            ui.config.borrow_mut().sort_recent = b.is_active();
            let saved = ui.store.save_config(&ui.config.borrow());
            if let Err(e) = saved {
                ui.toast(&e);
            }
            ui.refresh();
        });
        let ui = self.clone();
        self.search.connect_search_changed(move |_| ui.refresh());
        let ui = self.clone();
        self.search.connect_activate(move |_| {
            if ui.selected().is_some() {
                ui.master.grab_focus();
            } else {
                ui.edit(None, &ui.search.text());
            }
        });
        let ui = self.clone();
        self.list.connect_row_selected(move |_, _| ui.update());
        let ui = self.clone();
        self.list.connect_row_activated(move |_, _| {
            ui.master.grab_focus();
        });
        for row in [&self.site, &self.login] {
            let ui = self.clone();
            row.connect_changed(move |_| ui.update());
            let ui = self.clone();
            row.connect_entry_activated(move |_| {
                ui.window.child_focus(gtk::DirectionType::TabForward);
            });
        }
        let ui = self.clone();
        self.quick_key.connect_active_notify(move |_| ui.update());
        let ui = self.clone();
        self.master.connect_changed(move |_| ui.update());
        let ui = self.clone();
        self.master.connect_activate(move |_| ui.run(false));
        let ui = self.clone();
        self.copy.connect_clicked(move |_| ui.run(false));
        let ui = self.clone();
        self.reveal.connect_toggled(move |b| {
            if b.is_active() {
                ui.run(true);
            } else {
                ui.output.set_visible(false);
                ui.output.set_text("");
            }
        });

        // Phase de capture : avant que les champs ne consomment Échap et les flèches.
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let ui = self.clone();
        keys.connect_key_pressed(move |_, key, _, state| ui.key(key, state));
        self.window.add_controller(keys);
        let motion = gtk::EventControllerMotion::new();
        let ui = self.clone();
        motion.connect_motion(move |_, _, _| ui.last_activity.set(Instant::now()));
        self.window.add_controller(motion);
        let ui = self.clone();
        glib::timeout_add_seconds_local(1, move || {
            let limit = Duration::from_secs(ui.config.borrow().idle_seconds.into());
            if ui.last_activity.get().elapsed() >= limit {
                ui.wipe();
            }
            glib::ControlFlow::Continue
        });

        let ui = self.clone();
        self.window.connect_close_request(move |_| {
            ui.close();
            glib::Propagation::Stop
        });
    }

    pub fn present(&self, launcher: bool, quick: bool) {
        self.launcher.set(launcher);
        self.last_activity.set(Instant::now());
        self.set_quick(quick);
        self.window.present();
        if self.window.visible_dialog().is_none() {
            self.focus_first();
        }
    }

    fn set_quick(&self, on: bool) {
        if on { &self.quick } else { &self.saved }.set_active(true);
    }

    fn focus_first(&self) {
        if self.quick.is_active() {
            self.site.grab_focus();
        } else if self.profiles.borrow().is_empty() {
            self.add_first.grab_focus();
        } else {
            self.search.grab_focus();
        }
    }

    fn key(self: &Rc<Self>, key: gdk::Key, state: gdk::ModifierType) -> glib::Propagation {
        self.last_activity.set(Instant::now());
        if self.window.visible_dialog().is_some() {
            return glib::Propagation::Proceed;
        }
        let ctrl = state.contains(gdk::ModifierType::CONTROL_MASK);
        match key {
            gdk::Key::Escape => {
                let empty = [self.search.text(), self.site.text(), self.login.text()].iter().all(|t| t.is_empty())
                    && is_blank(&self.master);
                self.reset();
                if empty || self.launcher.get() {
                    self.close();
                } else {
                    self.focus_first();
                }
            }
            gdk::Key::Down if !self.quick.is_active() => self.move_selection(1),
            gdk::Key::Up if !self.quick.is_active() => self.move_selection(-1),
            gdk::Key::n if ctrl => self.edit(None, ""),
            gdk::Key::d if ctrl => self.set_quick(!self.quick.is_active()),
            gdk::Key::e if ctrl && !self.quick.is_active() => {
                if let Some(i) = self.selected() {
                    self.edit(Some(i), "");
                }
            }
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    }

    fn move_selection(&self, step: i32) {
        let current = self.list.selected_row().map_or(-1, |r| r.index());
        let Some(row) = self.list.row_at_index((current + step).max(0)) else { return };
        self.list.select_row(Some(&row));
        // Fait défiler jusqu'à la ligne sans quitter le champ en cours de saisie.
        if let (Some(view), Some(bounds)) = (
            self.list.ancestor(gtk::ScrolledWindow::static_type()).and_downcast::<gtk::ScrolledWindow>(),
            row.compute_bounds(&self.list),
        ) {
            let (top, height) = (f64::from(bounds.y()), f64::from(bounds.height()));
            view.vadjustment().clamp_page(top, top + height);
        }
    }

    /// Efface toutes les saisies secrètes et abandonne le calcul en cours.
    fn wipe(&self) {
        self.epoch.set(self.epoch.get().wrapping_add(1));
        self.master.set_text("");
        self.reveal.set_active(false);
        for row in self.dialog_secrets.borrow().iter() {
            row.set_text("");
        }
    }

    fn reset(&self) {
        self.wipe();
        self.search.set_text("");
        self.site.set_text("");
        self.login.set_text("");
    }

    /// Masque la fenêtre ; le processus s'arrête une fois le presse-papiers vidé.
    fn close(&self) {
        self.reset();
        self.window.set_visible(false);
        if !self.clipboard.is_pending() {
            self.app.quit();
        }
    }

    fn toast(&self, text: &str) {
        self.toasts.add_toast(plain_toast(text));
    }

    /// Fichier illisible : on s'arrête, plutôt que de l'écraser ou de dériver avec d'autres réglages.
    fn fatal(&self, error: &str) {
        let dialog = adw::AlertDialog::new(Some("Fichier de configuration illisible"), Some(error));
        dialog.add_response("quit", "Quitter");
        let app = self.app.clone();
        dialog.connect_response(None, move |_, _| app.quit());
        dialog.present(Some(&self.window));
    }

    fn selected(&self) -> Option<usize> {
        let row = self.list.selected_row()?.index();
        self.shown.borrow().get(usize::try_from(row).ok()?).copied()
    }

    /// Profil à dériver : la sélection, ou un profil temporaire en mode rapide.
    fn target(&self) -> Option<Profile> {
        if !self.quick.is_active() {
            return self.profiles.borrow().get(self.selected()?).cloned();
        }
        let name = self.site.text().trim().to_string();
        let config = self.config.borrow();
        (!name.is_empty()).then(|| Profile {
            name,
            login: self.login.text().into(),
            tags: Vec::new(),
            last_used: 0,
            key: self.quick_key.is_active(),
            kdf: config.kdf.clone(),
            kind: Kind::Derived { rules: config.rules.clone(), counter: 1 },
        })
    }

    /// Une entrée a changé : masque l'ancien résultat, active ou non les boutons.
    fn update(&self) {
        if self.refreshing.get() {
            return;
        }
        self.reveal.set_active(false);
        let target = self.target();
        match &target {
            Some(p) => self.heading.set_text(&format!("Mot de passe pour {}", p.name)),
            None => self.heading.set_text("Mot de passe"),
        }
        self.panel.set_visible(target.is_some() || self.quick.is_active());
        self.hint.set_text(HINT);
        self.copy.set_label(COPY_LABEL);
        let ready = !self.busy.get() && !is_blank(&self.master) && target.is_some();
        self.copy.set_sensitive(ready);
        self.reveal.set_sensitive(ready);
    }

    fn run(self: &Rc<Self>, show: bool) {
        if self.busy.get() || is_blank(&self.master) {
            return;
        }
        let Some(profile) = self.target() else { return };
        let master = read_secret(&self.master);
        self.busy.set(true);
        self.copy.set_sensitive(false);
        if !show {
            self.copy.set_label("Calcul…");
        }
        let epoch = self.epoch.get();
        let ui = self.clone();
        glib::spawn_future_local(async move {
            let job = profile.clone();
            let key = if profile.key { ui.key_secret().await } else { None };
            // Toucher annulé, ou saisies effacées pendant l'attente.
            if (profile.key && key.is_none()) || ui.epoch.get() != epoch {
                ui.busy.set(false);
                return ui.update();
            }
            let result = gio::spawn_blocking(move || job.reveal(&master, key.as_ref())).await;
            ui.busy.set(false);
            let stale = ui.epoch.get() != epoch || (show && !ui.reveal.is_active());
            if !show || stale {
                ui.update();
            } else {
                ui.copy.set_sensitive(true);
            }
            if stale {
                return;
            }
            match result.unwrap_or_else(|_| Err("Le calcul a échoué".into())) {
                Err(e) => ui.toast(&e),
                Ok(secret) if show => {
                    ui.output.set_text(&secret);
                    ui.output.set_visible(true);
                }
                Ok(secret) => ui.finish_copy(secret, &profile),
            }
        });
    }

    fn finish_copy(self: &Rc<Self>, secret: Secret, profile: &Profile) {
        let seconds = self.config.borrow().clipboard_seconds;
        let ui = self.clone();
        let cleared = move || {
            if ui.window.is_visible() {
                ui.hint.set_text(HINT);
            } else {
                ui.app.quit();
            }
        };
        if let Err(e) = self.clipboard.copy(secret, seconds, cleared) {
            return self.toast(&e);
        }
        let mut profiles = self.profiles.borrow().clone();
        if !self.quick.is_active() {
            if let Some(p) = profiles.iter_mut().find(|p| *p == profile) {
                p.last_used = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                self.commit(profiles);
            }
        }
        // Après `commit`, qui remet les libellés par défaut.
        self.copy.set_label("✓ Copié");
        self.hint.set_text(&format!("✓ {} : copié. Presse-papiers vidé dans {seconds} s.", profile.name));
        let (ui, epoch) = (self.clone(), self.epoch.get());
        glib::timeout_add_local_once(Duration::from_millis(600), move || {
            if ui.epoch.get() != epoch {
                return;
            }
            if ui.launcher.get() {
                ui.close();
            } else if !ui.busy.get() {
                ui.copy.set_label(COPY_LABEL);
            }
        });
    }

    /// Écrit d'abord sur le disque : la liste affichée reflète toujours le fichier.
    fn commit(self: &Rc<Self>, profiles: Vec<Profile>) -> bool {
        if let Err(e) = self.store.save_profiles(&profiles) {
            self.toast(&e);
            return false;
        }
        self.profiles.replace(profiles);
        self.refresh();
        true
    }

    // shortcut: toutes les lignes sont recréées à chaque frappe, passer à GtkListView au-delà de ~1000 profils.
    fn refresh(self: &Rc<Self>) {
        let query = self.search.text();
        let recent = self.config.borrow().sort_recent;
        let previous = self.selected();
        let indices: Vec<usize> = {
            let profiles = self.profiles.borrow();
            let mut hits: Vec<_> =
                profiles.iter().enumerate().filter_map(|(i, p)| Some((p.matches(&query)?, i))).collect();
            hits.sort_by_cached_key(|(rank, i)| {
                let p = &profiles[*i];
                (*rank, if recent { u64::MAX - p.last_used } else { 0 }, p.name.to_lowercase(), p.login.clone())
            });
            hits.into_iter().map(|(_, i)| i).collect()
        };
        self.refreshing.set(true);
        // Vider d'abord `shown` : la suppression des lignes émet row-selected.
        self.shown.borrow_mut().clear();
        self.list.remove_all();
        for &i in &indices {
            let row = self.row(i);
            self.list.append(&row);
        }
        // Pendant une recherche, le meilleur résultat ; sinon on garde la sélection.
        let keep = if query.is_empty() { indices.iter().position(|i| Some(*i) == previous) } else { None };
        let (empty, found) = (self.profiles.borrow().is_empty(), !indices.is_empty());
        self.content.set_visible_child_name(match (empty, found) {
            (true, _) => "welcome",
            (_, true) => "list",
            _ => "nothing",
        });
        self.search.set_visible(!empty);
        self.recent.set_visible(self.profiles.borrow().len() > 1);
        self.add_query.set_label(&format!("Ajouter « {} »", query.trim()));
        self.shown.replace(indices);
        self.list.select_row(self.list.row_at_index(keep.unwrap_or(0) as i32).as_ref());
        self.refreshing.set(false);
        self.update();
    }

    fn row(self: &Rc<Self>, index: usize) -> adw::ActionRow {
        let profile = &self.profiles.borrow()[index];
        let details: Vec<&str> = std::iter::once(&profile.login)
            .chain(&profile.tags)
            .map(String::as_str)
            .chain(profile.key.then_some("clé de sécurité"))
            .filter(|s| !s.is_empty())
            .collect();
        // Balisage coupé avant d'écrire le texte : « A&B » n'est pas du Pango.
        let row = adw::ActionRow::builder().use_markup(false).activatable(true).build();
        row.set_title(&profile.name);
        row.set_subtitle(&details.join(" · "));
        row.add_prefix(&adw::Avatar::new(32, Some(&profile.name), true));

        let menu = Menu::new("view-more-symbolic", "Options");
        menu.add("Modifier…", self, move |ui| ui.edit(Some(index), ""));
        menu.add("Changer de mot de passe", self, move |ui| ui.bump(index));
        row.add_suffix(&menu.button);
        row
    }

    /// Nouveau mot de passe : version suivante, ou calcul à la place d'un code conservé.
    fn bump(self: &Rc<Self>, index: usize) {
        let before = self.profiles.borrow()[index].clone();
        let mut after = before.clone();
        match &mut after.kind {
            Kind::Derived { counter, .. } => {
                let Some(next) = counter.checked_add(1) else { return };
                *counter = next;
                self.replace_profile(before, after);
            }
            Kind::Static(_) => {
                after.kind = Kind::Derived { rules: self.config.borrow().rules.clone(), counter: 1 };
                let ui = self.clone();
                self.ask(
                    &self.window,
                    "Remplacer le code conservé ?",
                    "Sibylle calculera un nouveau mot de passe et oubliera l'ancien. Le site te demandera sans doute \
                     l'ancien pour en changer : copie-le d'abord.",
                    "Remplacer",
                    move || ui.replace_profile(before.clone(), after.clone()),
                );
            }
        }
    }

    fn replace_profile(self: &Rc<Self>, before: Profile, after: Profile) {
        let swap = |ui: &Rc<Ui>, from: &Profile, to: &Profile| {
            let mut profiles = ui.profiles.borrow().clone();
            let Some(p) = profiles.iter_mut().find(|p| *p == from) else { return false };
            *p = to.clone();
            ui.commit(profiles)
        };
        if !swap(self, &before, &after) {
            return;
        }
        let toast = plain_toast(&format!("{} : nouveau mot de passe", after.name));
        toast.set_button_label(Some("Annuler"));
        toast.set_timeout(10);
        let ui = self.clone();
        toast.connect_button_clicked(move |_| {
            swap(&ui, &after, &before);
        });
        self.toasts.add_toast(toast);
    }

    fn ask(&self, parent: &impl IsA<gtk::Widget>, title: &str, body: &str, label: &str, action: impl Fn() + 'static) {
        let alert = adw::AlertDialog::new(Some(title), Some(body));
        alert.add_responses(&[("cancel", "Annuler"), ("yes", label)]);
        alert.set_response_appearance("yes", adw::ResponseAppearance::Destructive);
        alert.connect_response(Some("yes"), move |_, _| action());
        alert.present(Some(parent));
    }

    fn inform(&self, title: &str, body: &str) {
        let alert = adw::AlertDialog::new(Some(title), Some(body));
        alert.add_response("ok", "OK");
        alert.present(Some(&self.window));
    }

    /// Exécute `job` (qui attend un toucher) sous un message d'attente. None : annulé.
    async fn wait_touch<T: Send + 'static>(
        &self,
        body: &str,
        job: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Option<Result<T, String>> {
        let alert = adw::AlertDialog::new(Some("Touche ta clé"), Some(body));
        alert.add_response("cancel", "Annuler");
        let result = Rc::new(RefCell::new(None));
        let (slot, prompt) = (result.clone(), alert.clone());
        glib::spawn_future_local(async move {
            let done = gio::spawn_blocking(job).await.unwrap_or_else(|_| Err("La clé n'a pas répondu".into()));
            slot.replace(Some(done));
            prompt.force_close();
        });
        alert.choose_future(Some(&self.window)).await;
        let done = result.take();
        if done.is_none() {
            fido::cancel();
        }
        done
    }

    /// Secret de clé, par un toucher ou par le code de secours. None : annulé.
    async fn key_secret(&self) -> Option<KeySecret> {
        loop {
            let ring = self.keys.borrow().clone();
            let error = match ring.clone() {
                None => "Aucune clé n'est enregistrée sur cet ordinateur.".to_string(),
                Some(ring) => match self.wait_touch("Elle clignote quand elle attend.", move || ring.unlock()).await? {
                    Ok(secret) => return Some(secret),
                    Err(e) => e,
                },
            };
            let code = gtk::PasswordEntry::builder()
                .placeholder_text("Code de secours")
                .show_peek_icon(true)
                .activates_default(true)
                .build();
            code.update_property(&[gtk::accessible::Property::Label("Code de secours")]);
            let alert = adw::AlertDialog::new(
                Some("Clé de sécurité indisponible"),
                Some(&format!("{error}\n\nSans la clé, tu peux taper ton code de secours.")),
            );
            alert.set_extra_child(Some(&code));
            alert.add_responses(&[("cancel", "Annuler"), ("go", "Réessayer")]);
            alert.set_response_appearance("go", adw::ResponseAppearance::Suggested);
            alert.set_default_response(Some("go"));
            alert.set_focus(Some(&code));
            let weak = alert.downgrade();
            code.connect_changed(move |code| {
                if let Some(alert) = weak.upgrade() {
                    alert.set_response_label("go", if is_blank(code) { "Réessayer" } else { "Utiliser le code" });
                }
            });
            self.dialog_secrets.borrow_mut().push(code.clone().upcast());
            let answer = alert.choose_future(Some(&self.window)).await;
            let typed = read_secret(&code);
            code.set_text("");
            self.dialog_secrets.borrow_mut().retain(|e| *e != code);
            if answer != "go" {
                return None;
            }
            if !typed.is_empty() {
                match key::from_code(&typed).and_then(|s| ring.map_or(Ok(s.clone()), |r| r.verify(s))) {
                    Ok(secret) => return Some(secret),
                    Err(e) => self.notice("Code refusé", &e).await,
                }
            }
        }
    }

    async fn notice(&self, title: &str, body: &str) {
        let alert = adw::AlertDialog::new(Some(title), Some(body));
        alert.add_response("ok", "OK");
        alert.choose_future(Some(&self.window)).await;
    }

    async fn show_code(&self, secret: &KeySecret) {
        let code = gtk::Label::builder()
            .label(key::to_code(secret).as_str())
            .css_classes(["monospace", "title-3"])
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build();
        let alert = adw::AlertDialog::new(
            Some("Ton code de secours"),
            Some(
                "Note-le sur papier et range-le en lieu sûr. Il remplace la clé si tu la perds, et sert à en ajouter \
                 une autre. Sans clé ni code, les mots de passe qui exigent la clé sont perdus.",
            ),
        );
        alert.set_extra_child(Some(&code));
        alert.add_response("ok", "Je l'ai noté");
        alert.choose_future(Some(&self.window)).await;
        code.set_text("");
    }

    fn manage_keys(self: &Rc<Self>) {
        let count = self.keys.borrow().as_ref().map_or(0, KeyRing::len);
        let password = |title: &str| adw::PasswordEntryRow::builder().title(title).activates_default(true).build();
        let pin = password("Code PIN de la clé, si elle en a un");
        let code = password(if count > 0 { "Code de secours" } else { "Code de secours, si tu en as déjà un" });
        let group = adw::PreferencesGroup::builder()
            .title(if count > 0 { "Ajouter une autre clé" } else { "Enregistrer une clé" })
            .description(if count > 0 {
                format!(
                    "{}. Une clé de rechange donne les mêmes mots de passe.",
                    plural(count, "clé enregistrée", "clés enregistrées")
                )
            } else {
                "YubiKey ou autre clé FIDO2. Tu choisiras, site par site, si elle est exigée en plus du mot de passe \
                 maître. Les sites déjà enregistrés ne changent pas."
                    .to_string()
            })
            .build();
        group.add(&pin);
        group.add(&code);
        self.dialog_secrets.replace(vec![pin.clone().upcast(), code.clone().upcast()]);
        let enroll = gtk::Button::builder()
            .label("Enregistrer la clé")
            .css_classes(["pill", "suggested-action"])
            .halign(gtk::Align::Center)
            .build();
        let show = gtk::Button::builder()
            .label("Revoir le code de secours")
            .css_classes(["pill"])
            .halign(gtk::Align::Center)
            .visible(count > 0)
            .build();
        let actions = adw::PreferencesGroup::new();
        let column = gtk::Box::new(gtk::Orientation::Vertical, 12);
        column.append(&enroll);
        column.append(&show);
        actions.add(&column);
        let page = adw::PreferencesPage::new();
        page.add(&group);
        page.add(&actions);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&page));
        let dialog =
            adw::Dialog::builder().title("Clé de sécurité").content_width(420).content_height(480).child(&view).build();
        dialog.set_default_widget(Some(&enroll));
        let ui = self.clone();
        dialog.connect_closed(move |_| {
            ui.dialog_secrets.take().iter().for_each(|row| row.set_text(""));
            ui.focus_first();
        });

        let ui = self.clone();
        show.connect_clicked(move |_| {
            let ui = ui.clone();
            glib::spawn_future_local(async move {
                if let Some(secret) = ui.key_secret().await {
                    ui.show_code(&secret).await;
                }
            });
        });
        let (ui, weak, first) = (self.clone(), dialog.downgrade(), pin.clone());
        enroll.connect_clicked(move |_| {
            let (ui, weak, pin, code) = (ui.clone(), weak.clone(), read_secret(&pin), read_secret(&code));
            glib::spawn_future_local(async move {
                let secret = match (!code.is_empty()).then(|| key::from_code(&code)).transpose() {
                    Ok(secret) => secret,
                    Err(e) => return ui.notice("Code refusé", &e).await,
                };
                let ring = ui.keys.borrow().clone();
                let job = move || key::enroll(ring, secret, &pin);
                let done = match ui.wait_touch("Deux fois de suite, quand elle clignote.", job).await {
                    None => return,
                    Some(done) => done.and_then(|(ring, secret)| ui.store.save_keys(&ring).map(|()| (ring, secret))),
                };
                match done {
                    Err(e) => ui.notice("Clé non enregistrée", &e).await,
                    Ok((ring, secret)) => {
                        ui.keys.replace(Some(ring));
                        ui.quick_key.set_visible(true);
                        ui.show_code(&secret).await;
                        if let Some(dialog) = weak.upgrade() {
                            dialog.close();
                        }
                    }
                }
            });
        });
        dialog.present(Some(&self.window));
        first.grab_focus();
    }

    fn choose_import(self: &Rc<Self>) {
        let filter = gtk::FileFilter::new();
        filter.set_name(Some("Exports JSON ou CSV"));
        filter.add_suffix("json");
        filter.add_suffix("csv");
        let chooser = gtk::FileDialog::builder()
            .title("Export d'Enpass, Bitwarden, KeePassXC, d'un navigateur…")
            .default_filter(&filter)
            .build();
        let ui = self.clone();
        glib::spawn_future_local(async move {
            let Ok(file) = chooser.open_future(Some(&ui.window)).await else { return };
            let Some(path) = file.path() else { return };
            let parsed = std::fs::read(path).map(Zeroizing::new).map_err(|e| e.to_string());
            match parsed.and_then(|bytes| import::parse(&bytes)) {
                Ok(parsed) => ui.confirm_import(parsed),
                Err(e) => ui.inform("Import impossible", &e),
            }
        });
    }

    fn confirm_import(self: &Rc<Self>, parsed: Parsed) {
        let keep = gtk::CheckButton::builder().active(true).valign(gtk::Align::Center).build();
        let fresh = gtk::CheckButton::builder().group(&keep).valign(gtk::Align::Center).build();
        let option = |check: &gtk::CheckButton, title: &str, subtitle: &str| {
            let row = adw::ActionRow::builder().title(title).subtitle(subtitle).activatable_widget(check).build();
            row.add_prefix(check);
            row
        };
        let mode = adw::PreferencesGroup::builder()
            .title(format!("{} à importer", plural(parsed.entries.len(), "compte", "comptes")))
            .build();
        let mut left_out = Vec::new();
        if parsed.ignored > 0 {
            left_out
                .push(format!("{} sans mot de passe ou à la corbeille", plural(parsed.ignored, "élément", "éléments")));
        }
        if parsed.totp > 0 {
            left_out.push(plural(parsed.totp, "code à usage unique (2FA)", "codes à usage unique (2FA)"));
        }
        if parsed.extras > 0 {
            left_out.push(format!("les notes ou champs secrets de {}", plural(parsed.extras, "compte", "comptes")));
        }
        if !left_out.is_empty() {
            mode.set_description(Some(&format!("Ne seront pas repris : {}.", left_out.join(", "))));
        }
        mode.add(&option(&keep, "Garder les mots de passe actuels", "Chiffrés avec ton mot de passe maître"));
        mode.add(&option(
            &fresh,
            "Seulement les sites et identifiants",
            "Sibylle calcule de nouveaux mots de passe, à changer sur chaque site",
        ));
        let password = |title: &str| adw::PasswordEntryRow::builder().title(title).activates_default(true).build();
        let master = password("Mot de passe maître");
        let confirm = password("Mot de passe maître (confirmation)");
        let secrets = adw::PreferencesGroup::builder()
            .description(
                "Un mot de passe fait de vrais mots reste reconnaissable par qui volerait le fichier et essaierait \
                 des mots de passe maîtres. Remplace ceux-là en priorité.",
            )
            .build();
        secrets.add(&master);
        secrets.add(&confirm);
        let has_keys = self.keys.borrow().is_some();
        let with_key = key_switch(has_keys);
        with_key.set_visible(has_keys);
        mode.add(&with_key);
        keep.bind_property("active", &secrets, "visible").sync_create().build();
        self.dialog_secrets.replace(vec![master.clone().upcast(), confirm.clone().upcast()]);

        let page = adw::PreferencesPage::new();
        page.add(&mode);
        page.add(&secrets);
        let cancel = gtk::Button::with_label("Annuler");
        let start = gtk::Button::builder().label("Importer").css_classes(["suggested-action"]).build();
        let header = adw::HeaderBar::builder().show_start_title_buttons(false).show_end_title_buttons(false).build();
        header.pack_start(&cancel);
        header.pack_end(&start);
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&page));
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&toasts));
        let dialog =
            adw::Dialog::builder().title("Importer").content_width(420).content_height(520).child(&view).build();
        dialog.set_default_widget(Some(&start));
        let weak = dialog.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(dialog) = weak.upgrade() {
                dialog.close();
            }
        });
        // Fermer le dialogue interrompt l'import : rien n'est écrit avant la fin.
        let open = Rc::new(Cell::new(true));
        let (ui, still_open) = (self.clone(), open.clone());
        dialog.connect_closed(move |_| {
            still_open.set(false);
            ui.dialog_secrets.take().iter().for_each(|row| row.set_text(""));
            ui.focus_first();
        });

        let (ui, weak, parsed) = (self.clone(), dialog.downgrade(), Rc::new(parsed));
        let first = master.clone();
        start.connect_clicked(move |start| {
            let (password, with_key) = (keep.is_active().then(|| read_secret(&master)), with_key.is_active());
            if password.as_ref().is_some_and(|k| k.is_empty() || **k != *read_secret(&confirm)) {
                return toasts.add_toast(plain_toast("Les deux mots de passe maîtres diffèrent ou sont vides"));
            }
            page.set_sensitive(false);
            start.set_sensitive(false);
            let (ui, weak, parsed, start, open) =
                (ui.clone(), weak.clone(), parsed.clone(), start.clone(), open.clone());
            let page = page.clone();
            glib::spawn_future_local(async move {
                // Un seul toucher pour tout l'import, et seulement s'il faut chiffrer.
                let needed = with_key && password.is_some();
                let key = if needed { ui.key_secret().await } else { None };
                if needed && key.is_none() {
                    page.set_sensitive(true);
                    return start.set_sensitive(true);
                }
                let (kdf, rules) = (ui.config.borrow().kdf.clone(), ui.config.borrow().rules.clone());
                let mut profiles = ui.profiles.borrow().clone();
                let known: Vec<_> = profiles.iter().map(|p| (p.name.to_lowercase(), p.login.clone())).collect();
                let (mut added, mut duplicates, mut failed) = (0, 0, Vec::new());
                let total = parsed.entries.len();
                for i in 0..total {
                    start.set_label(&format!("{} / {total}", i + 1));
                    let entry = &parsed.entries[i];
                    if known.contains(&(entry.name.to_lowercase(), entry.login.clone())) {
                        duplicates += 1;
                        continue;
                    }
                    let (job, kdf, rules) = (entry.clone(), kdf.clone(), rules.clone());
                    let (password, key) = (password.clone(), key.clone());
                    let result = gio::spawn_blocking(move || {
                        job.to_profile(password.as_ref().map(|p| p.as_str()), with_key, key.as_ref(), &kdf, &rules)
                    })
                    .await;
                    if !open.get() {
                        return;
                    }
                    match result {
                        Ok(Ok(profile)) => {
                            profiles.push(profile);
                            added += 1;
                        }
                        _ => failed.push(entry.name.clone()),
                    }
                }
                let saved = ui.commit(profiles);
                if let Some(dialog) = weak.upgrade() {
                    dialog.close();
                }
                if !saved {
                    return;
                }
                let mut report = Vec::new();
                if duplicates > 0 {
                    report
                        .push(format!("{} déjà dans Sibylle, non modifiés.", plural(duplicates, "compte", "comptes")));
                }
                if !failed.is_empty() {
                    report.push(format!(
                        "Non repris, à ajouter à la main (accents, ou plus de {MAX_LENGTH} caractères) : {}.",
                        failed.join(", ")
                    ));
                }
                report.push(
                    "Vérifie quelques mots de passe avant d'abandonner l'ancienne application, puis supprime le \
                     fichier exporté : il contient tout en clair."
                        .into(),
                );
                ui.inform(&plural(added, "compte importé", "comptes importés"), &report.join("\n\n"));
            });
        });
        dialog.present(Some(&self.window));
        first.grab_focus();
    }

    fn edit(self: &Rc<Self>, index: Option<usize>, suggested: &str) {
        let existing = index.map(|i| self.profiles.borrow()[i].clone());
        let (rules, counter) = match existing.as_ref().map(|p| &p.kind) {
            Some(Kind::Derived { rules, counter }) => (rules.clone(), *counter),
            _ => (self.config.borrow().rules.clone(), 1),
        };
        let sealed = match existing.as_ref().map(|p| &p.kind) {
            Some(Kind::Static(sealed)) => Some(sealed.clone()),
            _ => None,
        };
        let kdf = existing.as_ref().map_or_else(|| self.config.borrow().kdf.clone(), |p| p.kdf.clone());

        let entry = |title: &str, text: &str| adw::EntryRow::builder().title(title).text(text).build();
        let switch = |title: &str, on: bool| adw::SwitchRow::builder().title(title).active(on).build();
        let name = entry("Site ou service", existing.as_ref().map_or(suggested.trim(), |p| &p.name));
        let login = entry("Identifiant (e-mail, pseudo…)", existing.as_ref().map_or("", |p| &p.login));
        let tags = entry(
            "Étiquettes, séparées par des virgules",
            &existing.as_ref().map_or(String::new(), |p| p.tags.join(", ")),
        );
        let is_static = switch("Conserver un code existant", sealed.is_some());
        is_static.set_subtitle("Wi-Fi, digicode… au lieu d'en calculer un");
        is_static.set_visible(existing.is_none());
        let identity = adw::PreferencesGroup::new();
        for row in [&name, &login, &tags] {
            identity.add(row);
        }
        identity.add(&is_static);
        let has_keys = self.keys.borrow().is_some();
        let with_key = key_switch(existing.as_ref().map_or(has_keys, |p| p.key));
        with_key.set_visible(has_keys || with_key.is_active());
        identity.add(&with_key);

        let length = adw::SpinRow::with_range(MIN_LENGTH as f64, MAX_LENGTH as f64, 1.0);
        length.set_title("Longueur");
        length.set_value(rules.length as f64);
        let lower = switch("Minuscules", rules.lower);
        let upper = switch("Majuscules", rules.upper);
        let digits = switch("Chiffres", rules.digits);
        let symbols = entry("Symboles autorisés (vide : aucun)", &rules.symbols);
        let version = adw::SpinRow::with_range(1.0, f64::from(u32::MAX), 1.0);
        version.set_title("Version");
        version.set_subtitle("À augmenter pour changer de mot de passe");
        version.set_value(counter.into());
        let settings = adw::ExpanderRow::builder()
            .title("Réglages du mot de passe")
            .subtitle("Longueur, caractères, version")
            .build();
        settings.add_row(&length);
        for row in [&lower, &upper, &digits] {
            settings.add_row(row);
        }
        settings.add_row(&symbols);
        settings.add_row(&version);
        let generation = adw::PreferencesGroup::new();
        generation.set_description(Some(&if existing.is_some() {
            "Changer le site, l'identifiant ou un réglage change le mot de passe.".to_string()
        } else {
            format!("Sibylle calculera un mot de passe de {} caractères.", rules.length)
        }));
        generation.add(&settings);

        let password = |title: &str| adw::PasswordEntryRow::builder().title(title).build();
        let secret = password(if sealed.is_some() { "Nouveau code (vide : inchangé)" } else { "Code à conserver" });
        let master = password("Mot de passe maître");
        let confirm = password("Mot de passe maître (confirmation)");
        let encryption = adw::PreferencesGroup::builder()
            .description(
                "Le code est chiffré avec ton mot de passe maître. Après l'ajout, vérifie que tu le retrouves bien.",
            )
            .build();
        for row in [&secret, &master, &confirm] {
            encryption.add(row);
        }
        self.dialog_secrets.replace(vec![secret.clone().upcast(), master.clone().upcast(), confirm.clone().upcast()]);
        is_static.bind_property("active", &encryption, "visible").sync_create().build();
        is_static.bind_property("active", &generation, "visible").sync_create().invert_boolean().build();

        let page = adw::PreferencesPage::new();
        page.add(&identity);
        page.add(&generation);
        page.add(&encryption);
        let save = gtk::Button::builder()
            .label(if existing.is_some() { "Enregistrer" } else { "Ajouter" })
            .css_classes(["suggested-action"])
            .build();
        let cancel = gtk::Button::with_label("Annuler");
        let header = adw::HeaderBar::builder().show_start_title_buttons(false).show_end_title_buttons(false).build();
        header.pack_start(&cancel);
        header.pack_end(&save);
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&page));
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&toasts));
        let dialog = adw::Dialog::builder()
            .title(if existing.is_some() { "Modifier le site" } else { "Nouveau site" })
            .content_width(420)
            .content_height(520)
            .child(&view)
            .build();
        dialog.set_default_widget(Some(&save));
        let weak = dialog.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(dialog) = weak.upgrade() {
                dialog.close();
            }
        });
        for row in [&name, &login, &tags, &symbols] {
            row.set_activates_default(true);
        }
        for row in [&secret, &master, &confirm] {
            row.set_activates_default(true);
        }

        if let Some(index) = index {
            let delete = gtk::Button::builder().label("Supprimer ce site").css_classes(["destructive-action"]).build();
            let group = adw::PreferencesGroup::new();
            group.add(&delete);
            page.add(&group);
            let (ui, dialog) = (self.clone(), dialog.clone());
            delete.connect_clicked(move |_| ui.confirm_delete(index, &dialog));
        }

        let ui = self.clone();
        dialog.connect_closed(move |_| {
            ui.dialog_secrets.take().iter().for_each(|row| row.set_text(""));
            ui.focus_first();
        });

        let ui = self.clone();
        let first = name.clone();
        let weak = dialog.downgrade();
        save.connect_clicked(move |save| {
            let fail = |text: &str| toasts.add_toast(plain_toast(text));
            let mut profile = Profile {
                name: name.text().trim().into(),
                login: login.text().trim().into(),
                tags: tags.text().split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect(),
                last_used: index.map_or(0, |i| ui.profiles.borrow()[i].last_used),
                key: with_key.is_active(),
                kdf: kdf.clone(),
                kind: Kind::Derived {
                    rules: Rules {
                        length: length.value() as usize,
                        lower: lower.is_active(),
                        upper: upper.is_active(),
                        digits: digits.is_active(),
                        symbols: symbols.text().into(),
                    },
                    counter: version.value() as u32,
                },
            };
            if profile.name.is_empty() {
                return fail("Indique le nom du site");
            }
            let store = {
                let (ui, weak) = (ui.clone(), weak.clone());
                move |profile: Profile| {
                    let mut profiles = ui.profiles.borrow().clone();
                    match index {
                        Some(i) => profiles[i] = profile,
                        None => profiles.push(profile),
                    }
                    if ui.commit(profiles) {
                        if let Some(dialog) = weak.upgrade() {
                            dialog.close();
                        }
                    }
                }
            };
            if !is_static.is_active() {
                if let Kind::Derived { rules, .. } = &profile.kind {
                    if let Err(e) = rules.validate() {
                        settings.set_expanded(true);
                        return fail(&e);
                    }
                }
                return store(profile);
            }
            if let (Some(sealed), true) = (&sealed, is_blank(&secret)) {
                if existing.as_ref().is_some_and(|p| p.key != profile.key) {
                    return fail("Retape aussi le code conservé : il doit être chiffré à nouveau");
                }
                profile.kind = Kind::Static(sealed.clone());
                return store(profile);
            }
            let (value, key) = (read_secret(&secret), read_secret(&master));
            if key.is_empty() || *key != *read_secret(&confirm) {
                return fail("Les deux mots de passe maîtres diffèrent ou sont vides");
            }
            save.set_sensitive(false);
            let (ui, save, toasts) = (ui.clone(), save.clone(), toasts.clone());
            glib::spawn_future_local(async move {
                let secret = if profile.key { ui.key_secret().await } else { None };
                if profile.key && secret.is_none() {
                    return save.set_sensitive(true);
                }
                let job = profile.clone();
                let result =
                    gio::spawn_blocking(move || crypto::seal(job.master(&key, secret.as_ref())?, &value, &job.kdf))
                        .await;
                save.set_sensitive(true);
                match result.unwrap_or_else(|_| Err("Le calcul a échoué".into())) {
                    Ok(sealed) => {
                        profile.kind = Kind::Static(sealed);
                        store(profile);
                    }
                    Err(e) => toasts.add_toast(plain_toast(&e)),
                }
            });
        });
        dialog.present(Some(&self.window));
        first.grab_focus();
    }

    fn confirm_delete(self: &Rc<Self>, index: usize, parent: &adw::Dialog) {
        let name = self.profiles.borrow()[index].name.clone();
        let (ui, dialog) = (self.clone(), parent.clone());
        self.ask(
            parent,
            "Supprimer ce site ?",
            &format!("« {name} » et ses réglages seront perdus. Un code conservé ne pourra pas être retrouvé."),
            "Supprimer",
            move || {
                let mut profiles = ui.profiles.borrow().clone();
                profiles.remove(index);
                if ui.commit(profiles) {
                    dialog.close();
                }
            },
        );
    }
}
