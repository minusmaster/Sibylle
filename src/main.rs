mod clipboard;
mod crypto;
mod fido;
mod import;
mod key;
mod storage;
mod ui;

use adw::prelude::*;
use gtk::{gdk, glib};
use std::cell::OnceCell;
use std::rc::Rc;

pub const APP_ID: &str = "fr.omint.sibylle";

/// Orange du logo. Hors de Cinnamon, la libadwaita de Mint rend la couleur d'accent transparente :
/// sans ceci, les boutons principaux sont invisibles en mode clair.
const ACCENT: &str = "@define-color accent_bg_color #ed5b00; @define-color accent_fg_color white;
:root { --accent-bg-color: #ed5b00; --accent-fg-color: white; }";

fn main() -> glib::ExitCode {
    gdk::set_allowed_backends("wayland");
    // Instance unique : un second lancement réaffiche la fenêtre du premier.
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gtk::gio::ApplicationFlags::HANDLES_COMMAND_LINE)
        .build();
    for (name, short, help) in [
        ("launcher", b'l', "Fenêtre compacte, fermée après la copie"),
        ("quick", b'q', "Ouvrir en dérivation rapide, sans profil"),
    ] {
        app.add_main_option(name, short.into(), glib::OptionFlags::NONE, glib::OptionArg::None, help, None);
    }
    app.connect_startup(|_| {
        let css = gtk::CssProvider::new();
        css.load_from_string(ACCENT);
        let display = gdk::Display::default().expect("GTK a ouvert l'affichage");
        gtk::style_context_add_provider_for_display(&display, &css, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
    });
    let window: Rc<OnceCell<Rc<ui::Ui>>> = Rc::default();
    app.connect_command_line(move |app, cmd| {
        let options = cmd.options_dict();
        window.get_or_init(|| ui::Ui::new(app)).present(options.contains("launcher"), options.contains("quick"));
        glib::ExitCode::SUCCESS
    });
    app.run()
}
