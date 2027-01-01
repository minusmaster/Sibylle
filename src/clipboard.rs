//! Presse-papiers Wayland natif. Le processus sert lui-même le contenu : il doit
//! vivre jusqu'à l'effacement, et sa mort efface aussi le presse-papiers.

use crate::crypto::Secret;
use gtk::{gdk, glib};
use std::cell::RefCell;
use std::rc::Rc;

pub struct Clipboard {
    inner: gdk::Clipboard,
    timer: RefCell<Option<glib::SourceId>>,
}

impl Clipboard {
    pub fn new(inner: gdk::Clipboard) -> Rc<Self> {
        Rc::new(Clipboard { inner, timer: RefCell::new(None) })
    }

    pub fn is_pending(&self) -> bool {
        self.timer.borrow().is_some()
    }

    /// Copie `secret`, l'efface après `seconds`, puis appelle `cleared`.
    pub fn copy(self: &Rc<Self>, secret: Secret, seconds: u32, cleared: impl FnOnce() + 'static) -> Result<(), String> {
        // `from_owned` garde le Zeroizing : la mémoire est effacée avec la source.
        let bytes = glib::Bytes::from_owned(secret);
        let provider = gdk::ContentProvider::new_union(&[
            gdk::ContentProvider::for_bytes("text/plain;charset=utf-8", &bytes),
            gdk::ContentProvider::for_bytes("text/plain", &bytes),
            // Convention KDE, suivie par wl-paste et cliphist : ne pas archiver.
            gdk::ContentProvider::for_bytes("x-kde-passwordManagerHint", &glib::Bytes::from_static(b"secret")),
        ]);
        self.inner.set_content(Some(&provider)).map_err(|e| format!("Copie impossible : {e}"))?;
        let this = self.clone();
        let source = glib::timeout_add_seconds_local_once(seconds, move || {
            this.timer.take();
            // Ne pas effacer ce qu'une autre application a copié entre-temps.
            if this.inner.is_local() {
                // Texte vide plutôt que None : une sélection sans type fait planter wl-paste.
                let empty = glib::Bytes::from_static(b"");
                let empty = gdk::ContentProvider::for_bytes("text/plain;charset=utf-8", &empty);
                let _ = this.inner.set_content(Some(&empty));
            }
            cleared();
        });
        if let Some(old) = self.timer.replace(Some(source)) {
            old.remove();
        }
        Ok(())
    }
}
