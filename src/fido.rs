//! Accès aux clés FIDO2 par libfido2 : extension hmac-secret, au toucher.
//! Le jeton créé n'est pas « résident » : il n'occupe aucune place dans la clé.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use zeroize::Zeroizing;

const RP_ID: &CStr = c"fr.omint.sibylle";
const ES256: c_int = -7;
const EXT_HMAC_SECRET: c_int = 1;
const OPT_FALSE: c_int = 1;
const ERR_NO_CREDENTIALS: c_int = 0x2e;
const TIMEOUT_MS: c_int = 25_000;
const MAX_DEVICES: usize = 16;

#[link(name = "fido2")]
unsafe extern "C" {
    fn fido_init(flags: c_int);
    fn fido_strerr(code: c_int) -> *const c_char;
    fn fido_dev_info_new(n: usize) -> *mut c_void;
    fn fido_dev_info_manifest(list: *mut c_void, n: usize, found: *mut usize) -> c_int;
    fn fido_dev_info_ptr(list: *const c_void, i: usize) -> *const c_void;
    fn fido_dev_info_path(info: *const c_void) -> *const c_char;
    fn fido_dev_info_free(list: *mut *mut c_void, n: usize);
    fn fido_dev_new() -> *mut c_void;
    fn fido_dev_open(dev: *mut c_void, path: *const c_char) -> c_int;
    fn fido_dev_is_fido2(dev: *const c_void) -> bool;
    fn fido_dev_set_timeout(dev: *mut c_void, ms: c_int) -> c_int;
    fn fido_dev_close(dev: *mut c_void) -> c_int;
    fn fido_dev_cancel(dev: *mut c_void) -> c_int;
    fn fido_dev_free(dev: *mut *mut c_void);
    fn fido_dev_make_cred(dev: *mut c_void, cred: *mut c_void, pin: *const c_char) -> c_int;
    fn fido_dev_get_assert(dev: *mut c_void, assert: *mut c_void, pin: *const c_char) -> c_int;
    fn fido_cred_new() -> *mut c_void;
    fn fido_cred_free(cred: *mut *mut c_void);
    fn fido_cred_set_type(cred: *mut c_void, alg: c_int) -> c_int;
    fn fido_cred_set_clientdata_hash(cred: *mut c_void, p: *const u8, n: usize) -> c_int;
    fn fido_cred_set_rp(cred: *mut c_void, id: *const c_char, name: *const c_char) -> c_int;
    fn fido_cred_set_user(
        cred: *mut c_void,
        id: *const u8,
        n: usize,
        name: *const c_char,
        display: *const c_char,
        icon: *const c_char,
    ) -> c_int;
    fn fido_cred_set_extensions(cred: *mut c_void, ext: c_int) -> c_int;
    fn fido_cred_set_rk(cred: *mut c_void, opt: c_int) -> c_int;
    fn fido_cred_id_ptr(cred: *const c_void) -> *const u8;
    fn fido_cred_id_len(cred: *const c_void) -> usize;
    fn fido_assert_new() -> *mut c_void;
    fn fido_assert_free(assert: *mut *mut c_void);
    fn fido_assert_set_clientdata_hash(assert: *mut c_void, p: *const u8, n: usize) -> c_int;
    fn fido_assert_set_rp(assert: *mut c_void, id: *const c_char) -> c_int;
    fn fido_assert_allow_cred(assert: *mut c_void, p: *const u8, n: usize) -> c_int;
    fn fido_assert_set_up(assert: *mut c_void, opt: c_int) -> c_int;
    fn fido_assert_set_extensions(assert: *mut c_void, ext: c_int) -> c_int;
    fn fido_assert_set_hmac_salt(assert: *mut c_void, p: *const u8, n: usize) -> c_int;
    fn fido_assert_hmac_secret_ptr(assert: *const c_void, i: usize) -> *const u8;
    fn fido_assert_hmac_secret_len(assert: *const c_void, i: usize) -> usize;
}

fn message(code: c_int) -> String {
    match code {
        0x31 => "Code PIN faux. Attention : la clé se bloque après plusieurs erreurs.".into(),
        0x32 | 0x34 => "La clé a bloqué son code PIN. Débranche-la puis rebranche-la.".into(),
        0x36 => "Cette clé demande son code PIN.".into(),
        0x05 | 0x2f | 0x3a | -2 => "La clé n'a pas été touchée à temps.".into(),
        0x16 | 0x2b => "Cette clé ne sait pas faire ce calcul (extension hmac-secret absente).".into(),
        ERR_NO_CREDENTIALS => "Cette clé n'est pas enregistrée dans Sibylle.".into(),
        // SAFETY: fido_strerr renvoie toujours une chaîne statique.
        _ => format!("Erreur de la clé : {}", unsafe { CStr::from_ptr(fido_strerr(code)) }.to_string_lossy()),
    }
}

fn check(code: c_int) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(message(code))
    }
}

/// Objet de libfido2, libéré avec la fonction qui lui correspond.
struct Object(*mut c_void, unsafe extern "C" fn(*mut *mut c_void));

impl Object {
    fn new(ptr: *mut c_void, free: unsafe extern "C" fn(*mut *mut c_void)) -> Result<Self, String> {
        if ptr.is_null() {
            return Err("Mémoire insuffisante".into());
        }
        Ok(Object(ptr, free))
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: le pointeur vient du constructeur associé et n'est libéré qu'ici.
        unsafe { (self.1)(&mut self.0) }
    }
}

struct Device(Object);

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: l'appareil a été ouvert ; `Object` le libère ensuite.
        unsafe { fido_dev_close(self.0 .0) };
    }
}

/// Clés FIDO2 branchées. Une erreur signifie qu'aucune n'est utilisable.
fn devices() -> Result<Vec<Device>, String> {
    let mut out = Vec::new();
    // SAFETY: la liste est allouée, lue dans les bornes rendues par manifest, puis libérée.
    unsafe {
        fido_init(0);
        let mut list = fido_dev_info_new(MAX_DEVICES);
        let mut found = 0;
        if !list.is_null() && fido_dev_info_manifest(list, MAX_DEVICES, &mut found) == 0 {
            for i in 0..found {
                let dev = Object::new(fido_dev_new(), fido_dev_free)?;
                if fido_dev_open(dev.0, fido_dev_info_path(fido_dev_info_ptr(list, i))) != 0 {
                    continue;
                }
                let dev = Device(dev);
                if fido_dev_is_fido2(dev.0 .0) {
                    check(fido_dev_set_timeout(dev.0 .0, TIMEOUT_MS))?;
                    out.push(dev);
                }
            }
        }
        fido_dev_info_free(&mut list, MAX_DEVICES);
    }
    if out.is_empty() {
        return Err("Aucune clé FIDO2 trouvée. Branche ta clé, puis réessaie.".into());
    }
    Ok(out)
}

/// Clé en train d'attendre un toucher. L'adresse n'y figure que pendant l'appel bloquant.
static WAITING: Mutex<Option<usize>> = Mutex::new(None);

fn waiting() -> MutexGuard<'static, Option<usize>> {
    WAITING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lance un appel qui attend un toucher, interruptible par `cancel`.
fn interruptible(device: &Device, call: impl FnOnce() -> c_int) -> c_int {
    *waiting() = Some(device.0 .0 as usize);
    let code = call();
    *waiting() = None;
    code
}

/// Libère la clé tout de suite : sinon elle clignote, et reste occupée, jusqu'à la fin du délai.
pub fn cancel() {
    if let Some(dev) = *waiting() {
        // SAFETY: l'appareil reste ouvert tant qu'il figure dans WAITING, dont on tient le verrou.
        unsafe { fido_dev_cancel(dev as *mut c_void) };
    }
}

/// Crée un jeton dans l'unique clé branchée et renvoie son identifiant.
pub fn register(pin: &str) -> Result<Vec<u8>, String> {
    let devices = devices()?;
    let [device] = devices.as_slice() else {
        return Err("Plusieurs clés sont branchées : laisse seulement celle à enregistrer.".into());
    };
    let pin = Zeroizing::new(CString::new(pin).map_err(|_| "Code PIN invalide")?.into_bytes_with_nul());
    let pin_ptr = if pin.len() > 1 { pin.as_ptr().cast() } else { ptr::null() };
    let hash = [0u8; 32];
    // SAFETY: pointeurs valides pendant chaque appel, longueurs exactes ; l'identifiant est copié.
    unsafe {
        let cred = Object::new(fido_cred_new(), fido_cred_free)?;
        check(fido_cred_set_type(cred.0, ES256))?;
        check(fido_cred_set_clientdata_hash(cred.0, hash.as_ptr(), hash.len()))?;
        check(fido_cred_set_rp(cred.0, RP_ID.as_ptr(), c"Sibylle".as_ptr()))?;
        check(fido_cred_set_user(cred.0, [1u8].as_ptr(), 1, c"sibylle".as_ptr(), ptr::null(), ptr::null()))?;
        check(fido_cred_set_extensions(cred.0, EXT_HMAC_SECRET))?;
        check(fido_cred_set_rk(cred.0, OPT_FALSE))?;
        check(interruptible(device, || fido_dev_make_cred(device.0 .0, cred.0, pin_ptr)))?;
        let (id, len) = (fido_cred_id_ptr(cred.0), fido_cred_id_len(cred.0));
        if id.is_null() || len == 0 {
            return Err("La clé n'a pas renvoyé d'identifiant.".into());
        }
        Ok(std::slice::from_raw_parts(id, len).to_vec())
    }
}

/// Interroge la clé sur un jeton. Sans sel : simple présence du jeton, sans toucher.
/// Jamais de PIN : la clé calcule une autre valeur quand il est donné.
fn assertion(device: &Device, id: &[u8], salt: Option<&[u8; 32]>) -> Result<Option<Object>, String> {
    let hash = [0u8; 32];
    // SAFETY: pointeurs valides pendant chaque appel, longueurs exactes.
    unsafe {
        let assert = Object::new(fido_assert_new(), fido_assert_free)?;
        check(fido_assert_set_clientdata_hash(assert.0, hash.as_ptr(), hash.len()))?;
        check(fido_assert_set_rp(assert.0, RP_ID.as_ptr()))?;
        check(fido_assert_allow_cred(assert.0, id.as_ptr(), id.len()))?;
        match salt {
            Some(salt) => {
                check(fido_assert_set_extensions(assert.0, EXT_HMAC_SECRET))?;
                check(fido_assert_set_hmac_salt(assert.0, salt.as_ptr(), salt.len()))?;
            }
            None => check(fido_assert_set_up(assert.0, OPT_FALSE))?,
        }
        match interruptible(device, || fido_dev_get_assert(device.0 .0, assert.0, ptr::null())) {
            ERR_NO_CREDENTIALS => Ok(None),
            code => check(code).map(|()| Some(assert)),
        }
    }
}

/// HMAC(secret du jeton, sel), après un toucher, avec le rang du jeton reconnu.
pub fn hmac(ids: &[&[u8]], salt: &[u8; 32]) -> Result<(usize, Zeroizing<[u8; 32]>), String> {
    for device in devices()? {
        for (i, id) in ids.iter().enumerate() {
            // Écarter les jetons des autres clés sans demander de toucher pour rien.
            if assertion(&device, id, None)?.is_none() {
                continue;
            }
            let Some(assert) = assertion(&device, id, Some(salt))? else { continue };
            let mut out = Zeroizing::new([0u8; 32]);
            // SAFETY: longueur vérifiée avant la copie.
            unsafe {
                let (p, len) = (fido_assert_hmac_secret_ptr(assert.0, 0), fido_assert_hmac_secret_len(assert.0, 0));
                if p.is_null() || len != out.len() {
                    return Err(message(0x16));
                }
                out.copy_from_slice(std::slice::from_raw_parts(p, len));
            }
            return Ok((i, out));
        }
    }
    Err(message(ERR_NO_CREDENTIALS))
}
