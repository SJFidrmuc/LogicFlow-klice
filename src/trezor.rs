//! Trezor tokenů: soubor, ve kterém jsou přístupové tokeny (GitHub, později Apps Script)
//! zašifrované heslem.
//!
//! Heslo se převede na klíč funkcí scrypt (náhodná sůl v souboru) a obsah se šifruje
//! ChaCha20-Poly1305 s ověřením: špatné heslo i změněný soubor skončí chybou, ne nesmyslným
//! obsahem. Při každém uložení se použije nový nonce. Heslo ani tokeny se nikam nevypisují
//! a po použití se vymažou z paměti. Soubor `*.lftrezor` nepatří do repozitáře (`.gitignore`).
//!
//! [en] The token vault: a file holding access tokens (GitHub, later Apps Script) encrypted
//! with a password.
//!
//! The password is turned into a key with scrypt (a random salt is in the file) and the
//! content is encrypted with authenticated ChaCha20-Poly1305: a wrong password and a changed
//! file end in an error, not in nonsense. A new nonce is used for every save. Neither the
//! password nor the tokens are printed anywhere and they are wiped from memory after use. A
//! `*.lftrezor` file does not belong in the repository (`.gitignore`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, rand_core::RngCore};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::chyba::Chyba;
use crate::slozka::zapsat_bezpecne;

const FORMAT: u64 = 1;
const LOG_N: u8 = 15;

/// Výchozí cesta trezoru v nastavení uživatele.
///
/// [en] The default path of the vault in the user's settings.
pub fn vychozi_cesta() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("LogicFlow-Klice")
        .join("trezor.lftrezor")
}

/// Odemčený trezor v paměti.
///
/// [en] An unlocked vault in memory.
pub struct Trezor {
    cesta: PathBuf,
    tokeny: BTreeMap<String, Zeroizing<String>>,
}

fn chyba(t: &str) -> Chyba {
    Chyba::Heslo(t.to_string())
}

fn klic_z_hesla(heslo: &str, sul: &[u8], log_n: u8) -> Result<Zeroizing<[u8; 32]>, Chyba> {
    let parametry = scrypt::Params::new(log_n, 8, 1, 32)
        .map_err(|_| chyba("parametry scrypt / scrypt parameters"))?;
    let mut klic = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(heslo.as_bytes(), sul, &parametry, &mut *klic).map_err(|_| chyba("scrypt"))?;
    Ok(klic)
}

impl Trezor {
    /// Nový prázdný trezor (v paměti, na disk se dostane až po [`Trezor::ulozit`]).
    ///
    /// [en] A new empty vault (in memory, it reaches the disk only after [`Trezor::ulozit`]).
    pub fn novy(cesta: &Path) -> Self {
        Self {
            cesta: cesta.to_path_buf(),
            tokeny: BTreeMap::new(),
        }
    }

    /// Otevře trezor ze souboru a odemkne ho heslem. Špatné heslo nebo změněný soubor je chyba.
    ///
    /// [en] Opens a vault from a file and unlocks it with the password. A wrong password or
    /// a changed file is an error.
    pub fn otevrit(cesta: &Path, heslo: &str) -> Result<Self, Chyba> {
        let text = std::fs::read_to_string(cesta).map_err(|e| Chyba::soubor(cesta, &e))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|_| chyba("soubor trezoru není platný / the vault file is invalid"))?;
        if v["format"].as_u64() != Some(FORMAT) || v["kdf"].as_str() != Some("scrypt") {
            return Err(chyba("neznámý formát trezoru / unknown vault format"));
        }
        let pole = |n: &str| {
            v[n].as_str()
                .and_then(|s| STANDARD.decode(s).ok())
                .ok_or_else(|| chyba("soubor trezoru je poškozený / the vault file is damaged"))
        };
        let (sul, nonce, sifra) = (pole("sul")?, pole("nonce")?, pole("data")?);
        let log_n = v["log_n"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| (10..=22).contains(n))
            .ok_or_else(|| chyba("parametry trezoru / vault parameters"))?;
        if nonce.len() != 12 {
            return Err(chyba(
                "soubor trezoru je poškozený / the vault file is damaged",
            ));
        }
        let klic = klic_z_hesla(heslo, &sul, log_n)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*klic));
        let obsah = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce), sifra.as_ref())
                .map_err(|_| {
                    chyba("špatné heslo nebo změněný soubor / wrong password or changed file")
                })?,
        );
        let mapa: BTreeMap<String, String> =
            serde_json::from_slice(&obsah).map_err(|_| chyba("obsah trezoru / vault content"))?;
        Ok(Self {
            cesta: cesta.to_path_buf(),
            tokeny: mapa
                .into_iter()
                .map(|(k, t)| (k, Zeroizing::new(t)))
                .collect(),
        })
    }

    /// Token podle názvu (například `github`).
    ///
    /// [en] A token by name (for example `github`).
    pub fn token(&self, nazev: &str) -> Option<&str> {
        self.tokeny.get(nazev).map(|t| t.as_str())
    }

    /// Nastaví nebo přepíše token.
    ///
    /// [en] Sets or overwrites a token.
    pub fn nastavit(&mut self, nazev: &str, token: &str) {
        self.tokeny
            .insert(nazev.to_string(), Zeroizing::new(token.to_string()));
    }

    /// Názvy uložených tokenů (hodnoty se nevracejí).
    ///
    /// [en] The names of stored tokens (values are not returned).
    pub fn nazvy(&self) -> Vec<&str> {
        self.tokeny.keys().map(String::as_str).collect()
    }

    /// Uloží trezor zašifrovaný heslem (nová sůl i nonce při každém uložení).
    ///
    /// [en] Saves the vault encrypted with the password (a new salt and nonce at every save).
    pub fn ulozit(&self, heslo: &str) -> Result<(), Chyba> {
        let mut sul = [0u8; 16];
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut sul);
        OsRng.fill_bytes(&mut nonce);
        let klic = klic_z_hesla(heslo, &sul, LOG_N)?;
        let mapa: BTreeMap<&str, &str> = self
            .tokeny
            .iter()
            .map(|(k, t)| (k.as_str(), t.as_str()))
            .collect();
        let obsah = Zeroizing::new(serde_json::to_vec(&mapa).map_err(|_| chyba("JSON"))?);
        let sifra = ChaCha20Poly1305::new(Key::from_slice(&*klic))
            .encrypt(Nonce::from_slice(&nonce), obsah.as_ref())
            .map_err(|_| chyba("šifrování / encryption"))?;
        let dokument = json!({
            "format": FORMAT, "kdf": "scrypt", "log_n": LOG_N,
            "sul": STANDARD.encode(sul), "nonce": STANDARD.encode(nonce), "data": STANDARD.encode(sifra),
        });
        let mut text = serde_json::to_string_pretty(&dokument).map_err(|_| chyba("JSON"))?;
        text.push('\n');
        zapsat_bezpecne(&self.cesta, text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulozit_a_otevrit() {
        let d = tempfile::tempdir().unwrap();
        let cesta = d.path().join("t.lftrezor");
        let mut t = Trezor::novy(&cesta);
        t.nastavit("github", "ghp_tajny_token");
        t.ulozit("heslo-1").unwrap();
        let obsah = std::fs::read_to_string(&cesta).unwrap();
        assert!(!obsah.contains("ghp_tajny_token"));
        let znovu = Trezor::otevrit(&cesta, "heslo-1").unwrap();
        assert_eq!(znovu.token("github"), Some("ghp_tajny_token"));
        assert_eq!(znovu.nazvy(), vec!["github"]);
    }

    #[test]
    fn spatne_heslo_a_zmena_souboru() {
        let d = tempfile::tempdir().unwrap();
        let cesta = d.path().join("t.lftrezor");
        let mut t = Trezor::novy(&cesta);
        t.nastavit("github", "x");
        t.ulozit("heslo-1").unwrap();
        assert!(Trezor::otevrit(&cesta, "jine").is_err());
        // Změněná šifra se pozná.
        // [en] A changed ciphertext is detected.
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&cesta).unwrap()).unwrap();
        let mut data = STANDARD.decode(v["data"].as_str().unwrap()).unwrap();
        data[0] ^= 1;
        v["data"] = STANDARD.encode(data).into();
        std::fs::write(&cesta, v.to_string()).unwrap();
        assert!(Trezor::otevrit(&cesta, "heslo-1").is_err());
    }

    #[test]
    fn kazde_ulozeni_ma_novy_nonce() {
        let d = tempfile::tempdir().unwrap();
        let cesta = d.path().join("t.lftrezor");
        let t = Trezor::novy(&cesta);
        t.ulozit("h").unwrap();
        let a = std::fs::read_to_string(&cesta).unwrap();
        t.ulozit("h").unwrap();
        assert_ne!(a, std::fs::read_to_string(&cesta).unwrap());
    }
}
