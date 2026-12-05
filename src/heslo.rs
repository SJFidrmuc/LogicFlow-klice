//! Získání hesla ke klíči: dotaz v terminálu, proměnná prostředí (skripty a CI) nebo zadaná
//! hodnota (zkoušky). Heslo se po použití vymaže z paměti (`zeroize`) a nikdy se neukládá.
//!
//! [en] Getting a key password: a terminal prompt, an environment variable (scripts and CI)
//! or a given value (tests). The password is wiped from memory after use (`zeroize`) and is
//! never stored.

use zeroize::Zeroizing;

use crate::chyba::Chyba;
use crate::jazyk::Jazyk;

/// Odkud se heslo vezme.
///
/// [en] Where the password comes from.
#[derive(Clone, Debug)]
pub enum ZdrojHesla {
    /// Dotaz v terminálu (bez ozvěny).
    ///
    /// [en] A terminal prompt (without echo).
    Dotaz,
    /// Proměnná prostředí daného názvu (pro skripty; hodnota se nikam nevypisuje).
    ///
    /// [en] An environment variable of the given name (for scripts; the value is never
    /// printed).
    Prostredi(String),
    /// Pevná hodnota (zkoušky).
    ///
    /// [en] A fixed value (tests).
    Dane(String),
    /// Dvě zadaná hesla z okna: první pro hlavní klíč nebo trezor (bez přípony, `_TREZOR`),
    /// druhé pro záložní klíč nebo token (`_ZALOZNI`, `_TOKEN`).
    ///
    /// [en] Two passwords given in the window: the first for the main key or the vault (no
    /// suffix, `_TREZOR`), the second for the backup key or the token (`_ZALOZNI`, `_TOKEN`).
    Zadana {
        /// Heslo hlavního (prvního) klíče.
        ///
        /// [en] The password of the main (first) key.
        prvni: Zeroizing<String>,
        /// Heslo záložního klíče.
        ///
        /// [en] The password of the backup key.
        druhe: Zeroizing<String>,
    },
}

impl ZdrojHesla {
    /// Získá heslo. U `Dotaz` se s `potvrdit` ptá dvakrát. Prázdné heslo se odmítne.
    ///
    /// `nazev` je výzva v terminálu, u proměnné prostředí se k názvu přidá `pripona`
    /// (například `_ZALOZNI` pro druhý klíč), aby šlo zadat více různých hesel.
    ///
    /// [en] Gets the password. With `Dotaz` and `potvrdit` it asks twice. An empty password
    /// is refused.
    ///
    /// `nazev` is the prompt in the terminal; for an environment variable the `pripona`
    /// (for example `_ZALOZNI` for the second key) is appended to the name so that several
    /// different passwords can be given.
    pub fn ziskat(
        &self,
        nazev: &str,
        pripona: &str,
        potvrdit: bool,
        jazyk: Jazyk,
    ) -> Result<Zeroizing<String>, Chyba> {
        let heslo = match self {
            Self::Dotaz => {
                let prvni = Zeroizing::new(
                    rpassword::prompt_password(format!("{nazev}: "))
                        .map_err(|e| Chyba::Heslo(e.to_string()))?,
                );
                if potvrdit {
                    let druhe = Zeroizing::new(
                        rpassword::prompt_password(format!(
                            "{} ",
                            jazyk.vyber("Heslo znovu:", "Repeat password:")
                        ))
                        .map_err(|e| Chyba::Heslo(e.to_string()))?,
                    );
                    if *prvni != *druhe {
                        return Err(Chyba::Heslo(
                            jazyk
                                .vyber("hesla se neshodují", "the passwords do not match")
                                .into(),
                        ));
                    }
                }
                prvni
            }
            Self::Prostredi(promenna) => {
                let cele = format!("{promenna}{pripona}");
                Zeroizing::new(std::env::var(&cele).map_err(|_| {
                    Chyba::Heslo(format!(
                        "{} {cele}",
                        jazyk.vyber(
                            "proměnná prostředí není nastavena:",
                            "environment variable not set:"
                        )
                    ))
                })?)
            }
            Self::Dane(h) => Zeroizing::new(format!("{h}{pripona}")),
            Self::Zadana { prvni, druhe } => Zeroizing::new(
                if pripona.is_empty() || pripona == "_TREZOR" {
                    prvni
                } else {
                    druhe
                }
                .to_string(),
            ),
        };
        if heslo.is_empty() {
            return Err(Chyba::Heslo(
                jazyk
                    .vyber("heslo nesmí být prázdné", "the password must not be empty")
                    .into(),
            ));
        }
        Ok(heslo)
    }
}
