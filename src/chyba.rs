//! Chyby programu s texty česky a anglicky.
//!
//! [en] The program's errors with texts in Czech and English.

use std::fmt;

use crate::jazyk::Jazyk;

/// Proč se operace nepovedla.
///
/// [en] Why an operation failed.
#[derive(Debug)]
pub enum Chyba {
    /// Chyba při práci se souborem nebo složkou.
    ///
    /// [en] An error while handling a file or folder.
    Soubor {
        /// Cesta.
        ///
        /// [en] The path.
        cesta: String,
        /// Popis chyby systému.
        ///
        /// [en] The description of the system error.
        popis: String,
    },
    /// Chyba z knihovny podpisů.
    ///
    /// [en] An error from the signature library.
    Podpis(logicflow_podpis::Chyba),
    /// Heslo se nepodařilo získat nebo je špatné.
    ///
    /// [en] The password could not be obtained or is wrong.
    Heslo(String),
    /// Chyba deníku (poškozený soubor, zámek, …).
    ///
    /// [en] A journal error (a damaged file, a lock, …).
    Denik(String),
    /// Špatné použití příkazu nebo nesplněná podmínka.
    ///
    /// [en] Wrong use of a command or an unmet condition.
    Pouziti(String),
}

impl Chyba {
    /// Chyba souboru z chyby systému.
    ///
    /// [en] A file error from a system error.
    pub fn soubor(cesta: &std::path::Path, e: &std::io::Error) -> Self {
        Self::Soubor {
            cesta: cesta.display().to_string(),
            popis: e.to_string(),
        }
    }

    /// Text chyby v zadaném jazyce.
    ///
    /// [en] The error text in the given language.
    pub fn text(&self, jazyk: Jazyk) -> String {
        match self {
            Self::Soubor { cesta, popis } => {
                format!("{} {cesta}: {popis}", jazyk.vyber("Soubor", "File"))
            }
            Self::Podpis(e) => e.text(jazyk.vyber("cs", "en")),
            Self::Heslo(e) => format!("{}: {e}", jazyk.vyber("Heslo", "Password")),
            Self::Denik(e) => format!("{}: {e}", jazyk.vyber("Deník", "Journal")),
            Self::Pouziti(e) => e.clone(),
        }
    }
}

impl From<logicflow_podpis::Chyba> for Chyba {
    /// Chyba knihovny podpisů jako chyba programu.
    ///
    /// [en] A signature library error as a program error.
    fn from(e: logicflow_podpis::Chyba) -> Self {
        Self::Podpis(e)
    }
}

impl fmt::Display for Chyba {
    /// Česky, jako ostatní chyby; pro příkazovou řádku slouží [`Chyba::text`].
    ///
    /// [en] In Czech, like other errors; the command line uses [`Chyba::text`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Jazyk::Cs))
    }
}

impl std::error::Error for Chyba {}
