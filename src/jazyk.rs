//! Jazyk výpisů programu (česky nebo anglicky).
//!
//! [en] The language of the program's output (Czech or English).

/// Jazyk výpisů.
///
/// [en] The output language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Jazyk {
    /// Česky.
    ///
    /// [en] Czech.
    Cs,
    /// Anglicky.
    ///
    /// [en] English.
    En,
}

impl Jazyk {
    /// Jazyk podle kódu (`cs`, `cs_CZ.UTF-8`, … = česky, cokoli jiného anglicky).
    ///
    /// [en] The language for a code (`cs`, `cs_CZ.UTF-8`, … = Czech, anything else English).
    pub fn z_kodu(kod: &str) -> Self {
        if kod.to_ascii_lowercase().starts_with("cs") {
            Self::Cs
        } else {
            Self::En
        }
    }

    /// Jazyk podle prostředí (`LC_ALL`, `LC_MESSAGES`, `LANG`); bez nastavení anglicky.
    ///
    /// [en] The language from the environment (`LC_ALL`, `LC_MESSAGES`, `LANG`); English when
    /// nothing is set.
    pub fn ze_systemu() -> Self {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|n| std::env::var(n).ok())
            .find(|v| !v.is_empty())
            .map_or(Self::En, |v| Self::z_kodu(&v))
    }

    /// Vybere text podle jazyka.
    ///
    /// [en] Picks the text for the language.
    pub fn vyber<'a>(self, cs: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Cs => cs,
            Self::En => en,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kody_jazyka() {
        assert_eq!(Jazyk::z_kodu("cs_CZ.UTF-8"), Jazyk::Cs);
        assert_eq!(Jazyk::z_kodu("CS"), Jazyk::Cs);
        assert_eq!(Jazyk::z_kodu("en_US.UTF-8"), Jazyk::En);
        assert_eq!(Jazyk::z_kodu(""), Jazyk::En);
        assert_eq!(Jazyk::Cs.vyber("ano", "yes"), "ano");
        assert_eq!(Jazyk::En.vyber("ano", "yes"), "yes");
    }
}
