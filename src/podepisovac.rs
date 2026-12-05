//! Rozhraní [`Podepisovac`] a jeho jediná dnešní podoba, klíč v souboru Minisign.
//!
//! Státní a kvalifikované klíče (RSA, certifikáty X.509) bývají na kartě nebo tokenu a nejdou
//! z nich vyvézt; podepisovat se jimi musí přes zařízení (PKCS#11, úložiště systému). Proto je
//! podepisování za rozhraním: další druhy klíčů se přidají jako další implementace, aniž by se
//! měnil zbytek programu. Dnes je jen [`SouborovyKlic`].
//!
//! [en] The [`Podepisovac`] interface and its only form today, a key in a Minisign file.
//!
//! State and qualified keys (RSA, X.509 certificates) are usually on a card or token and
//! cannot be exported; they have to sign through the device (PKCS#11, the system store). That
//! is why signing sits behind an interface: other kinds of keys are added as further
//! implementations without changing the rest of the program. Only [`SouborovyKlic`] exists
//! today.

use std::path::Path;

use logicflow_podpis::VerejnyKlic;
use logicflow_podpis::podepisovani;
use minisign::{PublicKey, SecretKeyBox};
use zeroize::Zeroizing;

use crate::chyba::Chyba;

/// Něco, čím se dá podepisovat: klíč a jeho veřejná část.
///
/// [en] Something that can sign: a key and its public part.
pub trait Podepisovac {
    /// Veřejný klíč toho, kdo podepisuje.
    ///
    /// [en] The public key of the signer.
    fn verejny_klic(&self) -> &VerejnyKlic;

    /// Podepíše data; vrátí text podpisu Minisign. Důvěryhodný komentář je podepsaný spolu
    /// s daty a nesmí mít konec řádku.
    ///
    /// [en] Signs data; returns the Minisign signature text. The trusted comment is signed
    /// together with the data and must not contain a line break.
    fn podepsat(&self, data: &[u8], duveryhodny_komentar: &str) -> Result<String, Chyba>;

    /// Krátký popis druhu klíče pro výpisy a deník (například „soubor Minisign“).
    ///
    /// [en] A short description of the kind of key for output and the journal (for example
    /// "Minisign file").
    fn druh(&self) -> &'static str;
}

/// Soukromý klíč v souboru Minisign chráněném heslem (scrypt). Heslo i text klíče se po
/// použití vymažou z paměti.
///
/// [en] A private key in a password-protected Minisign file (scrypt). The password and the
/// key text are wiped from memory after use.
pub struct SouborovyKlic {
    soukromy: Zeroizing<String>,
    heslo: Option<Zeroizing<String>>,
    verejny: VerejnyKlic,
}

impl SouborovyKlic {
    /// Načte klíč z textu souboru a odemkne ho heslem (`None` jen pro nešifrované zkušební
    /// klíče). Špatné heslo nebo poškozený klíč skončí chybou.
    ///
    /// [en] Reads a key from the text of a file and unlocks it with the password (`None`
    /// only for unencrypted test keys). A wrong password or a damaged key is an error.
    pub fn z_textu(soukromy: &str, heslo: Option<&str>) -> Result<Self, Chyba> {
        let chyba = |_| {
            Chyba::Heslo("špatné heslo nebo poškozený klíč / wrong password or damaged key".into())
        };
        let schranka = SecretKeyBox::from_string(soukromy).map_err(chyba)?;
        let klic = match heslo {
            Some(h) => schranka.into_secret_key(Some(h.to_string())),
            None => schranka.into_unencrypted_secret_key(),
        }
        .map_err(chyba)?;
        let verejny_text = PublicKey::from_secret_key(&klic)
            .map_err(chyba)?
            .to_base64();
        Ok(Self {
            soukromy: Zeroizing::new(soukromy.to_string()),
            heslo: heslo.map(|h| Zeroizing::new(h.to_string())),
            verejny: VerejnyKlic::z_textu(&verejny_text)?,
        })
    }

    /// Načte klíč ze souboru.
    ///
    /// [en] Reads a key from a file.
    pub fn nacist(cesta: &Path, heslo: Option<&str>) -> Result<Self, Chyba> {
        let text = std::fs::read_to_string(cesta).map_err(|e| Chyba::soubor(cesta, &e))?;
        Self::z_textu(&text, heslo)
    }

    /// Vytvoří nový pár klíčů; vrátí klíč připravený k podepisování a text souboru
    /// s jeho soukromou částí (k uložení).
    ///
    /// [en] Creates a new key pair; returns the key ready for signing and the text of the
    /// file with its private part (to be saved).
    pub fn vytvorit(heslo: Option<&str>) -> Result<(Self, String), Chyba> {
        let novy = podepisovani::vytvorit_klic(heslo)?;
        let klic = Self::z_textu(&novy.soukromy, heslo)?;
        Ok((klic, novy.soukromy))
    }
}

impl Podepisovac for SouborovyKlic {
    /// Veřejný klíč z odemčeného souboru.
    ///
    /// [en] The public key from the unlocked file.
    fn verejny_klic(&self) -> &VerejnyKlic {
        &self.verejny
    }

    /// Podepíše knihovnou `logicflow-podpis` (heslo se zadává při každém podpisu znovu).
    ///
    /// [en] Signs with the `logicflow-podpis` library (the password is applied again for
    /// every signature).
    fn podepsat(&self, data: &[u8], duveryhodny_komentar: &str) -> Result<String, Chyba> {
        Ok(podepisovani::podepsat(
            data,
            &self.soukromy,
            self.heslo.as_ref().map(|h| h.as_str()),
            duveryhodny_komentar,
        )?)
    }

    /// Soubor Minisign.
    ///
    /// [en] A Minisign file.
    fn druh(&self) -> &'static str {
        "minisign-file"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn podepsany_text_se_overi_nezavislou_knihovnou() {
        let (klic, _) = SouborovyKlic::vytvorit(None).unwrap();
        let podpis = klic
            .podepsat(b"data", "timestamp:1796342400 file:x")
            .unwrap();
        let overeno =
            logicflow_podpis::overit_korenem(b"data", &podpis, &[klic.verejny_klic().clone()])
                .unwrap();
        assert_eq!(overeno, "timestamp:1796342400 file:x");
        assert!(
            logicflow_podpis::overit_korenem(b"jina", &podpis, &[klic.verejny_klic().clone()])
                .is_err()
        );
    }

    #[test]
    fn spatne_heslo_je_chyba() {
        let nove = podepisovani::vytvorit_klic(Some("spravne")).unwrap();
        assert!(SouborovyKlic::z_textu(&nove.soukromy, Some("spatne")).is_err());
        assert!(SouborovyKlic::z_textu(&nove.soukromy, Some("spravne")).is_ok());
    }
}
