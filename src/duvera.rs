//! Rozhraní [`ZdrojDuvery`] (komu se věří) a jeho dnešní podoba, vlastní kořeny a certifikáty
//! LogicFlow.
//!
//! Později může přibýt řetěz certifikátů X.509 k nastaveným kořenům (jako další implementace),
//! aniž by se měnily příkazy ani deník.
//!
//! [en] The [`ZdrojDuvery`] interface (whom to trust) and its form today, LogicFlow's own
//! roots and certificates.
//!
//! A chain of X.509 certificates to configured roots may be added later (as another
//! implementation) without changing the commands or the journal.

use logicflow_podpis::{
    Certifikat, Chyba as ChybaPodpisu, Datum, Odvolane, Role, VerejnyKlic, datum_podpisu,
    overit_korenem, overit_podpis,
};

/// Výsledek úspěšného ověření podpisu.
///
/// [en] The result of a successful signature verification.
#[derive(Clone, Debug)]
pub struct Overeni {
    /// Kdo podepsal (jméno z certifikátu, u kořenového klíče popis).
    ///
    /// [en] Who signed (the name from the certificate; a description for a root key).
    pub kdo: String,
    /// ID klíče, který podepsal.
    ///
    /// [en] The ID of the key that signed.
    pub id_klice: String,
    /// Otisk klíče, který podepsal.
    ///
    /// [en] The fingerprint of the key that signed.
    pub otisk: String,
    /// Role z certifikátu (u přímého podpisu kořenem `None`).
    ///
    /// [en] The role from the certificate (`None` for a direct root signature).
    pub role: Option<Role>,
    /// Důvěryhodný komentář z podpisu.
    ///
    /// [en] The trusted comment from the signature.
    pub duveryhodny_komentar: String,
    /// Den podpisu podle důvěryhodného komentáře, je-li v něm.
    ///
    /// [en] The day of the signature according to the trusted comment, if present.
    pub datum_podpisu: Option<Datum>,
}

/// Komu se věří: ověří podpis dat.
///
/// [en] Whom to trust: verifies the signature of data.
pub trait ZdrojDuvery {
    /// Ověří podpis `podpis` dat `data`. S `certifikat` se ověřuje řetěz kořen → certifikát →
    /// klíč v den `kdy` a role musí být mezi `povolene_role`; bez něj se podpis ověřuje přímo
    /// kořenovým klíčem.
    ///
    /// [en] Verifies the signature `podpis` of `data`. With `certifikat` the chain root →
    /// certificate → key is verified on day `kdy` and the role must be among
    /// `povolene_role`; without it the signature is verified directly with a root key.
    fn overit(
        &self,
        data: &[u8],
        podpis: &str,
        certifikat: Option<&Certifikat>,
        povolene_role: &[Role],
        kdy: Datum,
    ) -> Result<Overeni, ChybaPodpisu>;
}

/// Důvěra podle kořenových klíčů LogicFlow a seznamu odvolaných klíčů.
///
/// [en] Trust according to LogicFlow's root keys and the revocation list.
pub struct VlastniDuvera {
    /// Důvěryhodné kořenové klíče (hlavní a záložní).
    ///
    /// [en] The trusted root keys (main and backup).
    pub koreny: Vec<VerejnyKlic>,
    /// Ověřený seznam odvolaných klíčů.
    ///
    /// [en] The verified revocation list.
    pub odvolane: Odvolane,
}

impl ZdrojDuvery for VlastniDuvera {
    /// Ověří přes `overit_podpis` (s certifikátem) nebo `overit_korenem` (bez něj).
    ///
    /// [en] Verifies through `overit_podpis` (with a certificate) or `overit_korenem`
    /// (without one).
    fn overit(
        &self,
        data: &[u8],
        podpis: &str,
        certifikat: Option<&Certifikat>,
        povolene_role: &[Role],
        kdy: Datum,
    ) -> Result<Overeni, ChybaPodpisu> {
        if let Some(cert) = certifikat {
            let o = overit_podpis(
                data,
                podpis,
                cert,
                &self.koreny,
                &self.odvolane,
                povolene_role,
                kdy,
            )?;
            return Ok(Overeni {
                datum_podpisu: datum_podpisu(&o.duveryhodny_komentar),
                kdo: o.jmeno,
                id_klice: o.id_klice,
                otisk: o.otisk,
                role: Some(o.role),
                duveryhodny_komentar: o.duveryhodny_komentar,
            });
        }
        // Přímý podpis kořenem: zjistí se, který z kořenů podepsal.
        // [en] A direct root signature: find out which root signed.
        for koren in &self.koreny {
            if let Ok(komentar) = overit_korenem(data, podpis, std::slice::from_ref(koren)) {
                return Ok(Overeni {
                    datum_podpisu: datum_podpisu(&komentar),
                    kdo: "root key / kořenový klíč".into(),
                    id_klice: koren.id(),
                    otisk: koren.otisk(),
                    role: None,
                    duveryhodny_komentar: komentar,
                });
            }
        }
        // Přesná chyba (neznámý kořen, nesedí podpis, špatný tvar) z knihovny.
        // [en] The exact error (unknown root, mismatch, bad shape) from the library.
        Err(overit_korenem(data, podpis, &self.koreny).expect_err("žádný kořen nepodepsal"))
    }
}
