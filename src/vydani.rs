//! Vydání certifikátu a seznamu odvolaných klíčů kořenovým klíčem přes [`Podepisovac`].
//!
//! Formát je v knihovně `logicflow-podpis` (`docs/formaty/podpisy.md` v repozitáři LogicFlow);
//! tady se jen sestaví dokument, podepíše se podepisovačem a výsledek se hned ověří stejnou
//! knihovnou, takže se nikdy nezapíše soubor, který by program sám odmítl.
//!
//! [en] Issuing a certificate and the revocation list with the root key through
//! [`Podepisovac`].
//!
//! The format is in the `logicflow-podpis` library (`docs/formaty/podpisy.md` in the
//! LogicFlow repository); here the document is only assembled, signed by the signer and the
//! result is immediately verified by the same library, so a file the program itself would
//! reject is never written.

use logicflow_podpis::{
    Certifikat, DRUH_CERTIFIKATU, DRUH_ODVOLANYCH, Datum, FORMAT, Odvolane, OdvolanyKlic, Role,
    VerejnyKlic, bez_podpisu, kanonicky,
};
use serde_json::{Value, json};

use crate::chyba::Chyba;
use crate::podepisovac::Podepisovac;

/// Co se certifikuje.
///
/// [en] What is being certified.
pub struct ZadostOCertifikat {
    /// Veřejný klíč žadatele (řádek `RWQ…`).
    ///
    /// [en] The applicant's public key (the `RWQ…` line).
    pub klic: String,
    /// Jméno, jak se má zobrazovat u podpisu.
    ///
    /// [en] The name as it should be shown by a signature.
    pub jmeno: String,
    /// Škola nebo organizace.
    ///
    /// [en] School or organisation.
    pub skola: Option<String>,
    /// E-mail (jen se souhlasem se zveřejněním).
    ///
    /// [en] E-mail (only with consent to publication).
    pub email: Option<String>,
    /// Role klíče.
    ///
    /// [en] Role of the key.
    pub role: Role,
    /// První den platnosti.
    ///
    /// [en] First day of validity.
    pub platnost_od: Datum,
    /// Poslední den platnosti.
    ///
    /// [en] Last day of validity.
    pub platnost_do: Datum,
}

/// Přidá do dokumentu pole `podpis` – podpis kanonického zápisu dokumentu bez něj.
///
/// [en] Adds the `podpis` field to the document – the signature of the canonical form of the
/// document without it.
fn podepsat_dokument(
    mut dokument: Value,
    podepisovac: &dyn Podepisovac,
    komentar: &str,
) -> Result<String, Chyba> {
    let bajty = kanonicky(&bez_podpisu(&dokument))?;
    let podpis = podepisovac.podepsat(bajty.as_bytes(), komentar)?;
    if let Value::Object(mapa) = &mut dokument {
        mapa.insert("podpis".to_string(), Value::String(podpis));
    }
    let mut text = serde_json::to_string_pretty(&dokument)
        .map_err(|e| Chyba::Pouziti(format!("JSON: {e}")))?;
    text.push('\n');
    Ok(text)
}

/// Vydá certifikát podepsaný `podepisovac` (kořenový klíč) a hned ho ověří proti `koreny`
/// v den `dnes`. Vrátí text JSON k uložení.
///
/// [en] Issues a certificate signed by `podepisovac` (a root key) and immediately verifies it
/// against `koreny` on day `dnes`. Returns the JSON text to save.
pub fn vydat_certifikat(
    podepisovac: &dyn Podepisovac,
    zadost: &ZadostOCertifikat,
    koreny: &[VerejnyKlic],
    dnes: Datum,
) -> Result<String, Chyba> {
    let klic = VerejnyKlic::z_textu(&zadost.klic)?;
    if zadost.platnost_od > zadost.platnost_do {
        return Err(logicflow_podpis::Chyba::NeplatnaPlatnost.into());
    }
    let mut dokument = json!({
        "format": FORMAT,
        "type": DRUH_CERTIFIKATU,
        "id": klic.id(),
        "algoritmus": klic.algoritmus().klic(),
        "klic": klic.text(),
        "jmeno": zadost.jmeno,
        "role": zadost.role.klic(),
        "platnost_od": zadost.platnost_od.to_string(),
        "platnost_do": zadost.platnost_do.to_string(),
    });
    if let Value::Object(mapa) = &mut dokument {
        if let Some(skola) = &zadost.skola {
            mapa.insert("skola".into(), skola.clone().into());
        }
        if let Some(email) = &zadost.email {
            mapa.insert("email".into(), email.clone().into());
        }
    }
    let komentar = format!(
        "LogicFlow certifikat {} ({})",
        klic.id(),
        zadost.role.klic()
    );
    let text = podepsat_dokument(dokument, podepisovac, &komentar)?;
    // Zpětná kontrola: certifikát musí projít stejným ověřením jako v LogicFlow.
    // [en] A check back: the certificate must pass the same verification as in LogicFlow.
    let datum_kontroly = dnes.max(zadost.platnost_od).min(zadost.platnost_do);
    Certifikat::z_json(&text)?.overit(koreny, datum_kontroly)?;
    Ok(text)
}

/// Vydá seznam odvolaných klíčů podepsaný `podepisovac` (kořenový klíč) a hned ho ověří.
/// Seznam nesmí být starší než `predchozi`.
///
/// [en] Issues the revocation list signed by `podepisovac` (a root key) and verifies it
/// immediately. The list must not be older than `predchozi`.
pub fn vydat_odvolane(
    podepisovac: &dyn Podepisovac,
    aktualizovano: Datum,
    klice: &[OdvolanyKlic],
    koreny: &[VerejnyKlic],
    predchozi: &Odvolane,
) -> Result<String, Chyba> {
    let dokument = json!({
        "format": FORMAT,
        "type": DRUH_ODVOLANYCH,
        "aktualizovano": aktualizovano.to_string(),
        "klice": klice,
    });
    let komentar = format!("LogicFlow odvolane klice {aktualizovano}");
    let text = podepsat_dokument(dokument, podepisovac, &komentar)?;
    let nove = Odvolane::z_json(&text, koreny)?;
    if predchozi.aktualizovano().is_some() && !nove.je_novejsi_nez(predchozi) && nove != *predchozi
    {
        return Err(Chyba::Pouziti(
            "Seznam odvolaných klíčů by byl starší než stávající. / The revocation list would be older than the existing one.".into(),
        ));
    }
    Ok(text)
}
