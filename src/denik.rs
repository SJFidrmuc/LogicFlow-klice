//! Podepsaný deník operací ve formátu PREMIS 3.0 (XML).
//!
//! Na každý rok jeden soubor `denik-<rok>.premis.xml` se záznamy (prvky `premis:event`) a vedle
//! něj `denik-<rok>.podpisy` (JSON Lines) s podpisy. Každý záznam nese otisk SHA-256 svých dat
//! (`lf:otisk`) a otisk předchozího záznamu (`lf:predchozi`), takže tvoří řetěz. Podpis se
//! zapisuje do souboru s podpisy a podepisuje identifikátor záznamu a jeho otisk. Podepisují
//! se záznamy o operacích s klíči; ostatní záznamy kryje řetěz. Žádná XML kanonizace: program
//! přijme jen tvar, který sám zapisuje, a otisk se počítá z bajtů bloku záznamu bez řádku
//! s otiskem. Do deníku se nikdy nezapisují hesla, soukromé klíče ani osobní údaje.
//!
//! [en] The signed journal of operations in the PREMIS 3.0 format (XML).
//!
//! One file per year, `denik-<year>.premis.xml`, holds the records (`premis:event` elements)
//! and beside it `denik-<year>.podpisy` (JSON Lines) holds the signatures. Every record
//! carries the SHA-256 digest of its data (`lf:otisk`) and the digest of the previous record
//! (`lf:predchozi`), so the records form a chain. The signature goes into the signatures file
//! and signs the identifier of the record and its digest. Records of key operations are
//! signed; the other records are covered by the chain. No XML canonicalisation: the program
//! accepts only the shape it writes itself, and the digest is computed from the bytes of the
//! record's block without the digest line. Passwords, private keys and personal data are
//! never written to the journal.

use std::path::{Path, PathBuf};

use logicflow_podpis::{VerejnyKlic, overit_korenem};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::{NoContext, Timestamp, Uuid};

use crate::cas::{iso_utc, unix_ted};
use crate::chyba::Chyba;
use crate::podepisovac::Podepisovac;
use crate::slozka::zapsat_bezpecne;

const HLAVICKA: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<premis:premis xmlns:premis=\"http://www.loc.gov/premis/v3\" xmlns:lf=\"https://sjfidrmuc.cz/ns/logicflow-denik/1\" version=\"3.0\">\n";
const PATICKA: &str = "</premis:premis>\n";
const ZACATEK_BLOKU: &str = "  <premis:event>\n";
const KONEC_BLOKU: &str = "  </premis:event>\n";
const ZPRAVA_PODPISU: &str = "LF-denik-1";

/// Výsledek operace zapsaný do záznamu.
///
/// [en] The outcome of an operation recorded in the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vysledek {
    /// Operace se povedla.
    ///
    /// [en] The operation succeeded.
    Uspech,
    /// Operace selhala.
    ///
    /// [en] The operation failed.
    Selhani,
}

impl Vysledek {
    fn text(self) -> &'static str {
        match self {
            Self::Uspech => "success",
            Self::Selhani => "failure",
        }
    }
}

/// Záznam, který se má zapsat.
///
/// [en] A record to be written.
#[derive(Clone, Debug)]
pub struct NovyZaznam {
    /// Druh události (`lf:…` nebo hodnota ze slovníku Library of Congress).
    ///
    /// [en] The event type (`lf:…` or a value from the Library of Congress vocabulary).
    pub typ: String,
    /// Stručný popis (bez hesel a osobních údajů).
    ///
    /// [en] A short description (without passwords and personal data).
    pub detail: String,
    /// Výsledek.
    ///
    /// [en] The outcome.
    pub vysledek: Vysledek,
    /// ID klíče, který operaci provedl (agent).
    ///
    /// [en] The ID of the key that performed the operation (the agent).
    pub agent: Option<String>,
    /// Dotčené objekty jako dvojice (druh, hodnota), například `("key-id", "AB12…")`.
    ///
    /// [en] Affected objects as pairs (kind, value), for example `("key-id", "AB12…")`.
    pub objekty: Vec<(String, String)>,
}

/// Záznam načtený z deníku.
///
/// [en] A record read from the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zaznam {
    /// Identifikátor UUID (verze 7).
    ///
    /// [en] The UUID identifier (version 7).
    pub uuid: String,
    /// Druh události.
    ///
    /// [en] The event type.
    pub typ: String,
    /// Čas ve tvaru `RRRR-MM-DDThh:mm:ssZ`.
    ///
    /// [en] Time as `YYYY-MM-DDThh:mm:ssZ`.
    pub cas: String,
    /// Popis.
    ///
    /// [en] Description.
    pub detail: String,
    /// Výsledek (`success` nebo `failure`).
    ///
    /// [en] The outcome (`success` or `failure`).
    pub vysledek: String,
    /// Agent (ID klíče).
    ///
    /// [en] The agent (key ID).
    pub agent: Option<String>,
    /// Dotčené objekty.
    ///
    /// [en] Affected objects.
    pub objekty: Vec<(String, String)>,
    /// Otisk předchozího záznamu (`-` u úplně prvního).
    ///
    /// [en] The digest of the previous record (`-` for the very first).
    pub predchozi: String,
    /// Otisk dat tohoto záznamu (SHA-256, šestnáctkově).
    ///
    /// [en] The digest of this record's data (SHA-256, hexadecimal).
    pub otisk: String,
}

fn escape(t: &str) -> String {
    t.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn unescape(t: &str) -> String {
    t.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Blok záznamu; `s_otiskem` určuje, zda obsahuje řádek `lf:otisk` (do otisku se nepočítá).
///
/// [en] The block of a record; `s_otiskem` says whether it contains the `lf:otisk` line (it
/// is not part of the digest).
fn blok(z: &Zaznam, s_otiskem: bool) -> String {
    let mut b = String::from(ZACATEK_BLOKU);
    b += &format!(
        "    <premis:eventIdentifier>\n      <premis:eventIdentifierType>UUID</premis:eventIdentifierType>\n      <premis:eventIdentifierValue>{}</premis:eventIdentifierValue>\n    </premis:eventIdentifier>\n",
        escape(&z.uuid)
    );
    b += &format!(
        "    <premis:eventType>{}</premis:eventType>\n",
        escape(&z.typ)
    );
    b += &format!(
        "    <premis:eventDateTime>{}</premis:eventDateTime>\n",
        escape(&z.cas)
    );
    b += &format!(
        "    <premis:eventDetailInformation>\n      <premis:eventDetail>{}</premis:eventDetail>\n      <premis:eventDetailExtension>\n        <lf:zaznam>\n          <lf:predchozi>{}</lf:predchozi>\n",
        escape(&z.detail),
        escape(&z.predchozi)
    );
    if s_otiskem {
        b += &format!("          <lf:otisk>{}</lf:otisk>\n", escape(&z.otisk));
    }
    b += "        </lf:zaznam>\n      </premis:eventDetailExtension>\n    </premis:eventDetailInformation>\n";
    b += &format!(
        "    <premis:eventOutcomeInformation>\n      <premis:eventOutcome>{}</premis:eventOutcome>\n    </premis:eventOutcomeInformation>\n",
        escape(&z.vysledek)
    );
    if let Some(a) = &z.agent {
        b += &format!(
            "    <premis:linkingAgentIdentifier>\n      <premis:linkingAgentIdentifierType>LogicFlow-key-id</premis:linkingAgentIdentifierType>\n      <premis:linkingAgentIdentifierValue>{}</premis:linkingAgentIdentifierValue>\n    </premis:linkingAgentIdentifier>\n",
            escape(a)
        );
    }
    for (druh, hodnota) in &z.objekty {
        b += &format!(
            "    <premis:linkingObjectIdentifier>\n      <premis:linkingObjectIdentifierType>{}</premis:linkingObjectIdentifierType>\n      <premis:linkingObjectIdentifierValue>{}</premis:linkingObjectIdentifierValue>\n    </premis:linkingObjectIdentifier>\n",
            escape(druh),
            escape(hodnota)
        );
    }
    b += KONEC_BLOKU;
    b
}

fn vypocitat_otisk(z: &Zaznam) -> String {
    Sha256::digest(blok(z, false).as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Přečte blok záznamu; přijme jen přesně ten tvar, který program zapisuje.
///
/// [en] Reads a record's block; accepts only exactly the shape the program writes.
fn nacist_blok(text: &str) -> Option<Zaznam> {
    let (mut uuid, mut typ, mut cas, mut detail) = (None, None, None, None);
    let (mut predchozi, mut otisk, mut vysledek, mut agent) = (None, None, None, None);
    let mut druhy = Vec::new();
    let mut hodnoty = Vec::new();
    for radek in text.lines() {
        let r = radek.trim();
        let Some(rest) = r.strip_prefix('<') else {
            continue;
        };
        let Some((znacka, po)) = rest.split_once('>') else {
            continue;
        };
        let Some(obsah) = po.strip_suffix(&format!("</{znacka}>")) else {
            continue;
        };
        let h = unescape(obsah);
        match znacka {
            "premis:eventIdentifierValue" => uuid = Some(h),
            "premis:eventType" => typ = Some(h),
            "premis:eventDateTime" => cas = Some(h),
            "premis:eventDetail" => detail = Some(h),
            "lf:predchozi" => predchozi = Some(h),
            "lf:otisk" => otisk = Some(h),
            "premis:eventOutcome" => vysledek = Some(h),
            "premis:linkingAgentIdentifierValue" => agent = Some(h),
            "premis:linkingObjectIdentifierType" => druhy.push(h),
            "premis:linkingObjectIdentifierValue" => hodnoty.push(h),
            _ => {}
        }
    }
    if druhy.len() != hodnoty.len() {
        return None;
    }
    let z = Zaznam {
        uuid: uuid?,
        typ: typ?,
        cas: cas?,
        detail: detail?,
        vysledek: vysledek?,
        agent,
        objekty: druhy.into_iter().zip(hodnoty).collect(),
        predchozi: predchozi?,
        otisk: otisk?,
    };
    // Přísná kontrola tvaru: znovu sestavený blok se musí shodovat bajt po bajtu.
    // [en] Strict shape check: the rebuilt block must match byte for byte.
    (blok(&z, true) == text).then_some(z)
}

/// Rozdělí soubor na bloky záznamů; neznámý nebo porušený tvar je chyba.
///
/// [en] Splits a file into record blocks; an unknown or damaged shape is an error.
fn rozdelit(obsah: &str) -> Result<Vec<&str>, String> {
    let telo = obsah
        .strip_prefix(HLAVICKA)
        .and_then(|t| t.strip_suffix(PATICKA))
        .ok_or("neznámá hlavička nebo patička / unknown header or footer")?;
    let mut bloky = Vec::new();
    let mut zbytek = telo;
    while !zbytek.is_empty() {
        if !zbytek.starts_with(ZACATEK_BLOKU) {
            return Err("text mimo záznamy / text outside the records".into());
        }
        let konec = zbytek
            .find(KONEC_BLOKU)
            .ok_or("nedokončený záznam / unfinished record")?
            + KONEC_BLOKU.len();
        bloky.push(&zbytek[..konec]);
        zbytek = &zbytek[konec..];
    }
    Ok(bloky)
}

fn dobre_utvoreno(obsah: &str) -> Result<(), String> {
    let mut ctecka = quick_xml::Reader::from_str(obsah);
    loop {
        match ctecka.read_event() {
            Ok(quick_xml::events::Event::Eof) => return Ok(()),
            Ok(_) => {}
            Err(e) => return Err(format!("XML: {e}")),
        }
    }
}

/// Výsledek kontroly deníku.
///
/// [en] The result of a journal check.
#[derive(Debug, Default)]
pub struct ZpravaDeniku {
    /// Počet záznamů ve všech souborech.
    ///
    /// [en] The number of records in all files.
    pub zaznamu: usize,
    /// Počet záznamů s platným podpisem.
    ///
    /// [en] The number of records with a valid signature.
    pub podepsanych: usize,
    /// Kolik z podpisů je od zadaného kořenového klíče.
    ///
    /// [en] How many of the signatures are from a given root key.
    pub od_korene: usize,
    /// Zjištěné chyby (řetěz, otisky, podpisy, tvar souboru).
    ///
    /// [en] Errors found (the chain, digests, signatures, the shape of the file).
    pub chyby: Vec<String>,
    /// Upozornění, která nejsou chyby (například chybějící starší rok).
    ///
    /// [en] Warnings that are not errors (for example a missing earlier year).
    pub varovani: Vec<String>,
}

impl ZpravaDeniku {
    /// Deník je v pořádku, když nemá chyby.
    ///
    /// [en] The journal is fine when it has no errors.
    pub fn v_poradku(&self) -> bool {
        self.chyby.is_empty()
    }
}

/// Deník ve složce.
///
/// [en] A journal in a folder.
pub struct Denik {
    slozka: PathBuf,
}

/// Zámek zápisu: soubor vedle deníku, který se při zániku smaže.
///
/// [en] The write lock: a file beside the journal that is removed when dropped.
struct Zamek(PathBuf);

impl Drop for Zamek {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Denik {
    /// Otevře deník ve složce (vytvoří ji, když chybí).
    ///
    /// [en] Opens a journal in a folder (creating it if missing).
    pub fn otevrit(slozka: &Path) -> Result<Self, Chyba> {
        std::fs::create_dir_all(slozka).map_err(|e| Chyba::soubor(slozka, &e))?;
        Ok(Self {
            slozka: slozka.to_path_buf(),
        })
    }

    /// Cesta k souboru se záznamy daného roku.
    ///
    /// [en] The path to the records file of a year.
    pub fn soubor_roku(&self, rok: i32) -> PathBuf {
        self.slozka.join(format!("denik-{rok}.premis.xml"))
    }

    /// Cesta k souboru s podpisy daného roku.
    ///
    /// [en] The path to the signatures file of a year.
    pub fn podpisy_roku(&self, rok: i32) -> PathBuf {
        self.slozka.join(format!("denik-{rok}.podpisy"))
    }

    /// Roky, pro které existuje soubor deníku, vzestupně.
    ///
    /// [en] The years for which a journal file exists, ascending.
    pub fn roky(&self) -> Result<Vec<i32>, Chyba> {
        let mut roky = Vec::new();
        for polozka in
            std::fs::read_dir(&self.slozka).map_err(|e| Chyba::soubor(&self.slozka, &e))?
        {
            let polozka = polozka.map_err(|e| Chyba::soubor(&self.slozka, &e))?;
            let nazev = polozka.file_name().to_string_lossy().into_owned();
            if let Some(rok) = nazev
                .strip_prefix("denik-")
                .and_then(|n| n.strip_suffix(".premis.xml"))
                .and_then(|r| r.parse::<i32>().ok())
            {
                roky.push(rok);
            }
        }
        roky.sort_unstable();
        Ok(roky)
    }

    /// Načte záznamy jednoho roku; poškozený tvar je chyba.
    ///
    /// [en] Reads the records of one year; a damaged shape is an error.
    pub fn nacist_rok(&self, rok: i32) -> Result<Vec<Zaznam>, Chyba> {
        let cesta = self.soubor_roku(rok);
        let obsah = std::fs::read_to_string(&cesta).map_err(|e| Chyba::soubor(&cesta, &e))?;
        let chyba = |t: String| Chyba::Denik(format!("{}: {t}", cesta.display()));
        dobre_utvoreno(&obsah).map_err(chyba)?;
        rozdelit(&obsah)
            .map_err(chyba)?
            .into_iter()
            .map(|b| {
                nacist_blok(b).ok_or_else(|| {
                    chyba("záznam má neznámý tvar / a record has an unknown shape".into())
                })
            })
            .collect()
    }

    /// Poslední záznam deníku (ze všech let), nebo `None`, když je deník prázdný.
    ///
    /// [en] The last record of the journal (of all years), or `None` when it is empty.
    pub fn posledni(&self) -> Result<Option<Zaznam>, Chyba> {
        for rok in self.roky()?.into_iter().rev() {
            if let Some(z) = self.nacist_rok(rok)?.pop() {
                return Ok(Some(z));
            }
        }
        Ok(None)
    }

    /// Je v deníku záznam s tímto otiskem?
    ///
    /// [en] Is there a record with this digest in the journal?
    pub fn obsahuje_otisk(&self, otisk: &str) -> Result<bool, Chyba> {
        for rok in self.roky()? {
            if self.nacist_rok(rok)?.iter().any(|z| z.otisk == otisk) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn posledni_otisk_do(&self, rok: i32) -> Result<String, Chyba> {
        for r in self.roky()?.into_iter().rev().filter(|r| *r <= rok) {
            if let Some(z) = self.nacist_rok(r)?.last() {
                return Ok(z.otisk.clone());
            }
        }
        Ok("-".into())
    }

    fn zamknout(&self) -> Result<Zamek, Chyba> {
        let cesta = self.slozka.join("denik.zamek");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cesta)
            .map_err(|e| {
                Chyba::Denik(format!(
                    "deník zapisuje jiný proces, nebo zůstal zámek po pádu ({}): {e} / the journal is being written by another process or a lock was left after a crash",
                    cesta.display()
                ))
            })?;
        Ok(Zamek(cesta))
    }

    /// Zapíše záznam s časem teď. Je-li zadán `podepisovac`, záznam se i podepíše.
    ///
    /// [en] Writes a record with the current time. With a `podepisovac` the record is also
    /// signed.
    pub fn zapsat(
        &self,
        novy: &NovyZaznam,
        podepisovac: Option<&dyn Podepisovac>,
    ) -> Result<Zaznam, Chyba> {
        self.zapsat_v_case(novy, podepisovac, unix_ted())
    }

    /// Zapíše záznam s daným časem (sekundy od 1. 1. 1970); pro zkoušky a opravy. Čas nesmí být
    /// z dřívějšího roku, než do kterého už se zapisovalo.
    ///
    /// [en] Writes a record with the given time (seconds since 1 Jan 1970); for tests and
    /// repairs. The time must not be from an earlier year than one already written to.
    pub fn zapsat_v_case(
        &self,
        novy: &NovyZaznam,
        podepisovac: Option<&dyn Podepisovac>,
        cas_unix: i64,
    ) -> Result<Zaznam, Chyba> {
        let _zamek = self.zamknout()?;
        let cas = iso_utc(cas_unix);
        let rok: i32 = cas[..4]
            .parse()
            .map_err(|_| Chyba::Denik("čas / time".into()))?;
        if self.roky()?.last().is_some_and(|posledni| *posledni > rok) {
            return Err(Chyba::Denik(
                "čas záznamu je z dřívějšího roku, než do kterého se už zapisovalo / the time of the record is from an earlier year than one already written to".into(),
            ));
        }
        let cesta = self.soubor_roku(rok);
        let (mut obsah, predchozi) = if cesta.exists() {
            let zaznamy = self.nacist_rok(rok)?;
            let obsah = std::fs::read_to_string(&cesta).map_err(|e| Chyba::soubor(&cesta, &e))?;
            let posledni = zaznamy.last().map_or("-".to_string(), |z| z.otisk.clone());
            (
                obsah.strip_suffix(PATICKA).unwrap_or(&obsah).to_string(),
                posledni,
            )
        } else {
            (HLAVICKA.to_string(), self.posledni_otisk_do(rok)?)
        };
        let uuid = Uuid::new_v7(Timestamp::from_unix(
            NoContext,
            u64::try_from(cas_unix.max(0)).unwrap_or(0),
            0,
        ))
        .to_string();
        let mut z = Zaznam {
            uuid,
            typ: novy.typ.clone(),
            cas,
            detail: novy.detail.clone(),
            vysledek: novy.vysledek.text().into(),
            agent: novy.agent.clone(),
            objekty: novy.objekty.clone(),
            predchozi,
            otisk: String::new(),
        };
        z.otisk = vypocitat_otisk(&z);
        obsah += &blok(&z, true);
        obsah += PATICKA;
        // Podpis se vytvoří před zápisem záznamu, aby se při selhání podpisu nic nezapsalo.
        // [en] The signature is made before the record is written, so nothing is written if
        // signing fails.
        let podpis = match podepisovac {
            Some(p) => Some((
                p.verejny_klic().clone(),
                p.podepsat(
                    format!("{ZPRAVA_PODPISU}\n{}\n{}\n", z.uuid, z.otisk).as_bytes(),
                    &format!("timestamp:{cas_unix} denik:{}", z.uuid),
                )?,
            )),
            None => None,
        };
        if let Some((klic, text)) = podpis {
            let pc = self.podpisy_roku(rok);
            let mut stare = std::fs::read_to_string(&pc).unwrap_or_default();
            stare += &json!({
                "uuid": z.uuid, "klic": klic.id(), "verejny": klic.text(), "podpis": text
            })
            .to_string();
            stare.push('\n');
            zapsat_bezpecne(&pc, stare.as_bytes())?;
        }
        zapsat_bezpecne(&cesta, obsah.as_bytes())?;
        Ok(z)
    }

    /// Zkontroluje celý deník: tvar souborů, otisky, řetěz záznamů a podpisy. `koreny` slouží
    /// jen ke spočtení podpisů od kořenových klíčů.
    ///
    /// [en] Checks the whole journal: the shape of the files, digests, the chain of records
    /// and signatures. `koreny` only serves to count the signatures from root keys.
    pub fn overit(&self, koreny: &[VerejnyKlic]) -> Result<ZpravaDeniku, Chyba> {
        let mut zprava = ZpravaDeniku::default();
        let mut predchozi: Option<String> = None;
        for rok in self.roky()? {
            let zaznamy = match self.nacist_rok(rok) {
                Ok(z) => z,
                Err(e) => {
                    zprava.chyby.push(e.text(crate::Jazyk::Cs));
                    predchozi = None;
                    continue;
                }
            };
            for z in &zaznamy {
                zprava.zaznamu += 1;
                if vypocitat_otisk(z) != z.otisk {
                    zprava.chyby.push(format!(
                        "{}: otisk neodpovídá datům / digest does not match the data",
                        z.uuid
                    ));
                }
                match &predchozi {
                    Some(p) if *p != z.predchozi => zprava.chyby.push(format!(
                        "{}: řetěz je přerušen (chybí nebo je změněn záznam) / the chain is broken (a record is missing or changed)",
                        z.uuid
                    )),
                    None if z.predchozi != "-" && zprava.zaznamu == 1 => zprava.varovani.push(
                        "chybí starší záznamy (první záznam na ně odkazuje) / earlier records are missing (the first record refers to them)".into(),
                    ),
                    _ => {}
                }
                predchozi = Some(z.otisk.clone());
            }
            self.overit_podpisy(rok, &zaznamy, koreny, &mut zprava);
        }
        Ok(zprava)
    }

    fn overit_podpisy(
        &self,
        rok: i32,
        zaznamy: &[Zaznam],
        koreny: &[VerejnyKlic],
        zprava: &mut ZpravaDeniku,
    ) {
        let cesta = self.podpisy_roku(rok);
        let Ok(text) = std::fs::read_to_string(&cesta) else {
            return;
        };
        for (n, radek) in text.lines().enumerate() {
            let chyba = |t: &str| format!("{}:{}: {t}", cesta.display(), n + 1);
            let Ok(v) = serde_json::from_str::<Value>(radek) else {
                zprava
                    .chyby
                    .push(chyba("řádek není JSON / the line is not JSON"));
                continue;
            };
            let pole = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default();
            let Some(z) = zaznamy.iter().find(|z| z.uuid == pole("uuid")) else {
                zprava.chyby.push(chyba(
                    "podpis k neznámému záznamu / a signature of an unknown record",
                ));
                continue;
            };
            let Ok(klic) = VerejnyKlic::z_textu(pole("verejny")) else {
                zprava
                    .chyby
                    .push(chyba("neplatný veřejný klíč / invalid public key"));
                continue;
            };
            let zprava_podpisu = format!("{ZPRAVA_PODPISU}\n{}\n{}\n", z.uuid, z.otisk);
            let hotovo = overit_korenem(
                zprava_podpisu.as_bytes(),
                pole("podpis"),
                std::slice::from_ref(&klic),
            );
            if klic.id() != pole("klic") || hotovo.is_err() {
                zprava.chyby.push(chyba(
                    "podpis neodpovídá záznamu / the signature does not match the record",
                ));
                continue;
            }
            zprava.podepsanych += 1;
            if koreny.iter().any(|k| k.otisk() == klic.otisk()) {
                zprava.od_korene += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::podepisovac::SouborovyKlic;

    const T: i64 = 1_796_342_400; // 2026-12-04

    fn zaznam(typ: &str) -> NovyZaznam {
        NovyZaznam {
            typ: typ.into(),
            detail: "a < b & c".into(),
            vysledek: Vysledek::Uspech,
            agent: Some("ABCD".into()),
            objekty: vec![("key-id".into(), "1234".into())],
        }
    }

    #[test]
    fn zapis_retez_a_podpis() {
        let d = tempfile::tempdir().unwrap();
        let denik = Denik::otevrit(d.path()).unwrap();
        let (klic, _) = SouborovyKlic::vytvorit(None).unwrap();
        let a = denik
            .zapsat_v_case(&zaznam("lf:klic-vytvoren"), Some(&klic), T)
            .unwrap();
        let b = denik
            .zapsat_v_case(&zaznam("lf:certifikat-vydan"), None, T + 1)
            .unwrap();
        assert_eq!(a.predchozi, "-");
        assert_eq!(b.predchozi, a.otisk);
        let nactene = denik.nacist_rok(2026).unwrap();
        assert_eq!(nactene, vec![a, b]);
        let zprava = denik
            .overit(std::slice::from_ref(klic.verejny_klic()))
            .unwrap();
        assert!(zprava.v_poradku(), "{:?}", zprava.chyby);
        assert_eq!(
            (zprava.zaznamu, zprava.podepsanych, zprava.od_korene),
            (2, 1, 1)
        );
        assert!(!d.path().join("denik.zamek").exists());
    }

    #[test]
    fn zmena_bajtu_se_pozna() {
        let d = tempfile::tempdir().unwrap();
        let denik = Denik::otevrit(d.path()).unwrap();
        denik.zapsat_v_case(&zaznam("lf:a"), None, T).unwrap();
        denik.zapsat_v_case(&zaznam("lf:b"), None, T + 1).unwrap();
        let cesta = denik.soubor_roku(2026);
        let puvodni = std::fs::read_to_string(&cesta).unwrap();
        std::fs::write(&cesta, puvodni.replacen("1234", "1235", 1)).unwrap();
        let zprava = denik.overit(&[]).unwrap();
        assert!(!zprava.v_poradku());
    }

    #[test]
    fn smazany_zaznam_prerusi_retez() {
        let d = tempfile::tempdir().unwrap();
        let denik = Denik::otevrit(d.path()).unwrap();
        for i in 0..3 {
            denik.zapsat_v_case(&zaznam("lf:a"), None, T + i).unwrap();
        }
        let cesta = denik.soubor_roku(2026);
        let obsah = std::fs::read_to_string(&cesta).unwrap();
        let bloky = rozdelit(&obsah).unwrap();
        let bez_druheho = format!("{HLAVICKA}{}{}{PATICKA}", bloky[0], bloky[2]);
        std::fs::write(&cesta, bez_druheho).unwrap();
        assert!(!denik.overit(&[]).unwrap().v_poradku());
    }

    #[test]
    fn zmeneny_podpis_se_pozna() {
        let d = tempfile::tempdir().unwrap();
        let denik = Denik::otevrit(d.path()).unwrap();
        let (klic, _) = SouborovyKlic::vytvorit(None).unwrap();
        let (jiny, _) = SouborovyKlic::vytvorit(None).unwrap();
        denik
            .zapsat_v_case(&zaznam("lf:a"), Some(&klic), T)
            .unwrap();
        denik
            .zapsat_v_case(&zaznam("lf:b"), Some(&jiny), T + 1)
            .unwrap();
        // Podpis druhého záznamu přehodíme na podpis prvního.
        // [en] The signature of the second record is swapped to that of the first.
        let pc = denik.podpisy_roku(2026);
        let radky: Vec<String> = std::fs::read_to_string(&pc)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        let mut prvni: Value = serde_json::from_str(&radky[0]).unwrap();
        let druhy: Value = serde_json::from_str(&radky[1]).unwrap();
        prvni["uuid"] = druhy["uuid"].clone();
        std::fs::write(&pc, format!("{}\n{}\n", prvni, radky[1])).unwrap();
        let zprava = denik.overit(&[]).unwrap();
        assert_eq!(zprava.chyby.len(), 1);
        assert_eq!(zprava.podepsanych, 1);
    }

    #[test]
    fn prechod_roku_navazuje_retez() {
        let d = tempfile::tempdir().unwrap();
        let denik = Denik::otevrit(d.path()).unwrap();
        let a = denik.zapsat_v_case(&zaznam("lf:a"), None, T).unwrap();
        let b = denik
            .zapsat_v_case(&zaznam("lf:b"), None, T + 31_536_000)
            .unwrap();
        assert_eq!(denik.roky().unwrap(), vec![2026, 2027]);
        assert_eq!(b.predchozi, a.otisk);
        assert!(denik.overit(&[]).unwrap().v_poradku());
        // Do dřívějšího roku se zapisovat nesmí.
        // [en] Writing to an earlier year is not allowed.
        assert!(denik.zapsat_v_case(&zaznam("lf:c"), None, T).is_err());
    }

    #[test]
    fn neznamy_tvar_se_odmitne() {
        let d = tempfile::tempdir().unwrap();
        let denik = Denik::otevrit(d.path()).unwrap();
        denik.zapsat_v_case(&zaznam("lf:a"), None, T).unwrap();
        let cesta = denik.soubor_roku(2026);
        let obsah = std::fs::read_to_string(&cesta).unwrap();
        std::fs::write(
            &cesta,
            obsah.replace("<premis:eventType>", "<premis:eventType >"),
        )
        .unwrap();
        assert!(denik.nacist_rok(2026).is_err());
        assert!(!denik.overit(&[]).unwrap().v_poradku());
    }
}
