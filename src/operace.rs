//! Operace programu (vytvoření klíčů, certifikace, odvolání, podpis, ověření, deník) společné
//! pro příkazovou řádku i grafické rozhraní. Výpisy se neposílají na terminál, ale sbírají do
//! [`Vystup`], takže je může zobrazit kterékoli rozhraní.
//!
//! [en] The program's operations (creating keys, certification, revocation, signing,
//! verification, the journal) shared by the command line and the graphical interface. Output
//! is not sent to the terminal but collected into [`Vystup`], so either interface can show it.

use std::path::{Path, PathBuf};

use logicflow_podpis::{Certifikat, Datum, OdvolanyKlic, Role, VerejnyKlic, datum_podpisu};

use crate::cas::{dnes, unix_ted};
use crate::chyba::Chyba;
use crate::denik::{Denik, NovyZaznam, Vysledek};
use crate::duvera::{VlastniDuvera, ZdrojDuvery};
use crate::heslo::ZdrojHesla;
use crate::jazyk::Jazyk;
use crate::podepisovac::{Podepisovac, SouborovyKlic};
use crate::slozka::{KOREN, KOREN_ZALOZNI, Slozka, zapsat_bezpecne};
use crate::vydani::{ZadostOCertifikat, vydat_certifikat, vydat_odvolane};

/// Přípona souboru kořenového klíče.
///
/// [en] The extension of a root key file.
pub const PRIPONA_KORENE: &str = "lfkoren";
/// Přípona souboru klíče vydavatele.
///
/// [en] The extension of a publisher's key file.
pub const PRIPONA_KLICE: &str = "lfklic";

/// Řádek výpisu operace.
///
/// [en] A line of an operation's output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Radek {
    /// Je to chyba nebo upozornění (jde na chybový výstup)?
    ///
    /// [en] Is it an error or a warning (goes to the error output)?
    pub chyba: bool,
    /// Text řádku.
    ///
    /// [en] The text of the line.
    pub text: String,
}

/// Výpis operace: řádky v pořadí, jak vznikly.
///
/// [en] The output of an operation: lines in the order they arose.
#[derive(Clone, Debug, Default)]
pub struct Vystup {
    /// Řádky výpisu.
    ///
    /// [en] The output lines.
    pub radky: Vec<Radek>,
}

macro_rules! info {
    ($v:expr, $($a:tt)*) => {
        $v.radky.push(Radek { chyba: false, text: format!($($a)*) })
    };
}
macro_rules! chyba {
    ($v:expr, $($a:tt)*) => {
        $v.radky.push(Radek { chyba: true, text: format!($($a)*) })
    };
}

/// Společné nastavení operací.
///
/// [en] The settings common to the operations.
pub struct Kontext {
    /// Jazyk výpisů.
    ///
    /// [en] The output language.
    pub jazyk: Jazyk,
    /// Složka `klice/`.
    ///
    /// [en] The `klice/` folder.
    pub slozka: Slozka,
    /// Deník.
    ///
    /// [en] The journal.
    pub denik: Denik,
    /// Odkud se berou hesla.
    ///
    /// [en] Where passwords come from.
    pub heslo: ZdrojHesla,
}

/// Datum z textu `RRRR-MM-DD`; jinak chyba s nápovědou.
///
/// [en] A date from `YYYY-MM-DD` text; otherwise an error with a hint.
pub fn datum(text: &str, jazyk: Jazyk) -> Result<Datum, Chyba> {
    Datum::z_textu(text).ok_or_else(|| {
        Chyba::Pouziti(format!(
            "{} {text}",
            jazyk.vyber(
                "Neplatné datum (čekám RRRR-MM-DD):",
                "Invalid date (expected YYYY-MM-DD):"
            )
        ))
    })
}

/// Zapíše záznam do deníku.
///
/// [en] Writes a record to the journal.
fn zapsat_denik(
    k: &Kontext,
    typ: &str,
    detail: &str,
    objekty: Vec<(String, String)>,
    podepisovac: Option<&dyn Podepisovac>,
) -> Result<(), Chyba> {
    k.denik.zapsat(
        &NovyZaznam {
            typ: typ.into(),
            detail: detail.into(),
            vysledek: Vysledek::Uspech,
            agent: podepisovac.map(|p| p.verejny_klic().id()),
            objekty,
        },
        podepisovac,
    )?;
    Ok(())
}

fn nacist_klic(
    k: &Kontext,
    cesta: &Path,
    nazev: &str,
    pripona: &str,
) -> Result<SouborovyKlic, Chyba> {
    let heslo = k.heslo.ziskat(nazev, pripona, false, k.jazyk)?;
    SouborovyKlic::nacist(cesta, Some(&heslo))
}

/// Soubor s veřejným klíčem: celý soubor `.pub` nebo jen řádek `RWQ…`.
///
/// [en] A public key file: a whole `.pub` file or just the `RWQ…` line.
fn nacist_verejny(cesta: &Path) -> Result<VerejnyKlic, Chyba> {
    let text = std::fs::read_to_string(cesta).map_err(|e| Chyba::soubor(cesta, &e))?;
    Ok(VerejnyKlic::z_textu(&text)?)
}

/// Vytvoří hlavní a záložní kořenový klíč (soukromé do `kam` mimo repozitář, veřejné do `klice/`).
///
/// [en] Creates the main and backup root keys (private ones into `kam` outside the repository, public ones into `klice/`).
pub fn koren_vytvorit(k: &Kontext, v: &mut Vystup, kam: &Path) -> Result<bool, Chyba> {
    let kam_abs = std::fs::canonicalize(kam).map_err(|e| Chyba::soubor(kam, &e))?;
    let repo = std::fs::canonicalize(k.slozka.cesta().parent().unwrap_or(Path::new(".")));
    if repo.is_ok_and(|repo| kam_abs.starts_with(repo)) {
        return Err(Chyba::Pouziti(
            k.jazyk
                .vyber(
                    "Soukromé kořenové klíče nesmějí být uvnitř repozitáře. Zvolte složku na offline médiu.",
                    "Private root keys must not be inside the repository. Choose a folder on offline media.",
                )
                .into(),
        ));
    }
    for nazev in [KOREN, KOREN_ZALOZNI] {
        if k.slozka.soubor(nazev).exists() {
            return Err(Chyba::Pouziti(format!(
                "{} {nazev}",
                k.jazyk.vyber("Už existuje:", "Already exists:")
            )));
        }
    }
    let heslo_a = k.heslo.ziskat(
        k.jazyk.vyber(
            "Heslo hlavního kořenového klíče",
            "Password of the main root key",
        ),
        "",
        true,
        k.jazyk,
    )?;
    let heslo_b = k.heslo.ziskat(
        k.jazyk.vyber(
            "Heslo záložního kořenového klíče",
            "Password of the backup root key",
        ),
        "_ZALOZNI",
        true,
        k.jazyk,
    )?;
    if *heslo_a == *heslo_b {
        return Err(Chyba::Heslo(
            k.jazyk
                .vyber(
                    "hesla obou klíčů musí být různá",
                    "the two keys need different passwords",
                )
                .into(),
        ));
    }
    let (hlavni, hlavni_text) = SouborovyKlic::vytvorit(Some(&heslo_a))?;
    let (zalozni, zalozni_text) = SouborovyKlic::vytvorit(Some(&heslo_b))?;
    zapsat_bezpecne(
        &kam_abs.join(format!("koren.{PRIPONA_KORENE}")),
        hlavni_text.as_bytes(),
    )?;
    zapsat_bezpecne(
        &kam_abs.join(format!("koren-zalozni.{PRIPONA_KORENE}")),
        zalozni_text.as_bytes(),
    )?;
    k.slozka
        .zapsat(KOREN, &format!("{}\n", hlavni.verejny_klic().text()))?;
    k.slozka.zapsat(
        KOREN_ZALOZNI,
        &format!("{}\n", zalozni.verejny_klic().text()),
    )?;
    zapsat_denik(
        k,
        "lf:koren-vytvoren",
        "Vytvořeny kořenové klíče (hlavní a záložní) / Root keys created (main and backup)",
        vec![
            ("key-id".into(), hlavni.verejny_klic().id()),
            ("key-id".into(), zalozni.verejny_klic().id()),
        ],
        Some(&hlavni),
    )?;
    info!(
        v,
        "{}",
        k.jazyk
            .vyber("Kořenové klíče vytvořeny.", "Root keys created.")
    );
    info!(v, "  {KOREN}: {}", hlavni.verejny_klic().otisk());
    info!(v, "  {KOREN_ZALOZNI}: {}", zalozni.verejny_klic().otisk());
    info!(v,
        "{}",
        k.jazyk.vyber(
            "Soukromé soubory (.lfkoren) uložte offline a otisky si ověřte jiným kanálem.",
            "Store the private files (.lfkoren) offline and check the fingerprints through another channel."
        )
    );
    Ok(true)
}

/// Vypíše otisky kořenových klíčů z `klice/`.
///
/// [en] Prints the fingerprints of the root keys in `klice/`.
pub fn koren_otisk(k: &Kontext, v: &mut Vystup) -> Result<bool, Chyba> {
    for nazev in [KOREN, KOREN_ZALOZNI] {
        let cesta = k.slozka.soubor(nazev);
        if cesta.exists() {
            let klic = nacist_verejny(&cesta)?;
            info!(v, "{nazev}: {}  (ID {})", klic.otisk(), klic.id());
        }
    }
    Ok(true)
}

/// Vytvoří pár klíčů vydavatele (soukromý `.lfklic`, veřejný `.pub`).
///
/// [en] Creates a publisher's key pair (private `.lfklic`, public `.pub`).
pub fn klic_vytvorit(k: &Kontext, v: &mut Vystup, kam: &Path, nazev: &str) -> Result<bool, Chyba> {
    let heslo = k.heslo.ziskat(
        k.jazyk
            .vyber("Heslo nového klíče", "Password of the new key"),
        "",
        true,
        k.jazyk,
    )?;
    let (klic, soukromy) = SouborovyKlic::vytvorit(Some(&heslo))?;
    let soukromy_cesta = kam.join(format!("{nazev}.{PRIPONA_KLICE}"));
    let verejny_cesta = kam.join(format!("{nazev}.pub"));
    for c in [&soukromy_cesta, &verejny_cesta] {
        if c.exists() {
            return Err(Chyba::Pouziti(format!(
                "{} {}",
                k.jazyk.vyber("Už existuje:", "Already exists:"),
                c.display()
            )));
        }
    }
    zapsat_bezpecne(&soukromy_cesta, soukromy.as_bytes())?;
    zapsat_bezpecne(
        &verejny_cesta,
        format!("{}\n", klic.verejny_klic().text()).as_bytes(),
    )?;
    zapsat_denik(
        k,
        "lf:klic-vytvoren",
        "Vytvořen klíč vydavatele / Publisher key created",
        vec![("key-id".into(), klic.verejny_klic().id())],
        None,
    )?;
    info!(
        v,
        "{}: {}",
        k.jazyk.vyber("Soukromý klíč", "Private key"),
        soukromy_cesta.display()
    );
    info!(
        v,
        "{}: {}",
        k.jazyk.vyber("Veřejný klíč", "Public key"),
        verejny_cesta.display()
    );
    info!(
        v,
        "ID {}  {}",
        klic.verejny_klic().id(),
        klic.verejny_klic().otisk()
    );
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
/// Vydá certifikát veřejnému klíči; podepíše ho kořenový klíč ze souboru `koren_soubor`.
///
/// [en] Issues a certificate for a public key; signed by the root key from the file `koren_soubor`.
pub fn certifikovat(
    k: &Kontext,
    v: &mut Vystup,
    koren_soubor: &Path,
    klic_soubor: &Path,
    role: Role,
    jmeno: String,
    skola: Option<String>,
    email: Option<String>,
    od: Option<String>,
    do_: Option<String>,
) -> Result<bool, Chyba> {
    let koreny = k.slozka.koreny()?;
    let koren = nacist_klic(
        k,
        koren_soubor,
        k.jazyk
            .vyber("Heslo kořenového klíče", "Password of the root key"),
        "",
    )?;
    if !koreny.iter().any(|v| v.je_stejny(koren.verejny_klic())) {
        return Err(Chyba::Pouziti(
            k.jazyk
                .vyber(
                    "Tento klíč není mezi kořenovými klíči ve složce klice/.",
                    "This key is not among the root keys in the klice/ folder.",
                )
                .into(),
        ));
    }
    let zadatel = nacist_verejny(klic_soubor)?;
    let dnes = dnes();
    let od = od.map_or(Ok(dnes), |t| datum(&t, k.jazyk))?;
    let do_ = match do_ {
        Some(t) => datum(&t, k.jazyk)?,
        None => od
            .plus_roky(3)
            .ok_or_else(|| Chyba::Pouziti("datum / date".into()))?,
    };
    let text = vydat_certifikat(
        &koren,
        &ZadostOCertifikat {
            klic: zadatel.text().to_string(),
            jmeno,
            skola,
            email,
            role,
            platnost_od: od,
            platnost_do: do_,
        },
        &koreny,
        dnes,
    )?;
    let cesta = k
        .slozka
        .zapsat(&Slozka::cesta_certifikatu(role, &zadatel.id()), &text)?;
    zapsat_denik(
        k,
        "lf:certifikat-vydan",
        &format!(
            "Vydán certifikát, role {}, platnost {od} až {do_} / Certificate issued, role {}, valid {od} to {do_}",
            role.klic(),
            role.klic()
        ),
        vec![("key-id".into(), zadatel.id())],
        Some(&koren),
    )?;
    info!(
        v,
        "{}: {}",
        k.jazyk.vyber("Certifikát uložen", "Certificate saved"),
        cesta.display()
    );
    Ok(true)
}

/// Přidá klíč do podepsaného seznamu odvolaných klíčů.
///
/// [en] Adds a key to the signed revocation list.
pub fn odvolat(
    k: &Kontext,
    v: &mut Vystup,
    koren_soubor: &Path,
    id: &str,
    duvod: &str,
    neplatne_od: Option<String>,
) -> Result<bool, Chyba> {
    let koreny = k.slozka.koreny()?;
    let koren = nacist_klic(
        k,
        koren_soubor,
        k.jazyk
            .vyber("Heslo kořenového klíče", "Password of the root key"),
        "",
    )?;
    if !koreny.iter().any(|v| v.je_stejny(koren.verejny_klic())) {
        return Err(Chyba::Pouziti(
            k.jazyk
                .vyber(
                    "Tento klíč není mezi kořenovými klíči ve složce klice/.",
                    "This key is not among the root keys in the klice/ folder.",
                )
                .into(),
        ));
    }
    let stavajici = k.slozka.odvolane(&koreny)?;
    let dnes = dnes();
    let aktualizovano = stavajici.aktualizovano().map_or(dnes, |a| a.max(dnes));
    let mut klice: Vec<OdvolanyKlic> = stavajici.klice().to_vec();
    if klice.iter().any(|o| o.id == id) {
        return Err(Chyba::Pouziti(
            k.jazyk
                .vyber("Klíč už je odvolaný.", "The key is already revoked.")
                .into(),
        ));
    }
    let neplatne = neplatne_od.map(|t| datum(&t, k.jazyk)).transpose()?;
    klice.push(OdvolanyKlic {
        id: id.to_string(),
        datum: dnes,
        neplatne_od: neplatne,
        duvod: duvod.to_string(),
    });
    let text = vydat_odvolane(&koren, aktualizovano, &klice, &koreny, &stavajici)?;
    k.slozka.zapsat(crate::slozka::ODVOLANE, &text)?;
    zapsat_denik(
        k,
        "lf:odvolani-vydano",
        "Klíč odvolán / Key revoked",
        vec![("key-id".into(), id.to_string())],
        Some(&koren),
    )?;
    info!(v, "{} {id}", k.jazyk.vyber("Odvolán klíč", "Revoked key"));
    Ok(true)
}

/// Podepíše soubor klíčem vydavatele; podpis uloží do `<soubor>.minisig`.
///
/// [en] Signs a file with a publisher's key; saves the signature to `<file>.minisig`.
pub fn podepsat(
    k: &Kontext,
    v: &mut Vystup,
    soubor: &Path,
    klic_soubor: &Path,
) -> Result<bool, Chyba> {
    let data = std::fs::read(soubor).map_err(|e| Chyba::soubor(soubor, &e))?;
    let klic = nacist_klic(
        k,
        klic_soubor,
        k.jazyk.vyber("Heslo klíče", "Key password"),
        "",
    )?;
    let nazev = soubor
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let podpis = klic.podepsat(&data, &format!("timestamp:{} file:{nazev}", unix_ted()))?;
    let mut cil = soubor.as_os_str().to_owned();
    cil.push(".minisig");
    let cil = PathBuf::from(cil);
    zapsat_bezpecne(&cil, podpis.as_bytes())?;
    zapsat_denik(
        k,
        "lf:podpis-vytvoren",
        "Podepsán soubor / File signed",
        vec![("file-name".into(), nazev)],
        Some(&klic),
    )?;
    info!(
        v,
        "{}: {}",
        k.jazyk.vyber("Podpis uložen", "Signature saved"),
        cil.display()
    );
    Ok(true)
}

/// Ověří podpis souboru (s certifikátem, nebo přímo kořenem) a zapíše výsledek do deníku.
///
/// [en] Verifies a file's signature (with a certificate, or directly with a root) and writes the result to the journal.
pub fn overit(
    k: &Kontext,
    v: &mut Vystup,
    soubor: &Path,
    podpis: Option<PathBuf>,
    certifikat: Option<PathBuf>,
    role: Vec<Role>,
) -> Result<bool, Chyba> {
    let koreny = k.slozka.koreny()?;
    let duvera = VlastniDuvera {
        odvolane: k.slozka.odvolane(&koreny)?,
        koreny,
    };
    let data = std::fs::read(soubor).map_err(|e| Chyba::soubor(soubor, &e))?;
    let podpis_cesta = podpis.unwrap_or_else(|| {
        let mut c = soubor.as_os_str().to_owned();
        c.push(".minisig");
        PathBuf::from(c)
    });
    let podpis_text =
        std::fs::read_to_string(&podpis_cesta).map_err(|e| Chyba::soubor(&podpis_cesta, &e))?;
    let cert: Option<Certifikat> = certifikat.as_deref().map(Slozka::certifikat).transpose()?;
    let povolene: Vec<Role> = if role.is_empty() {
        vec![Role::Vydani, Role::KnihovnaObvodu, Role::Ucitel]
    } else {
        role
    };
    let nazev = soubor
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    // Den ověření se bere z podpisu, jinak z hodin: platnost certifikátu se posuzuje k němu.
    // [en] The day of verification comes from the signature, otherwise from the clock: the
    // certificate's validity is judged against it.
    let kdy = dnes();
    let vysledek = duvera.overit(&data, &podpis_text, cert.as_ref(), &povolene, kdy);
    let (ok, detail) = match &vysledek {
        Ok(o) => {
            info!(
                v,
                "{}: {} (ID {}, {})",
                k.jazyk.vyber("Podpis platí", "Signature valid"),
                o.kdo,
                o.id_klice,
                o.otisk
            );
            if let Some(r) = o.role {
                info!(v, "  {}: {}", k.jazyk.vyber("Role", "Role"), r.klic());
            }
            if let Some(d) = o
                .datum_podpisu
                .or_else(|| datum_podpisu(&o.duveryhodny_komentar))
            {
                info!(
                    v,
                    "  {}: {d}",
                    k.jazyk.vyber("Den podpisu", "Day of signature")
                );
            }
            (true, "Podpis platí / Signature valid")
        }
        Err(e) => {
            chyba!(
                v,
                "{}: {}",
                k.jazyk.vyber("Podpis NEPLATÍ", "Signature INVALID"),
                e.text(k.jazyk.vyber("cs", "en"))
            );
            (false, "Podpis neplatí / Signature invalid")
        }
    };
    let zaznam = NovyZaznam {
        typ: "digital signature validation".into(),
        detail: detail.into(),
        vysledek: if ok {
            Vysledek::Uspech
        } else {
            Vysledek::Selhani
        },
        agent: None,
        objekty: vec![("file-name".into(), nazev)],
    };
    if let Err(e) = k.denik.zapsat(&zaznam, None) {
        chyba!(
            v,
            "{}: {}",
            k.jazyk.vyber(
                "Záznam do deníku se nezapsal",
                "The journal record was not written"
            ),
            e.text(k.jazyk)
        );
    }
    Ok(ok)
}

/// Zkontroluje celý deník (tvar, otisky, řetěz, podpisy).
///
/// [en] Checks the whole journal (shape, digests, chain, signatures).
pub fn denik_overit(k: &Kontext, v: &mut Vystup) -> Result<bool, Chyba> {
    let koreny = k.slozka.koreny().unwrap_or_default();
    let zprava = k.denik.overit(&koreny)?;
    info!(
        v,
        "{}: {}, {}: {} ({}: {})",
        k.jazyk.vyber("Záznamů", "Records"),
        zprava.zaznamu,
        k.jazyk.vyber("podepsaných", "signed"),
        zprava.podepsanych,
        k.jazyk.vyber("kořenovým klíčem", "by a root key"),
        zprava.od_korene
    );
    for w in &zprava.varovani {
        info!(v, "{}: {w}", k.jazyk.vyber("Upozornění", "Warning"));
    }
    for c in &zprava.chyby {
        chyba!(v, "{}: {c}", k.jazyk.vyber("CHYBA", "ERROR"));
    }
    if zprava.v_poradku() {
        info!(
            v,
            "{}",
            k.jazyk.vyber("Deník je v pořádku.", "The journal is fine.")
        );
    }
    Ok(zprava.v_poradku())
}
