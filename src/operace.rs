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
use crate::github::{Github, Sit};
use crate::heslo::ZdrojHesla;
use crate::jazyk::Jazyk;
use crate::podepisovac::{Podepisovac, SouborovyKlic};
use crate::slozka::{KOREN, KOREN_ZALOZNI, Slozka, zapsat_bezpecne};
use crate::trezor::{self, Trezor};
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
    /// Nastavení GitHubu a trezoru tokenů.
    ///
    /// [en] The GitHub and token vault settings.
    pub github: NastaveniGithubu,
}

/// Kam se zapisuje na GitHubu a kde je trezor s tokenem.
///
/// [en] Where to write on GitHub and where the token vault is.
#[derive(Clone, Debug)]
pub struct NastaveniGithubu {
    /// Repozitář (`vlastnik/nazev`).
    ///
    /// [en] The repository (`owner/name`).
    pub repo: String,
    /// Větev.
    ///
    /// [en] The branch.
    pub vetev: String,
    /// Soubor trezoru tokenů.
    ///
    /// [en] The token vault file.
    pub trezor: PathBuf,
}

impl Default for NastaveniGithubu {
    /// Repozitář LogicFlow, větev `main`, výchozí trezor.
    ///
    /// [en] The LogicFlow repository, the `main` branch, the default vault.
    fn default() -> Self {
        Self {
            repo: "SJFidrmuc/LogicFlow".into(),
            vetev: "main".into(),
            trezor: trezor::vychozi_cesta(),
        }
    }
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

/// Uloží token do trezoru (trezor se vytvoří, když chybí).
///
/// [en] Stores a token in the vault (the vault is created if missing).
pub fn trezor_ulozit_token(k: &Kontext, v: &mut Vystup, nazev: &str) -> Result<bool, Chyba> {
    let existuje = k.github.trezor.exists();
    let heslo = k.heslo.ziskat(
        k.jazyk.vyber("Heslo trezoru", "Vault password"),
        "_TREZOR",
        !existuje,
        k.jazyk,
    )?;
    let token = k
        .heslo
        .ziskat(k.jazyk.vyber("Token", "Token"), "_TOKEN", false, k.jazyk)?;
    let mut t = if existuje {
        Trezor::otevrit(&k.github.trezor, &heslo)?
    } else {
        Trezor::novy(&k.github.trezor)
    };
    t.nastavit(nazev, &token);
    t.ulozit(&heslo)?;
    zapsat_denik(
        k,
        "lf:token-ulozen",
        "Token uložen do trezoru / Token stored in the vault",
        vec![("token-name".into(), nazev.to_string())],
        None,
    )?;
    info!(
        v,
        "{} {}",
        k.jazyk.vyber("Token uložen:", "Token stored:"),
        k.github.trezor.display()
    );
    Ok(true)
}

/// Otevře trezor a vytvoří přístup k repozitáři na GitHubu.
///
/// [en] Opens the vault and creates access to the repository on GitHub.
pub fn otevrit_github(k: &Kontext) -> Result<Github, Chyba> {
    let heslo = k.heslo.ziskat(
        k.jazyk.vyber("Heslo trezoru", "Vault password"),
        "_TREZOR",
        false,
        k.jazyk,
    )?;
    let t = Trezor::otevrit(&k.github.trezor, &heslo)?;
    let token = t.token("github").ok_or_else(|| {
        Chyba::Pouziti(
            k.jazyk
                .vyber(
                    "V trezoru není token „github“ (příkaz `trezor ulozit-token`).",
                    "There is no \"github\" token in the vault (the `trezor ulozit-token` command).",
                )
                .into(),
        )
    })?;
    Ok(Github::nove(
        Box::new(Sit),
        token,
        &k.github.repo,
        &k.github.vetev,
    ))
}

/// Soubory složky `klice/` (relativní cesty), které se mají nahrát.
///
/// [en] Files of the `klice/` folder (relative paths) that are to be uploaded.
fn soubory_klice(k: &Kontext) -> Result<Vec<String>, Chyba> {
    let mut seznam: Vec<String> = [
        KOREN,
        KOREN_ZALOZNI,
        "vydani.lfcert",
        "knihovna-obvodu.lfcert",
        crate::slozka::ODVOLANE,
        "denik-otisk.json",
    ]
    .iter()
    .filter(|n| k.slozka.soubor(n).exists())
    .map(|n| (*n).to_string())
    .collect();
    let ucitele = k.slozka.soubor("ucitele");
    if ucitele.is_dir() {
        let mut jmena: Vec<String> = std::fs::read_dir(&ucitele)
            .map_err(|e| Chyba::soubor(&ucitele, &e))?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".lfcert"))
            .map(|n| format!("ucitele/{n}"))
            .collect();
        jmena.sort();
        seznam.extend(jmena);
    }
    Ok(seznam)
}

/// Zapíše do `klice/denik-otisk.json` otisk posledního záznamu deníku. Kdo má kopii na GitHubu,
/// pozná podle ní, že se konec deníku neztratil.
///
/// [en] Writes the digest of the journal's last record to `klice/denik-otisk.json`. Whoever
/// has the copy on GitHub can tell by it that the end of the journal was not lost.
pub fn zapsat_otisk_deniku(k: &Kontext) -> Result<bool, Chyba> {
    let Some(z) = k.denik.posledni()? else {
        return Ok(false);
    };
    let mut text = serde_json::to_string_pretty(&serde_json::json!({
        "format": 1, "uuid": z.uuid, "cas": z.cas, "otisk": z.otisk,
    }))
    .map_err(|e| Chyba::Pouziti(format!("JSON: {e}")))?;
    text.push('\n');
    k.slozka.zapsat("denik-otisk.json", &text)?;
    Ok(true)
}

/// Porovná kořenové klíče ve složce `klice/` s těmi na GitHubu.
///
/// [en] Compares the root keys in the `klice/` folder with those on GitHub.
pub fn github_kontrola_s(k: &Kontext, v: &mut Vystup, g: &Github) -> Result<bool, Chyba> {
    let mut ok = true;
    let mut porovnano = 0;
    for nazev in [KOREN, KOREN_ZALOZNI] {
        let mistni = std::fs::read(k.slozka.soubor(nazev)).ok();
        let vzdaleny = g.cist(&format!("klice/{nazev}"))?;
        match (mistni, vzdaleny) {
            (Some(m), Some(r)) if m == r.obsah => {
                porovnano += 1;
                let klic = VerejnyKlic::z_textu(&String::from_utf8_lossy(&m))?;
                info!(
                    v,
                    "{nazev}: {} ({})",
                    k.jazyk.vyber("shoduje se s GitHubem", "matches GitHub"),
                    klic.otisk()
                );
            }
            (Some(_), Some(_)) => {
                ok = false;
                chyba!(
                    v,
                    "{nazev}: {}",
                    k.jazyk.vyber("LIŠÍ SE od GitHubu!", "DIFFERS from GitHub!")
                );
            }
            (Some(_), None) => {
                info!(
                    v,
                    "{nazev}: {}",
                    k.jazyk.vyber("na GitHubu ještě není", "not on GitHub yet")
                );
            }
            (None, Some(_)) => {
                ok = false;
                chyba!(
                    v,
                    "{nazev}: {}",
                    k.jazyk.vyber(
                        "je na GitHubu, ale místně chybí",
                        "is on GitHub but missing locally"
                    )
                );
            }
            (None, None) => {}
        }
    }
    Ok(ok && porovnano > 0)
}

/// Nahraje změněné soubory ze složky `klice/` na GitHub. Kořenový klíč, který je tam už jiný,
/// se nikdy nepřepíše.
///
/// [en] Uploads changed files from the `klice/` folder to GitHub. A root key that already
/// differs there is never overwritten.
pub fn github_nahrat_s(k: &Kontext, v: &mut Vystup, g: &Github) -> Result<bool, Chyba> {
    const OTISK: &str = "denik-otisk.json";
    // Nejdřív se zjistí, co se liší (a že se nepřepisuje kořenový klíč).
    // [en] First find out what differs (and that a root key is not being overwritten).
    let mut zmenene = Vec::new();
    for rel in soubory_klice(k)?.into_iter().filter(|r| r != OTISK) {
        let obsah = std::fs::read(k.slozka.soubor(&rel))
            .map_err(|e| Chyba::soubor(&k.slozka.soubor(&rel), &e))?;
        let vzdaleny = g.cist(&format!("klice/{rel}"))?;
        if vzdaleny.as_ref().is_some_and(|r| r.obsah == obsah) {
            continue;
        }
        if vzdaleny.is_some() && (rel == KOREN || rel == KOREN_ZALOZNI) {
            return Err(Chyba::Pouziti(format!(
                "{rel}: {}",
                k.jazyk.vyber(
                    "kořenový klíč na GitHubu je jiný; nepřepisuji (ověřte ručně, o co jde).",
                    "the root key on GitHub is different; not overwriting (check by hand what is going on)."
                )
            )));
        }
        zmenene.push((rel, obsah, vzdaleny));
    }
    // Záznam do deníku vzniká jen při skutečné změně, aby se nahrávání neopakovalo donekonečna.
    // [en] The journal record is made only on a real change so that uploading does not repeat
    // forever.
    if !zmenene.is_empty() {
        zapsat_denik(
            k,
            "lf:github-nahrano",
            &format!(
                "Na GitHub nahráno souborů: {} / Files uploaded to GitHub: {}",
                zmenene.len(),
                zmenene.len()
            ),
            vec![("repository".into(), g.repo().to_string())],
            None,
        )?;
    }
    zapsat_otisk_deniku(k)?;
    let otisk_mistni = std::fs::read(k.slozka.soubor(OTISK)).ok();
    if let Some(obsah) = otisk_mistni {
        let vzdaleny = g.cist(&format!("klice/{OTISK}"))?;
        if vzdaleny.as_ref().is_none_or(|r| r.obsah != obsah) {
            zmenene.push((OTISK.to_string(), obsah, vzdaleny));
        }
    }
    for (rel, obsah, vzdaleny) in &zmenene {
        g.psat(
            &format!("klice/{rel}"),
            obsah,
            &format!("LogicFlow Klíče: {rel}"),
            vzdaleny.as_ref().map(|r| r.sha.as_str()),
        )?;
        info!(v, "{} {rel}", k.jazyk.vyber("Nahráno:", "Uploaded:"));
    }
    if zmenene.is_empty() {
        info!(
            v,
            "{}",
            k.jazyk.vyber(
                "GitHub je aktuální, nic k nahrání.",
                "GitHub is up to date, nothing to upload."
            )
        );
    }
    Ok(true)
}

/// Ověří, že deník obsahuje poslední záznam uložený na GitHubu (jinak mohl být uříznut).
///
/// [en] Verifies that the journal contains the last record stored on GitHub (otherwise it
/// could have been truncated).
pub fn denik_overit_github_s(k: &Kontext, v: &mut Vystup, g: &Github) -> Result<bool, Chyba> {
    let Some(r) = g.cist("klice/denik-otisk.json")? else {
        info!(
            v,
            "{}",
            k.jazyk.vyber(
                "Na GitHubu zatím není otisk deníku.",
                "There is no journal digest on GitHub yet."
            )
        );
        return Ok(true);
    };
    let otisk = serde_json::from_slice::<serde_json::Value>(&r.obsah)
        .ok()
        .and_then(|j| j["otisk"].as_str().map(String::from))
        .ok_or_else(|| Chyba::Denik("denik-otisk.json".into()))?;
    if k.denik.obsahuje_otisk(&otisk)? {
        info!(
            v,
            "{}",
            k.jazyk.vyber(
                "Deník obsahuje poslední záznam uložený na GitHubu.",
                "The journal contains the last record stored on GitHub."
            )
        );
        Ok(true)
    } else {
        chyba!(v, "{}", k.jazyk.vyber(
            "Deník NEOBSAHUJE záznam uložený na GitHubu: konec deníku mohl být uříznut nebo deník nahrazen.",
            "The journal does NOT contain the record stored on GitHub: the end of the journal may have been cut off or the journal replaced."
        ));
        Ok(false)
    }
}

/// Kontrola kořenových klíčů proti GitHubu (otevře trezor).
///
/// [en] Checks the root keys against GitHub (opens the vault).
pub fn github_kontrola(k: &Kontext, v: &mut Vystup) -> Result<bool, Chyba> {
    github_kontrola_s(k, v, &otevrit_github(k)?)
}

/// Nahrání složky `klice/` na GitHub (otevře trezor).
///
/// [en] Uploads the `klice/` folder to GitHub (opens the vault).
pub fn github_nahrat(k: &Kontext, v: &mut Vystup) -> Result<bool, Chyba> {
    github_nahrat_s(k, v, &otevrit_github(k)?)
}

/// Kontrola deníku proti otisku na GitHubu (otevře trezor).
///
/// [en] Checks the journal against the digest on GitHub (opens the vault).
pub fn denik_overit_github(k: &Kontext, v: &mut Vystup) -> Result<bool, Chyba> {
    denik_overit_github_s(k, v, &otevrit_github(k)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::denik::{NovyZaznam, Vysledek as V};
    use crate::github::zkousky::Falesny;

    fn kontext(d: &Path) -> Kontext {
        Kontext {
            jazyk: Jazyk::Cs,
            slozka: Slozka::v_repozitari(&d.join("repo")),
            denik: Denik::otevrit(&d.join("denik")).unwrap(),
            heslo: ZdrojHesla::Dane("x".into()),
            github: NastaveniGithubu::default(),
        }
    }

    fn zaznam(k: &Kontext, n: i64) {
        k.denik
            .zapsat_v_case(
                &NovyZaznam {
                    typ: "lf:a".into(),
                    detail: "d".into(),
                    vysledek: V::Uspech,
                    agent: None,
                    objekty: vec![],
                },
                None,
                1_796_342_400 + n,
            )
            .unwrap();
    }

    #[test]
    fn nahrani_kontrola_a_ochrana_korene() {
        let d = tempfile::tempdir().unwrap();
        let k = kontext(d.path());
        let (klic, _) = SouborovyKlic::vytvorit(None).unwrap();
        k.slozka
            .zapsat(KOREN, &format!("{}\n", klic.verejny_klic().text()))
            .unwrap();
        zaznam(&k, 0);
        let f = Falesny::default();
        let g = Github::nove(Box::new(f.clone()), "t", "o/r", "main");
        let mut v = Vystup::default();
        assert!(github_nahrat_s(&k, &mut v, &g).unwrap());
        assert!(f.soubory.borrow().contains_key("klice/koren.pub"));
        assert!(f.soubory.borrow().contains_key("klice/denik-otisk.json"));
        // Podruhé není co nahrávat.
        // [en] Nothing to upload the second time.
        let zapisu = *f.zapisu.borrow();
        github_nahrat_s(&k, &mut Vystup::default(), &g).unwrap();
        assert_eq!(*f.zapisu.borrow(), zapisu);
        assert!(github_kontrola_s(&k, &mut Vystup::default(), &g).unwrap());
        // Jiný kořen na GitHubu se nepřepíše a kontrola selže.
        // [en] A different root on GitHub is not overwritten and the check fails.
        f.soubory
            .borrow_mut()
            .insert("klice/koren.pub".into(), b"jiny".to_vec());
        assert!(github_nahrat_s(&k, &mut Vystup::default(), &g).is_err());
        assert!(!github_kontrola_s(&k, &mut Vystup::default(), &g).unwrap());
        assert_eq!(f.soubory.borrow()["klice/koren.pub"], b"jiny");
    }

    #[test]
    fn uriznuty_denik_se_pozna() {
        let d = tempfile::tempdir().unwrap();
        let k = kontext(d.path());
        zaznam(&k, 0);
        zaznam(&k, 1);
        let f = Falesny::default();
        let g = Github::nove(Box::new(f), "t", "o/r", "main");
        github_nahrat_s(&k, &mut Vystup::default(), &g).unwrap();
        assert!(denik_overit_github_s(&k, &mut Vystup::default(), &g).unwrap());
        // Poslední záznam se z deníku „ztratí“ (uříznutí souboru).
        // [en] The last record "vanishes" from the journal (the file is truncated).
        let soubor = k.denik.soubor_roku(2026);
        let obsah = std::fs::read_to_string(&soubor).unwrap();
        let hranice = obsah.rfind("  <premis:event>\n").unwrap();
        let uriznuty = format!("{}</premis:premis>\n", &obsah[..hranice]);
        std::fs::write(&soubor, uriznuty).unwrap();
        let mut v = Vystup::default();
        assert!(!denik_overit_github_s(&k, &mut v, &g).unwrap());
        assert!(v.radky.iter().any(|r| r.chyba));
    }
}
