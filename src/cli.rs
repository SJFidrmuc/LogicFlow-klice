//! Příkazová řádka programu.
//!
//! Příkazy pracují se složkou `klice/` v klonu repozitáře LogicFlow (`--repo`) a vedou
//! podepsaný deník (`--denik`). Soukromé klíče jsou v souborech chráněných heslem a heslo se
//! zadává v terminálu, nebo ze skriptu přes proměnnou prostředí (`--heslo-z-prostredi`).
//!
//! [en] The program's command line.
//!
//! The commands work with the `klice/` folder in a clone of the LogicFlow repository
//! (`--repo`) and keep a signed journal (`--denik`). Private keys are in password-protected
//! files and the password is typed in the terminal, or given from a script through an
//! environment variable (`--heslo-z-prostredi`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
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
const PRIPONA_KORENE: &str = "lfkoren";
/// Přípona souboru klíče vydavatele.
///
/// [en] The extension of a publisher's key file.
const PRIPONA_KLICE: &str = "lfklic";

#[derive(Parser)]
#[command(
    name = "logicflow-klice",
    version,
    about = "LogicFlow Klíče / LogicFlow Keys"
)]
struct Cli {
    /// Jazyk výpisů (cs, en); výchozí podle systému.
    ///
    /// [en] Output language (cs, en); by default from the system.
    #[arg(long, global = true)]
    jazyk: Option<String>,
    /// Klon repozitáře LogicFlow (obsahuje složku `klice/`).
    ///
    /// [en] A clone of the LogicFlow repository (contains the `klice/` folder).
    #[arg(long, global = true, default_value = ".")]
    repo: PathBuf,
    /// Složka deníku (výchozí v datech uživatele).
    ///
    /// [en] The journal folder (by default in the user's data).
    #[arg(long, global = true)]
    denik: Option<PathBuf>,
    /// Hesla brát z proměnné prostředí tohoto názvu (pro skripty) místo dotazu.
    ///
    /// [en] Take passwords from the environment variable of this name (for scripts) instead
    /// of asking.
    #[arg(long, global = true, value_name = "NAZEV")]
    heslo_z_prostredi: Option<String>,
    #[command(subcommand)]
    prikaz: Prikaz,
}

#[derive(Subcommand)]
enum Prikaz {
    /// Kořenové klíče.
    ///
    /// [en] Root keys.
    #[command(subcommand)]
    Koren(KorenPrikaz),
    /// Klíče vydavatelů (vydání, knihovna obvodů, učitelé).
    ///
    /// [en] Publishers' keys (release, circuit library, teachers).
    #[command(subcommand)]
    Klic(KlicPrikaz),
    /// Vydá certifikát veřejnému klíči (podepíše ho kořenový klíč).
    ///
    /// [en] Issues a certificate for a public key (signed by the root key).
    Certifikovat {
        /// Soubor kořenového klíče (`.lfkoren`).
        ///
        /// [en] The root key file (`.lfkoren`).
        #[arg(long)]
        koren: PathBuf,
        /// Soubor s veřejným klíčem žadatele (`.pub`).
        ///
        /// [en] The file with the applicant's public key (`.pub`).
        #[arg(long)]
        klic: PathBuf,
        /// Role klíče.
        ///
        /// [en] The key's role.
        #[arg(long, value_enum)]
        role: RoleArg,
        /// Jméno u podpisu.
        ///
        /// [en] The name shown by a signature.
        #[arg(long)]
        jmeno: String,
        /// Škola nebo organizace.
        ///
        /// [en] School or organisation.
        #[arg(long)]
        skola: Option<String>,
        /// E-mail (jen se souhlasem se zveřejněním).
        ///
        /// [en] E-mail (only with consent to publication).
        #[arg(long)]
        email: Option<String>,
        /// První den platnosti (RRRR-MM-DD, výchozí dnes).
        ///
        /// [en] First day of validity (YYYY-MM-DD, by default today).
        #[arg(long)]
        od: Option<String>,
        /// Poslední den platnosti (výchozí 3 roky od začátku).
        ///
        /// [en] Last day of validity (by default 3 years from the start).
        #[arg(long)]
        do_: Option<String>,
    },
    /// Odvolá klíč (přidá ho do podepsaného seznamu odvolaných).
    ///
    /// [en] Revokes a key (adds it to the signed revocation list).
    Odvolat {
        /// Soubor kořenového klíče (`.lfkoren`).
        ///
        /// [en] The root key file (`.lfkoren`).
        #[arg(long)]
        koren: PathBuf,
        /// ID odvolávaného klíče.
        ///
        /// [en] The ID of the key to revoke.
        #[arg(long)]
        id: String,
        /// Důvod (zveřejní se).
        ///
        /// [en] The reason (it is published).
        #[arg(long)]
        duvod: String,
        /// Od kdy je klíč neplatný (výchozí od začátku, tedy i dřívější podpisy).
        ///
        /// [en] Since when the key is invalid (by default from the start, so also earlier
        /// signatures).
        #[arg(long)]
        neplatne_od: Option<String>,
    },
    /// Podepíše soubor klíčem vydavatele; vznikne `<soubor>.minisig`.
    ///
    /// [en] Signs a file with a publisher's key; creates `<file>.minisig`.
    Podepsat {
        /// Podepisovaný soubor.
        ///
        /// [en] The file to sign.
        soubor: PathBuf,
        /// Soubor klíče (`.lfklic`).
        ///
        /// [en] The key file (`.lfklic`).
        #[arg(long)]
        klic: PathBuf,
    },
    /// Ověří podpis souboru.
    ///
    /// [en] Verifies the signature of a file.
    Overit {
        /// Ověřovaný soubor.
        ///
        /// [en] The file to verify.
        soubor: PathBuf,
        /// Soubor s podpisem (výchozí `<soubor>.minisig`).
        ///
        /// [en] The signature file (by default `<file>.minisig`).
        #[arg(long)]
        podpis: Option<PathBuf>,
        /// Certifikát podepisujícího (`.lfcert`); bez něj se ověřuje přímo kořenem.
        ///
        /// [en] The signer's certificate (`.lfcert`); without it the check is directly with
        /// a root key.
        #[arg(long)]
        certifikat: Option<PathBuf>,
        /// Povolené role (výchozí všechny).
        ///
        /// [en] Allowed roles (by default all).
        #[arg(long, value_enum)]
        role: Vec<RoleArg>,
    },
    /// Deník.
    ///
    /// [en] The journal.
    #[command(subcommand)]
    Denik(DenikPrikaz),
}

#[derive(Subcommand)]
enum KorenPrikaz {
    /// Vytvoří hlavní a záložní kořenový klíč (každý s vlastním heslem).
    ///
    /// [en] Creates the main and backup root keys (each with its own password).
    Vytvorit {
        /// Složka mimo repozitář (nejlépe offline médium) pro soukromé klíče.
        ///
        /// [en] A folder outside the repository (preferably offline media) for the private
        /// keys.
        #[arg(long)]
        kam: PathBuf,
    },
    /// Vypíše otisky kořenových klíčů z `klice/`.
    ///
    /// [en] Prints the fingerprints of the root keys in `klice/`.
    Otisk,
}

#[derive(Subcommand)]
enum KlicPrikaz {
    /// Vytvoří nový pár klíčů (soukromý `.lfklic` a veřejný `.pub`).
    ///
    /// [en] Creates a new key pair (private `.lfklic` and public `.pub`).
    Vytvorit {
        /// Složka pro soubory.
        ///
        /// [en] The folder for the files.
        #[arg(long)]
        kam: PathBuf,
        /// Základ názvu souborů.
        ///
        /// [en] The base of the file names.
        #[arg(long, default_value = "klic")]
        nazev: String,
    },
}

#[derive(Subcommand)]
enum DenikPrikaz {
    /// Zkontroluje deník: tvar, otisky, řetěz a podpisy.
    ///
    /// [en] Checks the journal: the shape, digests, the chain and signatures.
    Overit,
}

#[derive(Clone, Copy, ValueEnum)]
enum RoleArg {
    Vydani,
    KnihovnaObvodu,
    Ucitel,
}

impl From<RoleArg> for Role {
    /// Role z příkazové řádky.
    ///
    /// [en] A role from the command line.
    fn from(r: RoleArg) -> Self {
        match r {
            RoleArg::Vydani => Role::Vydani,
            RoleArg::KnihovnaObvodu => Role::KnihovnaObvodu,
            RoleArg::Ucitel => Role::Ucitel,
        }
    }
}

/// Společné nastavení příkazů.
///
/// [en] The settings common to the commands.
struct Kontext {
    jazyk: Jazyk,
    slozka: Slozka,
    denik: Denik,
    heslo: ZdrojHesla,
}

/// Spustí program s danými argumenty a vrátí návratový kód.
///
/// [en] Runs the program with the given arguments and returns the exit code.
pub fn spustit<I, T>(argumenty: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(argumenty) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(2));
        }
    };
    let jazyk = cli
        .jazyk
        .as_deref()
        .map_or_else(Jazyk::ze_systemu, Jazyk::z_kodu);
    let vysledek = (|| {
        let slozka_denik = cli.denik.clone().unwrap_or_else(|| {
            dirs::data_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("LogicFlow-Klice")
                .join("denik")
        });
        let k = Kontext {
            jazyk,
            slozka: Slozka::v_repozitari(&cli.repo),
            denik: Denik::otevrit(&slozka_denik)?,
            heslo: cli
                .heslo_z_prostredi
                .clone()
                .map_or(ZdrojHesla::Dotaz, ZdrojHesla::Prostredi),
        };
        provest(&k, cli.prikaz)
    })();
    match vysledek {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{}: {}", jazyk.vyber("Chyba", "Error"), e.text(jazyk));
            ExitCode::from(1)
        }
    }
}

fn provest(k: &Kontext, prikaz: Prikaz) -> Result<bool, Chyba> {
    match prikaz {
        Prikaz::Koren(KorenPrikaz::Vytvorit { kam }) => koren_vytvorit(k, &kam),
        Prikaz::Koren(KorenPrikaz::Otisk) => koren_otisk(k),
        Prikaz::Klic(KlicPrikaz::Vytvorit { kam, nazev }) => klic_vytvorit(k, &kam, &nazev),
        Prikaz::Certifikovat {
            koren,
            klic,
            role,
            jmeno,
            skola,
            email,
            od,
            do_,
        } => certifikovat(k, &koren, &klic, role.into(), jmeno, skola, email, od, do_),
        Prikaz::Odvolat {
            koren,
            id,
            duvod,
            neplatne_od,
        } => odvolat(k, &koren, &id, &duvod, neplatne_od),
        Prikaz::Podepsat { soubor, klic } => podepsat(k, &soubor, &klic),
        Prikaz::Overit {
            soubor,
            podpis,
            certifikat,
            role,
        } => overit(k, &soubor, podpis, certifikat, role),
        Prikaz::Denik(DenikPrikaz::Overit) => denik_overit(k),
    }
}

fn datum(text: &str, jazyk: Jazyk) -> Result<Datum, Chyba> {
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

fn koren_vytvorit(k: &Kontext, kam: &Path) -> Result<bool, Chyba> {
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
    println!(
        "{}",
        k.jazyk
            .vyber("Kořenové klíče vytvořeny.", "Root keys created.")
    );
    println!("  {KOREN}: {}", hlavni.verejny_klic().otisk());
    println!("  {KOREN_ZALOZNI}: {}", zalozni.verejny_klic().otisk());
    println!(
        "{}",
        k.jazyk.vyber(
            "Soukromé soubory (.lfkoren) uložte offline a otisky si ověřte jiným kanálem.",
            "Store the private files (.lfkoren) offline and check the fingerprints through another channel."
        )
    );
    Ok(true)
}

fn koren_otisk(k: &Kontext) -> Result<bool, Chyba> {
    for nazev in [KOREN, KOREN_ZALOZNI] {
        let cesta = k.slozka.soubor(nazev);
        if cesta.exists() {
            let klic = nacist_verejny(&cesta)?;
            println!("{nazev}: {}  (ID {})", klic.otisk(), klic.id());
        }
    }
    Ok(true)
}

fn klic_vytvorit(k: &Kontext, kam: &Path, nazev: &str) -> Result<bool, Chyba> {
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
    println!(
        "{}: {}",
        k.jazyk.vyber("Soukromý klíč", "Private key"),
        soukromy_cesta.display()
    );
    println!(
        "{}: {}",
        k.jazyk.vyber("Veřejný klíč", "Public key"),
        verejny_cesta.display()
    );
    println!(
        "ID {}  {}",
        klic.verejny_klic().id(),
        klic.verejny_klic().otisk()
    );
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn certifikovat(
    k: &Kontext,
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
    println!(
        "{}: {}",
        k.jazyk.vyber("Certifikát uložen", "Certificate saved"),
        cesta.display()
    );
    Ok(true)
}

fn odvolat(
    k: &Kontext,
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
    println!("{} {id}", k.jazyk.vyber("Odvolán klíč", "Revoked key"));
    Ok(true)
}

fn podepsat(k: &Kontext, soubor: &Path, klic_soubor: &Path) -> Result<bool, Chyba> {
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
    println!(
        "{}: {}",
        k.jazyk.vyber("Podpis uložen", "Signature saved"),
        cil.display()
    );
    Ok(true)
}

fn overit(
    k: &Kontext,
    soubor: &Path,
    podpis: Option<PathBuf>,
    certifikat: Option<PathBuf>,
    role: Vec<RoleArg>,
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
        role.into_iter().map(Role::from).collect()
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
            println!(
                "{}: {} (ID {}, {})",
                k.jazyk.vyber("Podpis platí", "Signature valid"),
                o.kdo,
                o.id_klice,
                o.otisk
            );
            if let Some(r) = o.role {
                println!("  {}: {}", k.jazyk.vyber("Role", "Role"), r.klic());
            }
            if let Some(d) = o
                .datum_podpisu
                .or_else(|| datum_podpisu(&o.duveryhodny_komentar))
            {
                println!(
                    "  {}: {d}",
                    k.jazyk.vyber("Den podpisu", "Day of signature")
                );
            }
            (true, "Podpis platí / Signature valid")
        }
        Err(e) => {
            eprintln!(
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
        eprintln!(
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

fn denik_overit(k: &Kontext) -> Result<bool, Chyba> {
    let koreny = k.slozka.koreny().unwrap_or_default();
    let zprava = k.denik.overit(&koreny)?;
    println!(
        "{}: {}, {}: {} ({}: {})",
        k.jazyk.vyber("Záznamů", "Records"),
        zprava.zaznamu,
        k.jazyk.vyber("podepsaných", "signed"),
        zprava.podepsanych,
        k.jazyk.vyber("kořenovým klíčem", "by a root key"),
        zprava.od_korene
    );
    for v in &zprava.varovani {
        println!("{}: {v}", k.jazyk.vyber("Upozornění", "Warning"));
    }
    for c in &zprava.chyby {
        eprintln!("{}: {c}", k.jazyk.vyber("CHYBA", "ERROR"));
    }
    if zprava.v_poradku() {
        println!(
            "{}",
            k.jazyk.vyber("Deník je v pořádku.", "The journal is fine.")
        );
    }
    Ok(zprava.v_poradku())
}
