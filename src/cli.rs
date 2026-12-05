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
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use logicflow_podpis::Role;

use crate::chyba::Chyba;
use crate::denik::Denik;
use crate::heslo::ZdrojHesla;
use crate::jazyk::Jazyk;
use crate::operace::{self, Kontext, NastaveniGithubu, Vystup};
use crate::slozka::Slozka;
use crate::trezor;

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
    /// Repozitář na GitHubu, kam se zapisuje složka `klice/` (`vlastnik/nazev`).
    ///
    /// [en] The repository on GitHub that the `klice/` folder is written to (`owner/name`).
    #[arg(long, global = true, default_value = "SJFidrmuc/LogicFlow")]
    github_repo: String,
    /// Větev repozitáře na GitHubu.
    ///
    /// [en] The branch of the repository on GitHub.
    #[arg(long, global = true, default_value = "main")]
    vetev: String,
    /// Soubor trezoru tokenů (výchozí v nastavení uživatele).
    ///
    /// [en] The token vault file (by default in the user's settings).
    #[arg(long, global = true)]
    trezor: Option<PathBuf>,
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
    /// Složka `klice/` na GitHubu.
    ///
    /// [en] The `klice/` folder on GitHub.
    #[command(subcommand)]
    Github(GithubPrikaz),
    /// Trezor tokenů.
    ///
    /// [en] The token vault.
    #[command(subcommand)]
    Trezor(TrezorPrikaz),
}

#[derive(Subcommand)]
enum GithubPrikaz {
    /// Porovná kořenové klíče ve `klice/` s těmi na GitHubu.
    ///
    /// [en] Compares the root keys in `klice/` with those on GitHub.
    Kontrola,
    /// Nahraje změněné soubory ze `klice/` na GitHub a s nimi otisk posledního záznamu deníku.
    ///
    /// [en] Uploads changed files from `klice/` to GitHub together with the digest of the
    /// journal's last record.
    Nahrat,
}

#[derive(Subcommand)]
enum TrezorPrikaz {
    /// Uloží token do trezoru (trezor se vytvoří, když chybí).
    ///
    /// [en] Stores a token in the vault (the vault is created if missing).
    UlozitToken {
        /// Název tokenu (pro GitHub `github`).
        ///
        /// [en] The token name (`github` for GitHub).
        #[arg(long, default_value = "github")]
        nazev: String,
    },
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
    Overit {
        /// Ověřit i proti otisku posledního záznamu uloženému na GitHubu (pozná uříznutí).
        ///
        /// [en] Also verify against the digest of the last record stored on GitHub (detects
        /// truncation).
        #[arg(long)]
        github: bool,
    },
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
            github: NastaveniGithubu {
                repo: cli.github_repo.clone(),
                vetev: cli.vetev.clone(),
                trezor: cli.trezor.clone().unwrap_or_else(trezor::vychozi_cesta),
            },
        };
        provest(&k, cli.prikaz)
    })();
    match vysledek {
        Ok((ok, vystup)) => {
            vypsat(&vystup);
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("{}: {}", jazyk.vyber("Chyba", "Error"), e.text(jazyk));
            ExitCode::from(1)
        }
    }
}

/// Vypíše výpis operace: běžné řádky na standardní, chyby na chybový výstup.
///
/// [en] Prints an operation's output: normal lines to standard output, errors to the error
/// output.
fn vypsat(v: &Vystup) {
    for r in &v.radky {
        if r.chyba {
            eprintln!("{}", r.text);
        } else {
            println!("{}", r.text);
        }
    }
}

fn provest(k: &Kontext, prikaz: Prikaz) -> Result<(bool, Vystup), Chyba> {
    let mut v = Vystup::default();
    let ok = match prikaz {
        Prikaz::Koren(KorenPrikaz::Vytvorit { kam }) => operace::koren_vytvorit(k, &mut v, &kam),
        Prikaz::Koren(KorenPrikaz::Otisk) => operace::koren_otisk(k, &mut v),
        Prikaz::Klic(KlicPrikaz::Vytvorit { kam, nazev }) => {
            operace::klic_vytvorit(k, &mut v, &kam, &nazev)
        }
        Prikaz::Certifikovat {
            koren,
            klic,
            role,
            jmeno,
            skola,
            email,
            od,
            do_,
        } => operace::certifikovat(
            k,
            &mut v,
            &koren,
            &klic,
            role.into(),
            jmeno,
            skola,
            email,
            od,
            do_,
        ),
        Prikaz::Odvolat {
            koren,
            id,
            duvod,
            neplatne_od,
        } => operace::odvolat(k, &mut v, &koren, &id, &duvod, neplatne_od),
        Prikaz::Podepsat { soubor, klic } => operace::podepsat(k, &mut v, &soubor, &klic),
        Prikaz::Overit {
            soubor,
            podpis,
            certifikat,
            role,
        } => operace::overit(
            k,
            &mut v,
            &soubor,
            podpis,
            certifikat,
            role.into_iter().map(Role::from).collect(),
        ),
        Prikaz::Denik(DenikPrikaz::Overit { github }) => {
            let ok = operace::denik_overit(k, &mut v)?;
            Ok(if github {
                operace::denik_overit_github(k, &mut v)? && ok
            } else {
                ok
            })
        }
        Prikaz::Github(GithubPrikaz::Kontrola) => operace::github_kontrola(k, &mut v),
        Prikaz::Github(GithubPrikaz::Nahrat) => operace::github_nahrat(k, &mut v),
        Prikaz::Trezor(TrezorPrikaz::UlozitToken { nazev }) => {
            operace::trezor_ulozit_token(k, &mut v, &nazev)
        }
    }?;
    Ok((ok, v))
}
