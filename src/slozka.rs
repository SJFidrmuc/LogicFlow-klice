//! Složka `klice/` repozitáře LogicFlow: veřejné kořenové klíče, certifikáty a seznam
//! odvolaných klíčů. Zápis je bezpečný (nový soubor se zapíše vedle a přejmenuje).
//!
//! [en] The `klice/` folder of the LogicFlow repository: the public root keys, certificates
//! and the revocation list. Writing is safe (a new file is written beside and renamed).

use std::path::{Path, PathBuf};

use logicflow_podpis::{Certifikat, Odvolane, Role, VerejnyKlic};

use crate::chyba::Chyba;

/// Název souboru hlavního kořenového klíče.
///
/// [en] The file name of the main root key.
pub const KOREN: &str = "koren.pub";
/// Název souboru záložního kořenového klíče.
///
/// [en] The file name of the backup root key.
pub const KOREN_ZALOZNI: &str = "koren-zalozni.pub";
/// Název souboru seznamu odvolaných klíčů.
///
/// [en] The file name of the revocation list.
pub const ODVOLANE: &str = "odvolane.json";

/// Složka `klice/` v klonu repozitáře LogicFlow.
///
/// [en] The `klice/` folder in a clone of the LogicFlow repository.
#[derive(Clone, Debug)]
pub struct Slozka {
    cesta: PathBuf,
}

impl Slozka {
    /// Složka `klice/` v repozitáři `repo`.
    ///
    /// [en] The `klice/` folder in the repository `repo`.
    pub fn v_repozitari(repo: &Path) -> Self {
        Self {
            cesta: repo.join("klice"),
        }
    }

    /// Cesta ke složce.
    ///
    /// [en] The path to the folder.
    pub fn cesta(&self) -> &Path {
        &self.cesta
    }

    /// Cesta k souboru ve složce.
    ///
    /// [en] The path to a file in the folder.
    pub fn soubor(&self, nazev: &str) -> PathBuf {
        self.cesta.join(nazev)
    }

    /// Relativní cesta certifikátu podle role (`vydani.lfcert`, `knihovna-obvodu.lfcert`,
    /// `ucitele/<ID>.lfcert`).
    ///
    /// [en] The relative path of a certificate by role (`vydani.lfcert`,
    /// `knihovna-obvodu.lfcert`, `ucitele/<ID>.lfcert`).
    pub fn cesta_certifikatu(role: Role, id: &str) -> String {
        match role {
            Role::Vydani => "vydani.lfcert".into(),
            Role::KnihovnaObvodu => "knihovna-obvodu.lfcert".into(),
            Role::Ucitel => format!("ucitele/{id}.lfcert"),
        }
    }

    /// Načte kořenové klíče (hlavní a záložní, které existují). Bez nich je to chyba.
    ///
    /// [en] Reads the root keys (main and backup, those that exist). None is an error.
    pub fn koreny(&self) -> Result<Vec<VerejnyKlic>, Chyba> {
        let mut koreny = Vec::new();
        for nazev in [KOREN, KOREN_ZALOZNI] {
            let cesta = self.soubor(nazev);
            if cesta.exists() {
                let text =
                    std::fs::read_to_string(&cesta).map_err(|e| Chyba::soubor(&cesta, &e))?;
                koreny.push(VerejnyKlic::z_textu(&text)?);
            }
        }
        if koreny.is_empty() {
            return Err(Chyba::Pouziti(format!(
                "Ve složce {} není {KOREN}. Kořenový klíč vytvoří příkaz `koren vytvorit`. / \
                 There is no {KOREN} in {}. The `koren vytvorit` command creates a root key.",
                self.cesta.display(),
                self.cesta.display()
            )));
        }
        Ok(koreny)
    }

    /// Načte a ověří seznam odvolaných klíčů; bez souboru je prázdný.
    ///
    /// [en] Reads and verifies the revocation list; without the file it is empty.
    pub fn odvolane(&self, koreny: &[VerejnyKlic]) -> Result<Odvolane, Chyba> {
        let cesta = self.soubor(ODVOLANE);
        if !cesta.exists() {
            return Ok(Odvolane::prazdne());
        }
        let text = std::fs::read_to_string(&cesta).map_err(|e| Chyba::soubor(&cesta, &e))?;
        Ok(Odvolane::z_json(&text, koreny)?)
    }

    /// Načte certifikát ze souboru (jen tvar, ověření dělá volající).
    ///
    /// [en] Reads a certificate from a file (only the shape; the caller verifies it).
    pub fn certifikat(cesta: &Path) -> Result<Certifikat, Chyba> {
        let text = std::fs::read_to_string(cesta).map_err(|e| Chyba::soubor(cesta, &e))?;
        Ok(Certifikat::z_json(&text)?)
    }

    /// Zapíše soubor do složky (vytvoří i podsložky) bezpečně: nejdřív vedle, pak přejmenuje.
    ///
    /// [en] Writes a file into the folder (also creating subfolders) safely: first beside,
    /// then renamed.
    pub fn zapsat(&self, relativni: &str, text: &str) -> Result<PathBuf, Chyba> {
        let cil = self.cesta.join(relativni);
        zapsat_bezpecne(&cil, text.as_bytes())?;
        Ok(cil)
    }
}

/// Zapíše soubor bezpečně (dočasný soubor, `fsync`, přejmenování); vytvoří chybějící složky.
///
/// [en] Writes a file safely (a temporary file, `fsync`, rename); creates missing folders.
pub fn zapsat_bezpecne(cil: &Path, obsah: &[u8]) -> Result<(), Chyba> {
    use std::io::Write;
    if let Some(rodic) = cil.parent() {
        std::fs::create_dir_all(rodic).map_err(|e| Chyba::soubor(rodic, &e))?;
    }
    let mut docasny = cil.as_os_str().to_owned();
    docasny.push(".tmp");
    let docasny = PathBuf::from(docasny);
    let mut soubor = std::fs::File::create(&docasny).map_err(|e| Chyba::soubor(&docasny, &e))?;
    soubor
        .write_all(obsah)
        .and_then(|()| soubor.sync_all())
        .map_err(|e| Chyba::soubor(&docasny, &e))?;
    drop(soubor);
    std::fs::rename(&docasny, cil).map_err(|e| Chyba::soubor(cil, &e))
}
