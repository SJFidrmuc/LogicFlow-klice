//! Čtení a zápis souborů v repozitáři na GitHubu přes REST API (složka `klice/`).
//!
//! Síť je za rozhraním [`Transport`], takže se logika zkouší bez internetu na falešném
//! repozitáři v paměti. Token se posílá jen v hlavičce `Authorization` a nikam se nevypisuje.
//!
//! [en] Reading and writing files in a repository on GitHub through the REST API (the
//! `klice/` folder).
//!
//! The network sits behind the [`Transport`] interface, so the logic is tested without the
//! internet on a fake in-memory repository. The token is sent only in the `Authorization`
//! header and is never printed.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::chyba::Chyba;

/// Jeden dotaz na API: metoda, adresa, token a případné tělo (JSON). Vrací stav HTTP a tělo.
///
/// [en] One API request: method, URL, token and an optional body (JSON). Returns the HTTP
/// status and the body.
pub trait Transport {
    /// Provede dotaz.
    ///
    /// [en] Performs the request.
    fn volat(
        &self,
        metoda: &str,
        url: &str,
        token: &str,
        telo: Option<&str>,
    ) -> Result<(u16, String), Chyba>;
}

/// Skutečná síť (knihovna `ureq`).
///
/// [en] The real network (the `ureq` library).
pub struct Sit;

impl Transport for Sit {
    /// Dotaz přes HTTPS; chybové stavy HTTP se vrací jako stav, ne jako chyba.
    ///
    /// [en] A request over HTTPS; HTTP error statuses are returned as a status, not as an
    /// error.
    fn volat(
        &self,
        metoda: &str,
        url: &str,
        token: &str,
        telo: Option<&str>,
    ) -> Result<(u16, String), Chyba> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let auth = format!("Bearer {token}");
        let sit = |e: ureq::Error| Chyba::Denik(format!("síť / network: {e}"));
        let mut odpoved = match (metoda, telo) {
            ("GET", _) => agent
                .get(url)
                .header("Authorization", &auth)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "logicflow-klice")
                .call()
                .map_err(sit)?,
            ("PUT", Some(t)) => agent
                .put(url)
                .header("Authorization", &auth)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "logicflow-klice")
                .header("Content-Type", "application/json")
                .send(t)
                .map_err(sit)?,
            _ => return Err(Chyba::Pouziti(format!("metoda / method {metoda}"))),
        };
        let stav = odpoved.status().as_u16();
        let telo = odpoved.body_mut().read_to_string().map_err(sit)?;
        Ok((stav, telo))
    }
}

/// Soubor v repozitáři: obsah a SHA bloku (potřebný pro přepsání).
///
/// [en] A file in the repository: its content and the blob SHA (needed for overwriting).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soubor {
    /// Obsah.
    ///
    /// [en] The content.
    pub obsah: Vec<u8>,
    /// SHA bloku Gitu.
    ///
    /// [en] The Git blob SHA.
    pub sha: String,
}

/// Repozitář na GitHubu a přístup k němu.
///
/// [en] A repository on GitHub and access to it.
pub struct Github {
    transport: Box<dyn Transport>,
    token: Zeroizing<String>,
    repo: String,
    vetev: String,
}

fn url_cesty(cesta: &str) -> String {
    cesta
        .split('/')
        .map(|c| c.replace(' ', "%20"))
        .collect::<Vec<_>>()
        .join("/")
}

impl Github {
    /// Přístup k repozitáři `repo` (`vlastnik/nazev`) a větvi `vetev`.
    ///
    /// [en] Access to the repository `repo` (`owner/name`) and the branch `vetev`.
    pub fn nove(transport: Box<dyn Transport>, token: &str, repo: &str, vetev: &str) -> Self {
        Self {
            transport,
            token: Zeroizing::new(token.to_string()),
            repo: repo.to_string(),
            vetev: vetev.to_string(),
        }
    }

    /// Název repozitáře (`vlastnik/nazev`).
    ///
    /// [en] The repository name (`owner/name`).
    pub fn repo(&self) -> &str {
        &self.repo
    }

    fn adresa(&self, cesta: &str) -> String {
        format!(
            "https://api.github.com/repos/{}/contents/{}",
            self.repo,
            url_cesty(cesta)
        )
    }

    fn chyba_api(stav: u16, telo: &str) -> Chyba {
        let zprava = serde_json::from_str::<Value>(telo)
            .ok()
            .and_then(|v| v["message"].as_str().map(String::from))
            .unwrap_or_default();
        Chyba::Denik(format!("GitHub (HTTP {stav}): {zprava}"))
    }

    /// Přečte soubor z větve; neexistující soubor je `None`.
    ///
    /// [en] Reads a file from the branch; a file that does not exist is `None`.
    pub fn cist(&self, cesta: &str) -> Result<Option<Soubor>, Chyba> {
        let url = format!("{}?ref={}", self.adresa(cesta), self.vetev);
        let (stav, telo) = self.transport.volat("GET", &url, &self.token, None)?;
        match stav {
            404 => Ok(None),
            200 => {
                let v: Value = serde_json::from_str(&telo).map_err(|_| {
                    Chyba::Denik("GitHub: neplatná odpověď / invalid response".into())
                })?;
                let text: String = v["content"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let obsah = STANDARD
                    .decode(text)
                    .map_err(|_| Chyba::Denik("GitHub: obsah souboru / file content".into()))?;
                Ok(Some(Soubor {
                    obsah,
                    sha: v["sha"].as_str().unwrap_or_default().to_string(),
                }))
            }
            _ => Err(Self::chyba_api(stav, &telo)),
        }
    }

    /// Zapíše soubor do větve (nový commit). `sha` je SHA přepisovaného souboru, `None` pro nový.
    ///
    /// [en] Writes a file to the branch (a new commit). `sha` is the SHA of the file being
    /// overwritten, `None` for a new one.
    pub fn psat(
        &self,
        cesta: &str,
        obsah: &[u8],
        zprava: &str,
        sha: Option<&str>,
    ) -> Result<(), Chyba> {
        let mut telo = json!({
            "message": zprava,
            "content": STANDARD.encode(obsah),
            "branch": self.vetev,
        });
        if let Some(s) = sha {
            telo["sha"] = s.into();
        }
        let (stav, odpoved) = self.transport.volat(
            "PUT",
            &self.adresa(cesta),
            &self.token,
            Some(&telo.to_string()),
        )?;
        if stav == 200 || stav == 201 {
            Ok(())
        } else {
            Err(Self::chyba_api(stav, &odpoved))
        }
    }
}

#[cfg(test)]
pub(crate) mod zkousky {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    /// Falešný repozitář v paměti: cesta → obsah.
    ///
    /// [en] A fake in-memory repository: path → content.
    #[derive(Clone, Default)]
    pub struct Falesny {
        pub soubory: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
        pub zapisu: Rc<RefCell<usize>>,
    }

    impl Transport for Falesny {
        fn volat(
            &self,
            metoda: &str,
            url: &str,
            _token: &str,
            telo: Option<&str>,
        ) -> Result<(u16, String), Chyba> {
            let cesta = url
                .split("/contents/")
                .nth(1)
                .unwrap()
                .split('?')
                .next()
                .unwrap()
                .to_string();
            let sha = |o: &[u8]| format!("sha{}", o.len());
            if metoda == "GET" {
                return Ok(match self.soubory.borrow().get(&cesta) {
                    Some(o) => (
                        200,
                        json!({"content": STANDARD.encode(o), "sha": sha(o)}).to_string(),
                    ),
                    None => (404, json!({"message": "Not Found"}).to_string()),
                });
            }
            let v: Value = serde_json::from_str(telo.unwrap()).unwrap();
            let novy = STANDARD.decode(v["content"].as_str().unwrap()).unwrap();
            let mut s = self.soubory.borrow_mut();
            match s.get(&cesta) {
                Some(stary) if v["sha"].as_str() != Some(&sha(stary)) => {
                    return Ok((409, json!({"message": "sha does not match"}).to_string()));
                }
                None if v.get("sha").is_some() => {
                    return Ok((422, json!({"message": "sha for new"}).to_string()));
                }
                _ => {}
            }
            s.insert(cesta, novy);
            *self.zapisu.borrow_mut() += 1;
            Ok((200, "{}".into()))
        }
    }

    #[test]
    fn cteni_a_zapis() {
        let f = Falesny::default();
        let g = Github::nove(Box::new(f.clone()), "t", "o/r", "main");
        assert_eq!(g.cist("klice/a.txt").unwrap(), None);
        g.psat("klice/a.txt", b"ahoj", "nový", None).unwrap();
        let s = g.cist("klice/a.txt").unwrap().unwrap();
        assert_eq!(s.obsah, b"ahoj");
        g.psat("klice/a.txt", b"nazdar", "změna", Some(&s.sha))
            .unwrap();
        assert_eq!(g.cist("klice/a.txt").unwrap().unwrap().obsah, b"nazdar");
        assert!(g.psat("klice/a.txt", b"x", "bez sha", None).is_err());
    }
}
