//! Zkouška celého postupu přes příkazovou řádku: kořen, klíč, certifikát, podpis, ověření,
//! odvolání a kontrola deníku. Hesla jdou z proměnných prostředí (scrypt je pomalý, proto
//! jediný velký test).
//!
//! [en] A test of the whole procedure through the command line: root, key, certificate,
//! signature, verification, revocation and the journal check. Passwords come from
//! environment variables (scrypt is slow, hence a single large test).

use std::path::Path;
use std::process::{Command, Output};

fn spustit(repo: &Path, denik: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_logicflow-klice"))
        .args(["--jazyk", "cs", "--heslo-z-prostredi", "LFK_HESLO"])
        .arg("--repo")
        .arg(repo)
        .arg("--denik")
        .arg(denik)
        .args(args)
        .env("LFK_HESLO", "hlavni-heslo-1")
        .env("LFK_HESLO_ZALOZNI", "zalozni-heslo-2")
        .output()
        .unwrap()
}

fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn cely_postup() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("repo");
    let offline = d.path().join("offline");
    let kl = d.path().join("klic");
    let denik = d.path().join("denik");
    for c in [&repo, &offline, &kl] {
        std::fs::create_dir_all(c).unwrap();
    }
    let (repo_s, off, kl_s) = (
        repo.to_str().unwrap(),
        offline.to_str().unwrap(),
        kl.to_str().unwrap(),
    );

    // Kořen uvnitř repozitáře se odmítne.
    // [en] A root inside the repository is refused.
    let o = spustit(&repo, &denik, &["koren", "vytvorit", "--kam", repo_s]);
    assert!(!o.status.success());

    ok(&spustit(
        &repo,
        &denik,
        &["koren", "vytvorit", "--kam", off],
    ));
    assert!(repo.join("klice/koren.pub").exists());
    assert!(offline.join("koren.lfkoren").exists());
    assert!(offline.join("koren-zalozni.lfkoren").exists());
    ok(&spustit(&repo, &denik, &["koren", "otisk"]));

    ok(&spustit(
        &repo,
        &denik,
        &["klic", "vytvorit", "--kam", kl_s, "--nazev", "vydani"],
    ));
    let koren = offline.join("koren.lfkoren");
    let koren_s = koren.to_str().unwrap();
    let pub_s = kl.join("vydani.pub");
    ok(&spustit(
        &repo,
        &denik,
        &[
            "certifikovat",
            "--koren",
            koren_s,
            "--klic",
            pub_s.to_str().unwrap(),
            "--role",
            "vydani",
            "--jmeno",
            "LogicFlow vydání",
        ],
    ));
    let cert = repo.join("klice/vydani.lfcert");
    assert!(cert.exists());

    // Podpis a ověření přes certifikát.
    // [en] Signing and verification through a certificate.
    let soubor = d.path().join("latest.json");
    std::fs::write(&soubor, b"{\"verze\":\"0.5\"}").unwrap();
    let klic = kl.join("vydani.lfklic");
    ok(&spustit(
        &repo,
        &denik,
        &[
            "podepsat",
            soubor.to_str().unwrap(),
            "--klic",
            klic.to_str().unwrap(),
        ],
    ));
    let vystup = ok(&spustit(
        &repo,
        &denik,
        &[
            "overit",
            soubor.to_str().unwrap(),
            "--certifikat",
            cert.to_str().unwrap(),
            "--role",
            "vydani",
        ],
    ));
    assert!(vystup.contains("Podpis platí"), "{vystup}");

    // Změněný soubor neprojde.
    // [en] A changed file does not pass.
    std::fs::write(&soubor, b"{\"verze\":\"9.9\"}").unwrap();
    let o = spustit(
        &repo,
        &denik,
        &[
            "overit",
            soubor.to_str().unwrap(),
            "--certifikat",
            cert.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success());

    // Po odvolání klíče podpis neplatí ani na původním souboru.
    // [en] After the key is revoked, the signature is invalid even on the original file.
    std::fs::write(&soubor, b"{\"verze\":\"0.5\"}").unwrap();
    let id = std::fs::read_to_string(&cert).unwrap();
    let id = id
        .split("\"id\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    ok(&spustit(
        &repo,
        &denik,
        &[
            "odvolat", "--koren", koren_s, "--id", &id, "--duvod", "zkouška",
        ],
    ));
    let o = spustit(
        &repo,
        &denik,
        &[
            "overit",
            soubor.to_str().unwrap(),
            "--certifikat",
            cert.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success());

    // Deník je celý v pořádku a obsahuje podpisy.
    // [en] The journal is fine as a whole and contains signatures.
    let vystup = ok(&spustit(&repo, &denik, &["denik", "overit"]));
    assert!(vystup.contains("Deník je v pořádku"), "{vystup}");
}
