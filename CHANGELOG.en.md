# Changelog – LogicFlow Keys

All notable changes to the program. Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow [Semantic Versioning](https://semver.org/). Czech: [CHANGELOG.md](CHANGELOG.md).

## [Unreleased]

### Changed
- The key fingerprint has 100 bits (`LF-XXXX-XXXX-XXXX-XXXX-XXXX`) instead of 40 so that it cannot be forged by brute force; the root key procedure and the structure description are updated. A key revocation applies from the date `neplatne_od` (signatures before it stay valid); after a leak it is set to the earliest possible day of the leak.

### Added
- Connection to GitHub (step K3): commands `github kontrola` (the root keys match `klice/` on GitHub), `github nahrat` (uploads changed files from `klice/`, never overwrites a root key that differs on GitHub) and `trezor ulozit-token`; a GitHub workspace in the window.
- A token vault encrypted with a password (scrypt + ChaCha20-Poly1305, `*.lftrezor` kept out of the repository). The token is never printed and is wiped from memory after use.
- The digest of the journal's last record is stored on GitHub (`klice/denik-otisk.json`); `denik overit --github` detects truncation of the journal's end.
- The **Vydání** (release) workflow: packages for all platforms including Raspberry Pi, **GitHub attestations** for every package and for `SHA256SUMS` (verify with `gh attestation verify`).
- Graphical interface (step K2) in the LogicFlow look (`logicflow-vzhled`, egui): the Root and release, Revocation and Journal workspaces, dark / light / system theme, Czech and English. Operations run in a thread, passwords go into masked fields and are wiped after use. Without arguments the window opens, with arguments the command line runs; both use shared operations (`src/operace.rs`).
- Program skeleton and the command line (step K1): commands `koren vytvorit`, `koren otisk`, `klic vytvorit`, `certifikovat`, `odvolat`, `podepsat`, `overit`, `denik overit`; work with the `klice/` folder of a LogicFlow clone; signing and trust sit behind the `Podepisovac` and `ZdrojDuvery` interfaces (preparation for other key kinds); private root keys are never stored in the repository.
- A signed operations journal in the PREMIS 3.0 format (XML, UUID v7): one records file and one signatures file per year, every record with a SHA-256 digest and a link to the previous record, checked with the `denik overit` command (`docs/denik.en.md`).
- CI as in LogicFlow: formatting, clippy, the cs/en comment check, tests on 5 platforms and on Raspberry Pi (debian:trixie).
- Repository skeleton: README, MIT license, program structure (`docs/struktura.md`), protection against committing private keys and tokens (`.gitignore`, the `scripts/kontrola.py` check in CI).
- Public procedure for creating the root keys (`docs/postup-korenove-klice.en.md`, Czech `.md`): keys, principles, checklist, creation record, handling loss and compromise, how anyone can verify the fingerprint (also on the website).

## Roadmap

Approximate – follows LogicFlow versions. The detailed plan is kept by the project author.

### 0.1 (with LogicFlow 0.5)
- Remaining: the Requests and Certificates workspaces (0.2), file picking through a dialog.
- **Builds as in LogicFlow:** CI with tests on 6 platforms (including Raspberry Pi), releases with packages for all platforms and GitHub attestations, continuous builds from `main`.
- **Root and release:** creating the root and backup keys (offline, encrypted with a password), checking against `klice/koren.pub` on GitHub, certificates of the release key and the circuit library key, manual signing and verification of a file.
- **Revocation:** list of revoked keys signed by the root key, written to GitHub.
- Tokens encrypted with a password (vault), writing to GitHub, the digest of the last journal record stored off the computer.

### 0.2 (with LogicFlow 0.6)
- **Teacher requests** from the Google spreadsheet (Apps Script in `apps-script/`), checking a request and the **Issue certificate** window (signing, upload to GitHub, spreadsheet update, e-mail to the teacher).
- **Certificates:** valid, expiring soon and revoked ones, renewal.
