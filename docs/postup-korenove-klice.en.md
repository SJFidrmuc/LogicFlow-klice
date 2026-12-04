# Procedure for creating the LogicFlow root keys

**Status:** approved procedure (29 November 2026). The keys will be created with LogicFlow Keys 0.1 or later (released with LogicFlow 0.5). Nothing is done according to this procedure before then.
Czech (authoritative): [postup-korenove-klice.md](postup-korenove-klice.md)

This document is public for transparency: anyone can read how the keys trusted by LogicFlow were created and how they are handled. **The procedure is public, the secrets are not.** Private keys, passwords and exact storage locations are never published.

## 1. Keys

| Key | Purpose | Private part | Public part |
| --- | --- | --- | --- |
| **Root key** | signs only certificates of other keys and the revocation list | offline, USB drive A, encrypted with password 1 | `klice/koren.pub` in the LogicFlow repository, built into the program |
| **Backup root key** | replaces the root key if it is lost or compromised | offline, USB drive B, encrypted with password 2 | `klice/koren-zalozni.pub`, built into the program |
| **Release key** | signs `latest.json`, `SHA256SUMS` and libraries at release | GitHub Secrets of the LogicFlow repository | certificate `klice/vydani.lfcert` |
| **Circuit library key** | signs approved circuits | GitHub Secrets of the LogicFlow-obvody repository | certificate `klice/knihovna-obvodu.lfcert` |

Signatures are Ed25519 in the [Minisign](https://jedisct1.github.io/minisign/) format; private keys are protected by a password via scrypt.

## 2. Principles

1. The root and backup root keys are **never on a computer connected to the internet**; they are created and used offline only.
2. Private keys and passwords are **never** in a repository, the cloud, e-mail, messages, AI tools or permanently attached backups.
3. The root and backup root keys have **different passwords** and are kept in **two different places**.
4. The LogicFlow Keys program used must be **verified**: a valid GitHub attestation, or built from source.
5. The root key is loaded only for the time of signing and then wiped from memory; the password is never stored.
6. Every use of the root key is logged by the program (without passwords); the key creation is published as a record (section 6).

## 3. Preparation

- [ ] **Offline computer:** own computer with cable and Wi-Fi disconnected, preferably booted from a live Linux USB; or a **Raspberry Pi with a new SD card** that is never connected to a network.
- [ ] **Two USB drives** A and B, preferably different brands, new or securely wiped.
- [ ] **LogicFlow Keys** from the GitHub release for the offline computer's platform, verified (step 1).
- [ ] **Two passphrases** of at least 6 randomly chosen words each (e.g. dice and a word list), used nowhere else.
- [ ] A printer connected by cable (or copy by hand) and two envelopes.
- [ ] This checklist and an empty record (section 6), printed.

## 4. Procedure

**A. Verifying the program (online, on another computer)**
1. Download LogicFlow Keys from the [releases](https://github.com/SJFidrmuc/LogicFlow-klice/releases) and verify the attestation: `gh attestation verify <package> --repo SJFidrmuc/LogicFlow-klice`. Write the version and commit into the record.
2. Move the package to the offline computer (USB drive A, nothing else on it).

**B. Creating the keys (offline)**
3. Make sure the computer has no network.
4. Run LogicFlow Keys → **Root and release → Create root…**
5. Enter password 1 for the **root key** (twice), location USB drive A.
6. Enter password 2 for the **backup root key** (twice), location USB drive B.
7. Write down the **fingerprints** (`LF-XXXX-XXXX-XXXX-XXXX-XXXX`) shown by the program.

**C. Paper backup (offline)**
8. Print the (password-encrypted) private part of each key as text and a QR code, each in a separate envelope marked only "A" / "B" and the date.
9. Write the passwords on separate sheets, **never in the same envelope as the key**.

**D. Test (offline)**
10. Sign a test file with the root key and with the backup root key.
11. Verify both in the program and independently: `minisign -V -m zkouska.txt -p koren.pub` (and with `koren-zalozni.pub`).
12. Delete the test file and signatures.

**E. Storage**
13. Disconnect the drives. Keep **drive A and envelope A** in one place and **drive B and envelope B** in another, separate place (another building); passwords separately from the keys.
14. No copy of the private keys may remain on the offline computer.

**F. Publishing the public parts (online)**
15. Copy **only** `koren.pub` and `koren-zalozni.pub` from drive A.
16. Pull request to the LogicFlow repository: files into `klice/`, fingerprints into `klice/README.md`; LogicFlow builds them in.
17. Publish the fingerprints in the LogicFlow help, in the creation record (section 6) and **on the website www.logicflow-sim.cz** on the signature verification page (pull request to [LogicFlow-web](https://github.com/SJFidrmuc/LogicFlow-web)). The website is an independent source: whoever forged the repository or the program would have to forge the website too.

**G. Release key and circuit library key**
18. In LogicFlow Keys (**Certify new key…**) create the release key and certify it with the root key (drive A, password 1, offline).
19. Certificate `vydani.lfcert` goes to `klice/` (pull request); the private part and its password are entered **by hand** into the GitHub Secrets of the LogicFlow repository.
20. Likewise the **circuit library key**: certificate into `klice/`, private part into the GitHub Secrets of LogicFlow-obvody.
21. Delete the private parts of these two keys from the computer after entering them into GitHub Secrets; if leaked they are simply revoked and replaced.

## 5. Regular care

- **Once a year:** check that drives A and B are readable and the passwords work (test signature offline).
- **About every 5 years:** move the keys to new USB drives.
- Before every use of the root key: verify the program and work offline.

## 6. Creation record (published)

After the keys are created, a record with public data only is added to `docs/zaznamy/`: date, who, program version and commit with verified attestation, type of offline computer, fingerprints of both root keys, test performed, storage described generally (two separate drives and paper backups in two places, passwords separate; places not disclosed), and the pull request with the public parts. Certification of the release and circuit library keys and every revocation are published the same way.

## 7. When something goes wrong

| Situation | Action |
| --- | --- |
| **Root key lost** or password 1 forgotten | The backup root key (built into LogicFlow) takes over; create a new pair with this procedure and replace it in the next LogicFlow version. |
| **Root key compromised** | Revoke it with the backup root key, re-certify the release and circuit library keys, publish a record; replace the pair in the next LogicFlow version. |
| **Release or circuit library key leaked** | Revoke it with the root key with `neplatne_od` = the earliest possible day of the leak (signatures before it stay valid, later ones do not), create and certify a new one, replace the GitHub Secrets; LogicFlow does not need to change. |
| **USB drive damaged** | Restore the key from the paper backup onto a new drive (offline) and check the fingerprint with a test. |

## 8. How anyone can verify it

- The root key fingerprint in LogicFlow's **About** window must match the one on **www.logicflow-sim.cz** (signature verification page), in `klice/README.md` in the LogicFlow repository and in the creation record.
- Signed release files can be verified without LogicFlow with Minisign; program packages with `gh attestation verify`.
- LogicFlow built with a different root key shows "Unofficial build".
