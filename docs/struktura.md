# Struktura programu LogicFlow Klíče

Podle návrhu z 29. 11. 2026 (dokument projektu „Podepisování v LogicFlow“, oddíl 12). Návrh vzhledu: https://claude.ai/artifact/SR3gbfGJK7MWiGUt4LY5rE

## Kde co je

| Část | Repozitář | Používá |
| --- | --- | --- |
| `logicflow-podpis` – formáty certifikátu `.lfcert`, žádosti a `odvolane.json`, kanonický JSON pro podpis v `.lflib`, ověření (`minisign-verify`), otisk klíče `LF-XXXX-XXXX-XXXX-XXXX-XXXX` (100 bitů); podepisování (`minisign`) jen za volbou `podepisovani` | [LogicFlow](https://github.com/SJFidrmuc/LogicFlow) | LogicFlow (ověřování, i ve WebAssembly), edice Škola (podepisování učitelů), tento program |
| `logicflow-vzhled` – motivy a palety (z `theme.rs` LogicFlow), písma, společné prvky rozhraní | [LogicFlow](https://github.com/SJFidrmuc/LogicFlow) | LogicFlow, tento program |
| program `logicflow-klice` – grafické rozhraní egui + příkazová řádka | **tento repozitář** | jen autor |
| Apps Script pro žádosti učitelů | **tento repozitář**, složka `apps-script/` | Google tabulka „LogicFlow PKI – žádosti a certifikáty“ |

Sdílené knihovny se berou z repozitáře LogicFlow přes git s **pevnou verzí** (tag nebo commit) v `Cargo.toml`. Změna formátu proto znamená dva kroky: PR v LogicFlow (`logicflow-podpis` + testy), pak posun verze tady.

## Moduly programu

Program vzniká ve třech krocích (rozhodnuto 5. 12. 2026): **K1** kostra a příkazová řádka (hotovo v tomto repozitáři, pracuje jen s místní složkou `klice/`), **K2** grafické rozhraní (hotovo: `gui.rs`, společné operace v `operace.rs`), **K3** GitHub, trezor s tokeny a otisk posledního záznamu deníku uložený na GitHubu (hotovo, včetně workflow Vydání s atestací).

| Modul | Krok | Co dělá |
| --- | --- | --- |
| `podepisovac.rs` | K1 | rozhraní `Podepisovac` (veřejný klíč, podpis dat) a jeho dnešní podoba `SouborovyKlic` (soubor Minisign chráněný heslem, po použití vymazaný z paměti); později karta nebo úložiště systému |
| `duvera.rs` | K1 | rozhraní `ZdrojDuvery` (komu se věří) a `VlastniDuvera` (kořeny + seznam odvolaných); později řetěz certifikátů X.509 |
| `slozka.rs` | K1 | složka `klice/` (`koren.pub`, `koren-zalozni.pub`, certifikáty, `odvolane.json`), bezpečný zápis (dočasný soubor + přejmenování) |
| `vydani.rs` | K1 | vydání certifikátu a seznamu odvolaných klíčů přes `Podepisovac`; výsledek se hned ověří knihovnou `logicflow-podpis` |
| `denik.rs` | K1 | podepsaný deník PREMIS 3.0, viz [denik.md](denik.md) |
| `heslo.rs`, `jazyk.rs`, `cas.rs`, `chyba.rs` | K1 | heslo (dotaz, proměnná prostředí), jazyk cs / en, čas, chyby |
| `cli.rs` | K1 | příkazy `koren vytvorit`, `koren otisk`, `klic vytvorit`, `certifikovat`, `odvolat`, `podepsat`, `overit`, `denik overit` |
| `operace.rs` | K1/K2 | operace společné pro příkazovou řádku i okno; výpis se sbírá do `Vystup` |
| `gui.rs` | K2 | okno ve vzhledu LogicFlow (`logicflow-vzhled`): plochy Kořen a vydání, Odvolání, Deník; operace běží ve vlákně |
| `trezor.rs` | K3 | tokeny (GitHub, později Apps Script) zašifrované heslem (scrypt + ChaCha20-Poly1305) v souboru `*.lftrezor` |
| `github.rs` | K3 | čtení a zápis souborů `klice/` v repozitáři LogicFlow přes GitHub API (síť za rozhraním `Transport`, zkoušky na falešném repozitáři) |
| `tabulka.rs` | 0.6 | klient Apps Scriptu: ověřené žádosti, změna stavu, e-mail učiteli |

## Vzhled

- Stejný jako LogicFlow: tmavý / světlý motiv, písmo Ubuntu Light a Hack, horní lišta s logem „LogicFlow Klíče“, nabídkami a přepínačem pracovních ploch, oblasti se záhlavím, stavový řádek, přepínač CS / EN.
- V horní liště indikátory **Tabulka ●**, **GitHub ●** a stav kořenového klíče („Kořen nenačten“ / „Kořen načten“ jen během podpisu).
- Pracovní plochy **Žádosti · Certifikáty · Odvolání · Kořen a vydání · Deník**, okno **Vydat certifikát**.

## Sestavení

Stejné jako v LogicFlow (rozhodnuto 29. 11. 2026): workflow **CI** na každé větvi (formát, clippy, kontrola komentářů cs/en, testy na 6 platformách – Windows x64 a ARM64, macOS ARM64 a x64, Linux x64, Raspberry Pi), workflow **Vydání** s tagem `vX.Y.Z` (kontrola verze proti CHANGELOG, balíčky pro všechny platformy, **atestace GitHubu** `actions/attest-build-provenance`, poznámky z CHANGELOG) a **průběžné sestavení** z `main`. Atestace je tu zvlášť důležitá: program pracuje s kořenovým klíčem, takže se před použitím ověřuje, že balíček vznikl v CI z tohoto repozitáře. Kontrola tajemství (`scripts/kontrola.py`) zůstává.

Postup vytvoření kořenových klíčů: [postup-korenove-klice.md](postup-korenove-klice.md).

## Pořadí práce

- **LogicFlow 0.5 (P1):** v repozitáři LogicFlow přesun motivů do `logicflow-vzhled` a knihovna `logicflow-podpis`; tady kostra programu, připojení ke GitHubu, Kořen a vydání, Odvolání, Deník, příkazová řádka; pak v LogicFlow workflow Vydání, ověřování a značka „✓ LogicFlow“.
- **LogicFlow 0.6 (P2):** tady Apps Script, Žádosti, Certifikáty, okno Vydat certifikát; v LogicFlow (edice Škola) žádost o certifikát a podepisování.

---

**[en]** Structure of LogicFlow Keys: the shared libraries `logicflow-podpis` (signature formats and verification) and `logicflow-vzhled` (look and feel) live in the LogicFlow repository and are pinned here as git dependencies; this repository holds the `logicflow-klice` program (egui GUI + command line) and the Apps Script for teacher requests. Built in three steps: K1 skeleton and command line (modules podepisovac, duvera, slozka, vydani, denik, heslo, cli; works only with the local `klice/` folder), K2 graphical interface, K3 GitHub, the token vault and the digest of the last journal record stored on GitHub. Signing and trust sit behind the `Podepisovac` and `ZdrojDuvery` interfaces so that other key kinds (card, system store, X.509) can be added later.
