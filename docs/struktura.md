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

| Modul | Co dělá |
| --- | --- |
| `app.rs` | okno, nabídky Soubor · Žádosti · Certifikáty · Kořen · Nápověda, pracovní plochy |
| `koren.rs` | načtení kořenového klíče ze souboru na USB jen na dobu podpisu, pak vymazání z paměti (`zeroize`); heslo se nikdy neukládá |
| `trezor.rs` | token GitHubu a tajný token Apps Scriptu, zašifrované heslem v souboru nastavení programu |
| `tabulka.rs` | klient Apps Scriptu: ověřené žádosti, změna stavu, e-mail učiteli, zápis do deníku |
| `github.rs` | čtení `klice/` v repozitáři LogicFlow a zápis certifikátů a `odvolane.json` přes GitHub API |
| `vydani.rs` | vydání certifikátu po krocích: podepsat → nahrát na GitHub → zapsat do tabulky → e-mail; po selhání kroku jde postup dokončit z Deníku |
| `denik.rs` | záznam operací lokálně i do tabulky, bez hesel a tokenů |
| `cli.rs` | příkazová řádka nad stejnými funkcemi (`overit`, `podepsat`, `certifikovat`, `odvolat`, `koren vytvorit`) |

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

**[en]** Structure of LogicFlow Keys: the shared libraries `logicflow-podpis` (signature formats and verification) and `logicflow-vzhled` (look and feel) live in the LogicFlow repository and are pinned here as git dependencies; this repository holds the `logicflow-klice` program (egui GUI + command line) and the Apps Script for teacher requests. Modules: app, koren (root key loaded only for signing, then zeroized), trezor (encrypted tokens), tabulka (Apps Script client), github (writes to `klice/`), vydani (issuing a certificate step by step), denik (log), cli.
