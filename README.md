# LogicFlow Klíče

Program pro správu klíčů a certifikátů simulátoru **[LogicFlow](https://github.com/SJFidrmuc/LogicFlow)**. Používá ho jen autor projektu: s ním se podepisuje to, co LogicFlow stahuje z GitHubu, a vydávají se certifikáty učitelům. Uživatelé LogicFlow ho nepotřebují. Ověřování podpisů je přímo v LogicFlow.

> **Stav:** v přípravě. Hotová je kostra s příkazovou řádkou (krok K1) a grafickým rozhraním (krok K2, 5. 12. 2026): kořenové klíče, certifikáty, odvolání, podpis a ověření souboru a podepsaný deník. Připojení ke GitHubu a trezor tokenů (krok K3) jsou hotové. Program bude hotový s verzí LogicFlow **0.5** (podpisy toho, co je z GitHubu), žádosti a certifikáty učitelů přibudou s verzí **0.6**. Plán je v [CHANGELOG.md](CHANGELOG.md).

## K čemu podpisy slouží

- **Aktualizace a knihovny z GitHubu (LogicFlow 0.5):** informace o nové verzi, kontrolní součty balíčků a knihovny prvků jsou podepsané. LogicFlow podpis ověří a ověřené knihovny označí „✓ LogicFlow“. Program sestavený s jiným kořenovým klíčem upozorní, že je neoficiální.
- **Podpisy učitelů (LogicFlow 0.6, edice Škola):** učitel si v LogicFlow vytvoří klíč a pošle žádost o certifikát. Autor ji v tomto programu vyřídí. Podepsané knihovny a zadání úloh pak žák pozná podle značky „✓ jméno učitele, škola“.

Podpis říká, **od koho** soubor je a že ho **nikdo nezměnil**. Obsah nešifruje a nebrání kopírování.

## Jak to funguje

```
Kořenový klíč LogicFlow   (offline, na USB disku autora; veřejná část zabudovaná v LogicFlow)
 ├─ klíč vydání (CI)          → latest.json, SHA256SUMS, knihovny na GitHubu
 ├─ klíč knihovny obvodů      → schválené obvody v LogicFlow-obvody
 └─ klíče učitelů             → školní knihovny a zadání úloh
```

- Podpisy **Ed25519 ve formátu [Minisign](https://jedisct1.github.io/minisign/)**. Podpis balíčku ověří kdokoli i bez LogicFlow příkazem `minisign -V`.
- Veřejné části (certifikáty, seznam odvolaných klíčů) jsou ve složce [`klice/`](https://github.com/SJFidrmuc/LogicFlow/tree/main/klice) hlavního repozitáře LogicFlow (vznikne s verzí 0.5).
- Žádosti učitelů přicházejí přes **Google Apps Script a tabulku** na účtu autora (zdrojový kód skriptu bude ve složce [`apps-script/`](apps-script/)).

## Příkazová řádka (krok K1)

```
logicflow-klice --repo <klon LogicFlow> koren vytvorit --kam <offline složka>
logicflow-klice klic vytvorit --kam <složka> --nazev vydani
logicflow-klice certifikovat --koren koren.lfkoren --klic vydani.pub --role vydani --jmeno "LogicFlow vydání"
logicflow-klice odvolat --koren koren.lfkoren --id <ID> --duvod "…"
logicflow-klice podepsat soubor --klic vydani.lfklic
logicflow-klice overit soubor --certifikat klice/vydani.lfcert
logicflow-klice denik overit [--github]
logicflow-klice trezor ulozit-token            # token GitHubu do trezoru zašifrovaného heslem
logicflow-klice github kontrola                # kořenové klíče proti GitHubu
logicflow-klice github nahrat                  # nahraje klice/ a otisk deníku na GitHub
```

Soubory se zapisují do složky `klice/` zadaného klonu repozitáře LogicFlow (na GitHub se nahrává až příkazem `github nahrat`). Hesla se zadávají v terminálu, ve skriptech přes `--heslo-z-prostredi NAZEV`. Každá operace se zapíše do [podepsaného deníku](docs/denik.md).

Spuštěný bez argumentů otevře **okno** ve vzhledu LogicFlow (plochy Kořen a vydání, Odvolání, Deník). Cesty k souborům se zatím zadávají textem, dialog výběru souborů přibude později.

## Co program bude umět

Grafické rozhraní ve stejném vzhledu jako LogicFlow (motivy, rozvržení, stavový řádek). Pracovní plochy:

| Pracovní plocha | Verze LogicFlow | Co v ní je |
| --- | --- | --- |
| Kořen a vydání | 0.5 | kořenový a záložní klíč, kontrola shody s GitHubem, certifikát klíče vydání, ruční podpis a ověření souboru |
| Odvolání | 0.5 | seznam odvolaných klíčů (podepsaný kořenovým klíčem) |
| Deník | 0.5 | záznam všech operací, bez hesel a tokenů |
| Žádosti | 0.6 | žádosti učitelů z tabulky, kontrola, okno **Vydat certifikát** |
| Certifikáty | 0.6 | platné, brzy vyprší, odvolané; prodloužení |

Stejné operace půjdou spustit i z příkazové řádky (pro skripty a CI). Struktura programu je v [docs/struktura.md](docs/struktura.md), návrh vzhledu na [claude.ai](https://claude.ai/artifact/SR3gbfGJK7MWiGUt4LY5rE).

## Bezpečnost

- **Do repozitáře nikdy nepatří** soukromé klíče, hesla ani tokeny (GitHub, Apps Script). Brání tomu `.gitignore` a kontrola v CI (`scripts/kontrola.py`).
- Kořenový klíč je jen na USB disku autora, zašifrovaný heslem. Program ho načte jen na dobu podpisu a hned ho vymaže z paměti.
- Bezpečnost nestojí na utajení kódu, ale na klíčích. Proto je repozitář veřejný: kdokoli si může ověřit, jak se certifikáty vydávají.
- Upravená nebo odvozená verze LogicFlow (licence MIT to dovoluje) musí používat **vlastní kořenový klíč** a nesmí se vydávat za oficiální LogicFlow.
- **Jak vznikají kořenové klíče** a jak se s nimi zachází, popisuje veřejně [docs/postup-korenove-klice.md](docs/postup-korenove-klice.md). Otisk kořenového klíče se zveřejní v repozitáři LogicFlow, v nápovědě a na webu [www.logicflow-sim.cz](https://www.logicflow-sim.cz).

## Sestavení

Stejně jako LogicFlow: CI na každé větvi (formát, clippy, komentáře cs/en, testy na Windows x64 a ARM64, macOS ARM a Intel, Linuxu a Raspberry Pi), vydání s tagem `vX.Y.Z` s balíčky pro všechny platformy a **atestací GitHubu** a průběžné sestavení z `main`. Před prvním použitím s kořenovým klíčem ověřte balíček: `gh attestation verify <balíček> --repo SJFidrmuc/LogicFlow-klice`.

## Související repozitáře

- [LogicFlow](https://github.com/SJFidrmuc/LogicFlow) – simulátor. Jsou v něm i sdílené knihovny `logicflow-podpis` (formáty a ověření podpisu) a `logicflow-vzhled` (vzhled), které tento program používá.
- [LogicFlow-obvody](https://github.com/SJFidrmuc/LogicFlow-obvody) – online knihovna obvodů.
- Web: [www.logicflow-sim.cz](https://www.logicflow-sim.cz)

## Licence

MIT, © 2026 Mgr. Stanislav Jan Fidrmuc. Viz [LICENSE](LICENSE).

---

## English

**LogicFlow Keys** is the key and certificate management program for the [LogicFlow](https://github.com/SJFidrmuc/LogicFlow) logic circuit simulator. Only the project author uses it: to sign what LogicFlow downloads from GitHub (from LogicFlow 0.5) and to issue certificates to teachers (from 0.6, school edition). LogicFlow users do not need it; signature verification is built into LogicFlow.

Signatures are Ed25519 in the Minisign format. The root key is kept offline on the author's USB drive; public parts and the revocation list live in the `klice/` folder of the main LogicFlow repository. Teacher requests arrive via Google Apps Script and a spreadsheet. The program has a graphical interface with the same look as LogicFlow, plus a command line for scripts and CI.

No private keys, passwords or tokens are ever committed (enforced by `.gitignore` and the CI check). Security relies on the keys, not on secrecy of the code. Derived versions of LogicFlow must use their own root key. How the root keys are created is documented publicly in [docs/postup-korenove-klice.en.md](docs/postup-korenove-klice.en.md); the root key fingerprint is published in the LogicFlow repository, the help and on www.logicflow-sim.cz. Builds work as in LogicFlow: CI on six platforms, tagged releases with GitHub attestations, and continuous builds from `main`.

Status: in preparation (repository skeleton, 29 November 2026). License: MIT.
