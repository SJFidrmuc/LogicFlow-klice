# Přehled změn – LogicFlow Klíče

Všechny podstatné změny programu. Formát podle [Keep a Changelog](https://keepachangelog.com/cs/1.1.0/), verze podle [Semantic Versioning](https://semver.org/lang/cs/). Anglicky: [CHANGELOG.en.md](CHANGELOG.en.md).

## [Nevydáno]

### Změněno
- Otisk klíče má 100 bitů (`LF-XXXX-XXXX-XXXX-XXXX-XXXX`) místo 40 bitů, aby nešel podvrhnout hrubou silou; postup vytvoření kořenových klíčů a popis struktury upraveny. Odvolání klíče platí od data `neplatne_od` (podpisy před ním zůstávají platné), při úniku se nastaví na nejdřívější možný den úniku.

### Přidáno
- Připojení ke GitHubu (krok K3): příkazy `github kontrola` (shoda kořenových klíčů se `klice/` na GitHubu), `github nahrat` (nahraje změněné soubory ze `klice/`, kořenový klíč, který se na GitHubu liší, nikdy nepřepíše) a `trezor ulozit-token`; plocha GitHub v okně.
- Trezor tokenů zašifrovaný heslem (scrypt + ChaCha20-Poly1305, `*.lftrezor` mimo repozitář). Token se nikam nevypisuje a po použití se vymaže z paměti.
- Otisk posledního záznamu deníku se ukládá na GitHub (`klice/denik-otisk.json`); `denik overit --github` pozná uříznutí konce deníku.
- Workflow **Vydání**: balíčky pro všechny platformy včetně Raspberry Pi, **atestace GitHubu** ke každému balíčku i k `SHA256SUMS` (ověření `gh attestation verify`).
- Grafické rozhraní (krok K2) ve vzhledu LogicFlow (`logicflow-vzhled`, egui): plochy Kořen a vydání, Odvolání a Deník, motiv tmavý / světlý / podle systému, čeština a angličtina. Operace běží ve vlákně, hesla se zadávají do skrytých polí a po použití se vymažou. Bez argumentů se otevře okno, s argumenty běží příkazová řádka; obě používají společné operace (`src/operace.rs`).
- Kostra programu a příkazová řádka (krok K1): příkazy `koren vytvorit`, `koren otisk`, `klic vytvorit`, `certifikovat`, `odvolat`, `podepsat`, `overit`, `denik overit`; práce se složkou `klice/` klonu LogicFlow; podepisování a důvěra za rozhraními `Podepisovac` a `ZdrojDuvery` (příprava na jiné druhy klíčů); soukromé kořenové klíče se nikdy neukládají do repozitáře.
- Podepsaný deník operací ve formátu PREMIS 3.0 (XML, UUID v7): jeden soubor záznamů a jeden soubor podpisů na rok, každý záznam s otiskem SHA-256 a odkazem na předchozí záznam, kontrola příkazem `denik overit` (`docs/denik.md`).
- CI jako v LogicFlow: formát, clippy, kontrola komentářů cs/en, testy na 5 platformách a v Raspberry Pi (debian:trixie).
- Základ repozitáře: README, licence MIT, popis struktury programu (`docs/struktura.md`), ochrana proti nahrání soukromých klíčů a tokenů (`.gitignore`, kontrola `scripts/kontrola.py` v CI).
- Veřejný postup vytvoření kořenových klíčů (`docs/postup-korenove-klice.md`, anglicky `.en.md`): přehled klíčů, zásady, kontrolní seznam, záznam o vytvoření, řešení ztráty a prozrazení, jak si otisk ověří kdokoli (i na webu).

## Plán dalších verzí

Orientační – řídí se verzemi LogicFlow. Podrobný plán vede autor projektu.

### 0.1 (s LogicFlow 0.5)
- Zbývá: plocha Žádosti a Certifikáty (0.2), nahrávání souborů přes dialog.
- **Sestavení jako v LogicFlow:** CI s testy na 6 platformách (včetně Raspberry Pi), vydání s balíčky pro všechny platformy a atestací GitHubu, průběžné sestavení z `main`.
- **Kořen a vydání:** vytvoření kořenového a záložního klíče (offline, zašifrované heslem), kontrola shody s `klice/koren.pub` na GitHubu, certifikát klíče vydání a klíče knihovny obvodů, ruční podpis a ověření souboru.
- **Odvolání:** seznam odvolaných klíčů podepsaný kořenovým klíčem, zápis na GitHub.
- Tokeny zašifrované heslem (trezor), zápis na GitHub, otisk posledního záznamu deníku uložený mimo počítač.

### 0.2 (s LogicFlow 0.6)
- **Žádosti učitelů** z Google tabulky (Apps Script v `apps-script/`), kontrola žádosti a okno **Vydat certifikát** (podpis, nahrání na GitHub, zápis do tabulky, e-mail učiteli).
- **Certifikáty:** přehled platných, brzy vyprší a odvolaných, prodloužení.
