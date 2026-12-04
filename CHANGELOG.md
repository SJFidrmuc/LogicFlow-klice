# Přehled změn – LogicFlow Klíče

Všechny podstatné změny programu. Formát podle [Keep a Changelog](https://keepachangelog.com/cs/1.1.0/), verze podle [Semantic Versioning](https://semver.org/lang/cs/). Anglicky: [CHANGELOG.en.md](CHANGELOG.en.md).

## [Nevydáno]

### Změněno
- Otisk klíče má 100 bitů (`LF-XXXX-XXXX-XXXX-XXXX-XXXX`) místo 40 bitů, aby nešel podvrhnout hrubou silou; postup vytvoření kořenových klíčů a popis struktury upraveny. Odvolání klíče platí od data `neplatne_od` (podpisy před ním zůstávají platné), při úniku se nastaví na nejdřívější možný den úniku.

### Přidáno
- Základ repozitáře: README, licence MIT, popis struktury programu (`docs/struktura.md`), ochrana proti nahrání soukromých klíčů a tokenů (`.gitignore`, kontrola `scripts/kontrola.py` v CI).
- Veřejný postup vytvoření kořenových klíčů (`docs/postup-korenove-klice.md`, anglicky `.en.md`): přehled klíčů, zásady, kontrolní seznam, záznam o vytvoření, řešení ztráty a prozrazení, jak si otisk ověří kdokoli (i na webu).

## Plán dalších verzí

Orientační – řídí se verzemi LogicFlow. Podrobný plán vede autor projektu.

### 0.1 (s LogicFlow 0.5)
- Grafické rozhraní ve vzhledu LogicFlow, příkazová řádka pro skripty a CI.
- **Sestavení jako v LogicFlow:** CI s testy na 6 platformách (včetně Raspberry Pi), vydání s balíčky pro všechny platformy a atestací GitHubu, průběžné sestavení z `main`.
- **Kořen a vydání:** vytvoření kořenového a záložního klíče (offline, zašifrované heslem), kontrola shody s `klice/koren.pub` na GitHubu, certifikát klíče vydání a klíče knihovny obvodů, ruční podpis a ověření souboru.
- **Odvolání:** seznam odvolaných klíčů podepsaný kořenovým klíčem, zápis na GitHub.
- **Deník** operací; tokeny zašifrované heslem.

### 0.2 (s LogicFlow 0.6)
- **Žádosti učitelů** z Google tabulky (Apps Script v `apps-script/`), kontrola žádosti a okno **Vydat certifikát** (podpis, nahrání na GitHub, zápis do tabulky, e-mail učiteli).
- **Certifikáty:** přehled platných, brzy vyprší a odvolaných, prodloužení.
