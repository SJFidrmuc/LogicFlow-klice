# Deník operací

Program zapisuje každou operaci s klíči do **podepsaného deníku** ve formátu [PREMIS 3.0](https://www.loc.gov/standards/premis/) (XML, prvek `event`). Deník je místní; zapisuje se do složky `--denik` (výchozí: data uživatele, `LogicFlow-Klice/denik`). Anglicky: [denik.en.md](denik.en.md).

## Soubory

Na každý rok dva soubory (nevznikají tisíce malých souborů):

- `denik-<rok>.premis.xml` – záznamy (`premis:event`), nové se přidávají na konec,
- `denik-<rok>.podpisy` – podpisy, jeden JSON na řádek: `uuid`, `klic` (ID), `verejny` (veřejný klíč), `podpis` (Minisign).

## Záznam

Záznam nese identifikátor **UUID verze 7** (`eventIdentifier`), druh události (`eventType`), čas UTC (`eventDateTime`), popis (`eventDetail`), výsledek (`success` / `failure`), klíč, který operaci provedl (`linkingAgentIdentifier`), dotčené objekty (`linkingObjectIdentifier`) a ve vlastním rozšíření `lf:zaznam`:

- `lf:predchozi` – otisk předchozího záznamu (`-` u úplně prvního; na přelomu roku navazuje na poslední záznam předchozího roku),
- `lf:otisk` – otisk SHA-256 dat tohoto záznamu.

**Otisk** se počítá z bajtů bloku `<premis:event>…</premis:event>` bez řádku s `lf:otisk`. Žádná kanonizace XML: program přijme jen přesně ten tvar, který sám zapisuje (jiný zápis téhož XML se odmítne), a soubor musí být dobře utvořené XML.

## Podpis

Podpis je v souboru s podpisy, ne v záznamu. Podepisuje se zpráva `LF-denik-1`, UUID a otisk záznamu (každé na vlastním řádku); důvěryhodný komentář je `timestamp:<unix> denik:<uuid>`. Podepisuje se klíčem, který operaci provedl: kořenovým klíčem při vytvoření kořene, certifikaci a odvolání, klíčem vydavatele při podpisu souboru. Záznamy o ověření a o chybách se nepodepisují, kryje je řetěz otisků.

## Druhy událostí

`lf:koren-vytvoren`, `lf:klic-vytvoren`, `lf:certifikat-vydan`, `lf:odvolani-vydano`, `lf:podpis-vytvoren`, `lf:token-ulozen`, `lf:github-nahrano` a `digital signature validation` (ze slovníku Library of Congress) pro ověření podpisu.

## Co kontrola pozná

`logicflow-klice denik overit` ověří tvar souborů, otisk každého záznamu, řetěz mezi záznamy a všechny podpisy. Pozná změněný bajt, vynechaný nebo přehozený záznam a podpis, který k záznamu nepatří. **Nepozná** uříznutí konce souboru (poslední záznamy by zmizely i s podpisy). Na to slouží otisk posledního záznamu uložený na GitHubu (`klice/denik-otisk.json`, nahrává ho `github nahrat`): `denik overit --github` ověří, že deník záznam s tímto otiskem obsahuje. Chrání jen do posledního nahrání; později uříznuté záznamy se pozná až po dalším nahrání.

## Co se nezapisuje

Hesla, soukromé klíče, tokeny ani osobní údaje.
