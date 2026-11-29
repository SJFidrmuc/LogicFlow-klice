# Apps Script – žádosti učitelů o certifikát

Zdrojový kód webové aplikace Google Apps Script, která přijímá žádosti učitelů o certifikát z LogicFlow (edice Škola) a zapisuje je do tabulky „LogicFlow PKI – žádosti a certifikáty“ na Google Disku autora (složka LogicFlow-pki). Vznikne s LogicFlow **0.6** (etapa P2), až bude daný přesný formát žádosti.

Plánované funkce:
- `doPost` – přijetí žádosti (veřejný klíč, jméno, škola, e-mail, souhlas, podpis žádosti), ověření podpisu, zápis do listu Žádosti, e-mail s odkazem na potvrzení;
- `doGet?overit=…` – potvrzení e-mailu, `doGet?stav=…` – veřejný stav žádosti pro LogicFlow;
- rozhraní pro LogicFlow Klíče chráněné tajným tokenem (seznam ověřených žádostí, změna stavu, e-mail o vydání nebo zamítnutí, deník);
- limity proti zahlcení (podle listu Nastavení v tabulce).

**Do repozitáře nepatří:** ID tabulky s osobními údaji, tajné tokeny (jsou ve vlastnostech skriptu) ani přihlašovací soubor nástroje `clasp` (`.clasprc.json`).

**[en]** Source of the Google Apps Script web app that receives teachers' certificate requests from LogicFlow (school edition) and records them in the author's spreadsheet. Comes with LogicFlow 0.6. Secrets (tokens, spreadsheet ID, clasp login) are never committed.
