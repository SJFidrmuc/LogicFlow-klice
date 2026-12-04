# Postup vytvoření kořenových klíčů LogicFlow

**Stav:** schválený postup (29. 11. 2026). Klíče se vytvoří programem LogicFlow Klíče od verze 0.1 (s LogicFlow 0.5). Do té doby se podle tohoto postupu nic neprovádí.
English: [postup-korenove-klice.en.md](postup-korenove-klice.en.md)

Tento dokument je veřejný kvůli transparentnosti: kdokoli si může přečíst, jak vznikly klíče, kterým LogicFlow důvěřuje, a jak se s nimi zachází. **Veřejný je postup, ne tajemství.** Soukromé klíče, hesla a přesná místa uložení se nikde nezveřejňují.

## 1. Přehled klíčů

| Klíč | K čemu slouží | Soukromá část | Veřejná část |
| --- | --- | --- | --- |
| **Kořenový klíč** | podepisuje jen certifikáty ostatních klíčů a seznam odvolaných klíčů | offline, USB disk A, zašifrovaná heslem 1 | `klice/koren.pub` v repozitáři LogicFlow, zabudovaná v programu |
| **Záložní kořenový klíč** | náhrada kořenového klíče při ztrátě nebo prozrazení | offline, USB disk B, zašifrovaná heslem 2 | `klice/koren-zalozni.pub`, zabudovaná v programu |
| **Klíč vydání** | podepisuje `latest.json`, `SHA256SUMS` a knihovny při vydání | GitHub Secrets repozitáře LogicFlow | certifikát `klice/vydani.lfcert` |
| **Klíč knihovny obvodů** | podepisuje schválené obvody | GitHub Secrets repozitáře LogicFlow-obvody | certifikát `klice/knihovna-obvodu.lfcert` |

Podpisy jsou Ed25519 ve formátu [Minisign](https://jedisct1.github.io/minisign/). Soukromý klíč chrání heslo přes funkci scrypt.

## 2. Zásady

1. Kořenový a záložní kořenový klíč **nikdy nejsou na počítači připojeném k internetu**. Vznikají a používají se jen offline.
2. Soukromé klíče a hesla **nikdy nejsou** v repozitáři, v cloudu, v e-mailu, ve zprávách, v nástrojích umělé inteligence ani v trvale připojených zálohách (např. zálohovací disk počítače).
3. Kořenový a záložní kořenový klíč mají **různá hesla** a leží na **dvou různých místech**. Ztráta nebo prozrazení jednoho tak nezasáhne druhý.
4. Program LogicFlow Klíče, se kterým se klíče vytvářejí, musí být **ověřený**: buď s platnou atestací GitHubu, nebo sestavený ze zdrojového kódu.
5. Kořenový klíč se načte jen na dobu podpisu a program ho hned vymaže z paměti. Heslo se nikam neukládá.
6. Každé použití kořenového klíče se zapíše do deníku programu (bez hesel). Vytvoření klíčů se navíc zveřejní záznamem (oddíl 6).

## 3. Příprava

- [ ] **Počítač pro práci offline:** vlastní počítač s odpojeným kabelem i Wi-Fi, lépe spuštěný z live USB s Linuxem (nic jiného na něm neběží). Vhodný je i **Raspberry Pi s novou SD kartou**, který se k síti nikdy nepřipojí (vyhrazený „podepisovací“ počítač).
- [ ] **Dva USB disky** A a B, nejlépe různé značky, nové nebo bezpečně smazané.
- [ ] **Program LogicFlow Klíče** z vydání na GitHubu pro platformu počítače offline a jeho ověření (oddíl 4, krok 1).
- [ ] **Dvě hesla:** každé jako fráze z nejméně 6 náhodně vybraných slov (např. kostkami podle seznamu slov). Hesla se nevymýšlejí z hlavy a nikde se nepoužívají jinde.
- [ ] **Tiskárna připojená kabelem** k počítači offline (nebo opis rukou) a dvě obálky.
- [ ] Vytištěný tento kontrolní seznam a prázdný záznam (oddíl 6).

## 4. Postup

**A. Ověření programu (ještě se sítí, na jiném počítači)**
1. Stáhnout balíček LogicFlow Klíče z [vydání](https://github.com/SJFidrmuc/LogicFlow-klice/releases) a ověřit atestaci:
   `gh attestation verify <balíček> --repo SJFidrmuc/LogicFlow-klice`
   Výsledek musí potvrdit, že balíček vznikl ve workflow tohoto repozitáře. Zapsat verzi a commit do záznamu.
2. Přenést balíček na počítač offline (USB disk A, nic jiného na něm).

**B. Vytvoření klíčů (offline)**
3. Ověřit, že počítač nemá síť (kabel odpojený, Wi-Fi vypnutá).
4. Spustit LogicFlow Klíče → **Kořen a vydání → Vytvořit kořen…**
5. Zadat heslo 1 pro **kořenový klíč** (2×) a jako umístění zvolit USB disk A.
6. Zadat heslo 2 pro **záložní kořenový klíč** (2×) a jako umístění zvolit USB disk B.
7. Program ukáže **otisky** obou klíčů (`LF-XXXX-XXXX-XXXX-XXXX-XXXX`). Zapsat je do záznamu.

**C. Papírová záloha (offline)**
8. Vytisknout soukromou část každého klíče (krátký text a QR kód, je zašifrovaná heslem). Každý klíč do jiné obálky, označit jen „A“ / „B“ a datem.
9. Hesla napsat na samostatné papíry. **Nikdy do stejné obálky jako klíč.**

**D. Zkouška (offline)**
10. Podepsat zkušební soubor kořenovým klíčem a záložním kořenovým klíčem.
11. Ověřit oba podpisy v programu (**Ověřit soubor…**) a nezávisle nástrojem Minisign: `minisign -V -m zkouska.txt -p koren.pub` (a stejně s `koren-zalozni.pub`).
12. Zkušební soubor a podpisy smazat.

**E. Uložení**
13. Odpojit USB disky. **Disk A a obálku A** uložit na jedno místo, **disk B a obálku B** na jiné, oddělené místo (jiná budova). Hesla uložit odděleně od klíčů (zalepená obálka nebo správce hesel na jiném zařízení).
14. Na počítači offline nesmí zůstat žádná kopie soukromých klíčů. U live USB se po vypnutí nic neuloží. Na běžném počítači program soubory ukládá jen na zvolený USB disk.

**F. Zveřejnění veřejných částí (se sítí)**
15. Z USB disku A zkopírovat **jen** `koren.pub` a `koren-zalozni.pub` (veřejné části, nic tajného neobsahují).
16. Pull request do repozitáře LogicFlow: soubory do `klice/`, otisky do `klice/README.md`. Program LogicFlow si je při sestavení vloží do sebe.
17. Otisky zveřejnit i v nápovědě LogicFlow, v záznamu o vytvoření (oddíl 6) a **na webu www.logicflow-sim.cz** na stránce pro ověření podpisů (pull request do repozitáře [LogicFlow-web](https://github.com/SJFidrmuc/LogicFlow-web)). Web je nezávislý zdroj: kdo by podvrhl repozitář nebo program, musel by podvrhnout i web.

**G. Klíč vydání a klíč knihovny obvodů**
18. V LogicFlow Klíče (**Certifikovat nový klíč…**) vytvořit klíč vydání a certifikovat ho kořenovým klíčem (USB disk A, heslo 1, podpis offline).
19. Certifikát `vydani.lfcert` jde do `klice/` (pull request). Soukromou část klíče vydání a její heslo vložit **ručně** do GitHub Secrets repozitáře LogicFlow (Settings → Secrets and variables → Actions).
20. Stejně vytvořit **klíč knihovny obvodů**: certifikát do `klice/`, soukromou část do GitHub Secrets repozitáře LogicFlow-obvody.
21. Soukromé části klíče vydání a klíče knihovny obvodů po vložení do GitHub Secrets **smazat** z počítače. Při úniku se snadno odvolají a nahradí, záloha není potřeba.

## 5. Pravidelná péče

- **Jednou ročně:** zkontrolovat, že USB disky A i B jdou přečíst a hesla platí (zkušební podpis offline). Zapsat do deníku.
- **Každých asi 5 let:** přenést klíče na nové USB disky (stará data bezpečně smazat).
- Před každým použitím kořenového klíče ověřit program (atestace) a pracovat offline.

## 6. Záznam o vytvoření (zveřejní se)

Po vytvoření klíčů se do složky `docs/zaznamy/` přidá záznam. Obsahuje jen veřejné údaje:

```
Záznam o vytvoření kořenových klíčů LogicFlow
Datum:                    RRRR-MM-DD
Provedl:                  Mgr. Stanislav Jan Fidrmuc
Program:                  LogicFlow Klíče X.Y.Z, commit …, atestace ověřena: ano
Počítač:                  offline (live USB / Raspberry Pi / jiný – bez sítě)
Otisk kořenového klíče:   LF-XXXX-XXXX-XXXX-XXXX-XXXX
Otisk záložního klíče:    LF-XXXX-XXXX-XXXX-XXXX-XXXX
Zkouška podpisu a ověření: provedena (program i minisign -V)
Uložení:                  dva oddělené USB disky a papírové zálohy na dvou místech,
                          hesla odděleně (místa se nezveřejňují)
Veřejné části:            PR #… v repozitáři LogicFlow (klice/)
```

Stejně se zveřejní i certifikace klíče vydání a klíče knihovny obvodů (datum, otisk, platnost) a každé odvolání klíče.

## 7. Když se něco pokazí

| Situace | Co udělat |
| --- | --- |
| **Ztráta kořenového klíče** (disk A i obálka A) nebo zapomenuté heslo 1 | Úlohu převezme záložní kořenový klíč, který je zabudovaný v LogicFlow. Vytvořit novou dvojici kořenových klíčů podle tohoto postupu a vyměnit je v další verzi LogicFlow. |
| **Prozrazení kořenového klíče** (podezření, že ho má někdo jiný) | Záložním kořenovým klíčem ho odvolat (seznam odvolaných klíčů), znovu certifikovat klíč vydání a klíč knihovny obvodů, zveřejnit záznam. Novou dvojici vyměnit v další verzi LogicFlow. |
| **Únik klíče vydání nebo klíče knihovny obvodů** | Kořenovým klíčem ho odvolat s datem `neplatne_od` = nejdřívější možný den úniku (podpisy před ním zůstanou platné, pozdější ne), vytvořit a certifikovat nový, vyměnit GitHub Secrets. LogicFlow se měnit nemusí. |
| **Poškozený USB disk** | Obnovit klíč z papírové zálohy na nový disk (offline), zkouškou ověřit otisk. |

## 8. Jak si to kdokoli ověří

- Otisk kořenového klíče v okně **O aplikaci** v LogicFlow se musí shodovat s otiskem na webu **www.logicflow-sim.cz** (stránka pro ověření podpisů), v `klice/README.md` v repozitáři LogicFlow a v záznamu o vytvoření.
- Podpis souboru z vydání lze ověřit bez LogicFlow: `minisign -V -m SHA256SUMS -p koren.pub` (přes certifikát klíče vydání), balíček programu příkazem `gh attestation verify`.
- LogicFlow sestavený s jiným kořenovým klíčem ukáže „Neoficiální sestavení“.
