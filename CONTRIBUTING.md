# Jak se na LogicFlow Klíče pracuje

1. Každá změna vzniká ve vlastní větvi a do `main` se dostane přes pull request, který schvaluje autor projektu.
2. CI (workflow **Kontrola**) hlídá, že v repozitáři nejsou soukromé klíče, hesla ani tokeny a že jméno autora je vždy „Mgr. Stanislav Jan Fidrmuc“. Až přibude kód v Rustu, přibude formát, clippy a testy jako v LogicFlow.
3. **Komentáře v kódu česky i anglicky** jako v LogicFlow: každý komentář má českou část a anglickou část uvozenou `[en]`.
4. Každý PR s viditelnou změnou připíše řádek do `CHANGELOG.md` i `CHANGELOG.en.md` (sekce Nevydáno).
5. **Tajemství nikdy do repozitáře:** kořenový klíč, klíč vydání, hesla, token GitHubu, token Apps Scriptu ani ID tabulky s osobními údaji. Testy používají jen klíče vytvořené za běhu testu.
6. Formáty podpisů a certifikátů se mění jen v knihovně `logicflow-podpis` v repozitáři [LogicFlow](https://github.com/SJFidrmuc/LogicFlow); tady se pak posune její verze.

**[en]** Every change goes through a pull request approved by the project author. CI checks for secrets and the author's name with the title. Comments are bilingual (Czech, then English after `[en]`). Each visible change adds a line to both changelogs. Secrets are never committed. Signature formats change only in `logicflow-podpis` in the LogicFlow repository.
