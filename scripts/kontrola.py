#!/usr/bin/env python3
"""Kontrola repozitáře LogicFlow Klíče: žádná tajemství a správné jméno autora.

Projde všechny soubory, které git sleduje, a skončí chybou, když najde:
- soubor s příponou soukromého klíče nebo trezoru (.lfkoren, .lfklic, .key, .sec,
  .lftrezor, .env);
- obsah, který vypadá jako soukromý klíč Minisign, klíč PEM nebo token GitHubu;
- jméno autora bez titulu nebo s malým „jan“ (správně „Mgr. Stanislav Jan Fidrmuc“).

Spuštění: python3 scripts/kontrola.py

[en] Check of the LogicFlow Keys repository: no secrets and the correct author name.
Goes through all files tracked by git and fails when it finds a file with the extension
of a private key or vault, content that looks like a Minisign secret key, a PEM key or a
GitHub token, or the author's name without the title or with a lowercase "jan".
"""

import re
import subprocess
import sys
from pathlib import Path

# Přípony souborů, které do repozitáře nikdy nepatří.
# [en] File extensions that never belong in the repository.
ZAKAZANE_PRIPONY = {".lfkoren", ".lfklic", ".key", ".sec", ".lftrezor", ".env"}

# Vzory obsahu tajemství (složené z částí, aby nenašly samy sebe).
# [en] Patterns of secret content (built from parts so they do not match themselves).
VZORY_TAJEMSTVI = [
    ("soukromý klíč Minisign", re.compile("minisign " + "encrypted secret key")),
    ("soukromý klíč PEM", re.compile("-----BEGIN [A-Z ]*" + "PRIVATE KEY-----")),
    ("token GitHubu", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
]

# Jméno autora: jen s titulem a velkým J.
# [en] The author's name: only with the title and a capital J.
JMENO_SPATNE = [
    ("malé „jan“ ve jméně autora", re.compile(r"Stanislav\s+jan\s+Fidrmuc")),
    ("jméno autora bez titulu Mgr.", re.compile(r"(?<!Mgr\. )Stanislav Jan Fidrmuc")),
]


def sledovane_soubory():
    """Vrátí seznam souborů, které git sleduje (i nově přidaných).

    [en] Returns the list of files tracked by git (including newly added ones).
    """
    vystup = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True,
    ).stdout.decode("utf-8")
    return [Path(p) for p in vystup.split("\0") if p]


def main():
    """Provede kontrolu a vrátí návratový kód (0 = v pořádku).

    [en] Runs the check and returns the exit code (0 = all right).
    """
    chyby = []
    tento = Path(__file__).resolve()
    for soubor in sledovane_soubory():
        if soubor.suffix.lower() in ZAKAZANE_PRIPONY or soubor.name.lower().startswith(".env"):
            chyby.append(f"{soubor}: soubor s tajemstvím nepatří do repozitáře")
            continue
        if not soubor.is_file() or soubor.resolve() == tento:
            continue
        try:
            text = soubor.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for popis, vzor in VZORY_TAJEMSTVI + JMENO_SPATNE:
            for nalez in vzor.finditer(text):
                radek = text.count("\n", 0, nalez.start()) + 1
                chyby.append(f"{soubor}:{radek}: {popis}")
    if chyby:
        print("Kontrola repozitáře: CHYBY", file=sys.stderr)
        for chyba in chyby:
            print("  " + chyba, file=sys.stderr)
        return 1
    print("Kontrola repozitáře: v pořádku (žádná tajemství, jméno autora s titulem).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
