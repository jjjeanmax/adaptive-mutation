#!/usr/bin/env python3
"""Проверка ссылок в описаниях: ведут ли они на существующие файлы, папки и заголовки.

    python3 experiments/check_links.py

Берутся корневой README.md, страницы в experiments/ и описания лабораторных 1, 3 и 4. Программа читает их из git,
поэтому извлекать сами папки не обязательно. Незаписанные правки она не видит. Проверяются относительные ссылки на той
же ревизии и ссылки на закреплённые ревизии этого репозитория. Ссылка на файл этого репозитория без полной ревизии
считается ошибкой: её содержимое может измениться. Другие сайты программа не открывает.

Нужна копия со всеми ветками, как в корневом README. Код завершения: 0, если всё на месте; 1, если есть ссылка в
никуда; 2, если какой-то закреплённой ревизии в копии нет и ссылки на неё не проверены.
"""
from __future__ import annotations

import posixpath
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
REPOSITORY = "https://github.com/jjjeanmax/adaptive-mutation/"
LAB1, LAB3, LAB4 = (f"experiments/{name}/" for name in
                    ("adaptive-mtd-lab-v01", "article3-mutation-selection-lab-v03", "article4-service-constraints-lab-v04"))
PAGES = ["README.md", *("experiments/" + n for n in ("README.md", "publications.md", "ARTICLE5_MATERIALS.md", "ARTICLE6_MATERIALS.md")),
         *(LAB1 + n for n in ("README.md", "services/README.md", "scripts/README.md", "results/README.md", "results/INDICATORS.md",
                              "results/main_51331828409/TABLES.md", "main_series/README.md", "main_series/INTERPRETATION.md")),
         *(LAB3 + n for n in ("README.md", "INDICATORS.md", "choice106/README.md", "place110/README.md")),
         *(LAB4 + n for n in ("README.md", "INDICATORS.md", "admit107/README.md"))]


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(HERE), *args], capture_output=True)


@lru_cache(maxsize=None)
def text(page: str, revision: str = "HEAD") -> str | None:
    got = git("show", f"{revision}:{page}")
    return None if got.returncode else got.stdout.decode("utf-8")


def prose(source: str) -> str:
    """Текст без блоков команд: в них ссылок нет, а знак # означает примечание."""
    return re.sub(r"^```.*?^```", "", source, flags=re.M | re.S)


@lru_cache(maxsize=None)
def headings(page: str, revision: str = "HEAD") -> set:
    """Адреса заголовков, как их строит GitHub; к повторному заголовку добавляется номер."""
    found, seen = set(), {}
    for title in re.findall(r"^#{1,6}\s+(.*?)\s*$", prose(text(page, revision) or ""), re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).lower()
        name = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        found.add(f"{name}-{seen[name]}" if name in seen else name)
        seen[name] = seen.get(name, 0) + 1
    return found


def links(source: str) -> list:
    source = re.sub(r"`[^`\n]*`", "", prose(source))
    notes = dict(re.findall(r"^\[([^\]]+)\]:\s*(\S+)", source, re.M))
    found = re.findall(r'\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)', source)
    return found + [notes.get(n or t, f"нет сноски {n or t}") for t, n in re.findall(r"\[([^\[\]]*)\]\[([^\]]*)\]", source)]


def main() -> int:
    files = set(git("ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD").stdout.decode("utf-8").split("\0")) - {""}
    folders = {""}
    for name in files:
        while name := posixpath.dirname(name):
            folders.add(name)
    inside, pinned, other, missing, bad = 0, 0, 0, set(), []
    for page in PAGES:
        source = text(page)
        if source is None:
            bad.append(f"{page}: описания нет")
            continue
        for link in links(source):
            address, _, anchor = unquote(link).partition("#")
            kind = re.match(re.escape(REPOSITORY) + r"(blob|tree|commit)/([0-9a-f]{40})/?(.*)$", address)
            if kind and git("rev-parse", "-q", "--verify", kind[2] + "^{commit}").returncode:
                missing.add(kind[2])
            elif kind:
                pinned += 1
                path = kind[3].rstrip("/")
                if path and not git("ls-tree", "--full-tree", kind[2], path).stdout:
                    bad.append(f"{page}: {link}")
                elif anchor and path.endswith(".md") and anchor.lower() not in headings(path, kind[2]):
                    bad.append(f"{page}: нет заголовка {link}")
            elif address.startswith(REPOSITORY) and not address.startswith(REPOSITORY + "actions/"):
                bad.append(f"{page}: ссылка без полной закреплённой ревизии {link}")
            elif re.match(r"[a-z]+:", address):
                other += 1
            else:
                inside += 1
                target = posixpath.normpath(posixpath.join(posixpath.dirname(page), address)) if address else page
                if target not in files and target not in folders:
                    bad.append(f"{page}: {link}")
                elif anchor and target in files and anchor.lower() not in headings(target):
                    bad.append(f"{page}: нет заголовка {link}")
    for line in bad:
        print("РАСХОЖДЕНИЕ " + line)
    print(f"Описаний {len(PAGES)}, ссылок внутри ревизии {inside}, на закреплённые ревизии {pinned}, расхождений {len(bad)}.")
    print(f"Не проверялись: {other} на другие страницы.")
    if missing:
        print(f"ПРОПУЩЕНО: в копии нет ревизий {', '.join(sorted(missing))}, ссылки на них не проверены.")
    return 1 if bad else 2 if missing else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
