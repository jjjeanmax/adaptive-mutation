"""Local exact-word comparison to examples. No web, quotations or generative scoring."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

from article_check import W, WINDOW, paragraph_text


def words(text):
    text = re.sub('\u00ad\\s*','',text)
    text = re.sub(r'(?<=\w)-\s*\n\s*(?=\w)','',text)
    return re.findall(r'[^\W\d_]+',unicodedata.normalize('NFC',text).casefold())


def index(sections,window=WINDOW):
    positions = {}
    tokens,at = [],[]
    for i,text in enumerate(sections,1):
        block = words(text)
        tokens.extend(block)
        at.extend([i]*len(block))
    if len(tokens)<window:
        raise ValueError('Недостаточно текста для сверки')
    for j in range(len(tokens)-window+1):
        positions.setdefault(tuple(tokens[j:j+window]),at[j])
    return positions


def read_docx(path):
    with zipfile.ZipFile(path) as doc:
        xml = ET.fromstring(doc.read('word/document.xml'))
    return [paragraph_text(p) for p in xml.iter(W+'p')]


def read_pdf(path):
    import pymupdf
    with pymupdf.open(path) as pdf:
        pages = [pg.get_text() for pg in pdf]
    if not pages or any(not words(p) for p in pages):
        raise ValueError('Проверить извлечение текста постранично')
    return pages


def compare(doc,ref):
    return Counter((doc[k],ref[k]) for k in doc.keys() & ref.keys())


def audit(root,targets,examples,window=WINDOW):
    if type(window) is not int or window < 1:
        raise ValueError('Укажите положительную длину последовательности')
    paths = [(root / f).resolve(strict=True) for f in [*targets,*examples]]
    if len(set(paths))!=len(paths) or not all(p.is_relative_to(root) for p in paths):
        raise ValueError('Укажите разные файлы в папке рукописей')
    split = len(targets)
    if not all(p.suffix.casefold()==('.docx' if i<split else '.pdf') for i,p in enumerate(paths)):
        raise ValueError('Сверяются рукописи DOCX и образцы PDF')
    fingerprints = [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
    refs = [index(read_pdf(p),window) for p in paths[split:]]
    counts,details = [],[]
    for i,path in enumerate(paths[:split],1):
        doc = index(read_docx(path),window)
        row = []
        for j,ref in enumerate(refs,1):
            pairs = compare(doc,ref)
            row.append(sum(pairs.values()))
            for (p,page),count in sorted(pairs.items()):
                details.append(f'Рукопись {i}, абзац {p}. Образец {j}, страница {page}. Цепочек {count}.')
        counts.append(row)
    if [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]!=fingerprints:
        raise ValueError('Состав файлов изменился во время проверки')
    lines = ['# Сверка собственных текстов с образцами', '',
             f'Число пар {split*len(refs)}. Пар с совпадениями {sum(v>0 for row in counts for v in row)}.',
             '',f'В ячейках указано число общих разных цепочек длиной {window} слов. '
             'Приведена первая позиция каждой цепочки. В DOCX учтены абзацы document.xml, включая таблицы, '
             'титульный лист и библиографию. Для PDF использован текст страниц в порядке извлечения. '
             'Пропущены числа, пунктуация и регистр. Мягкие переносы сняты. Разрывы строк и табуляция '
             'Word разделяют слова. Абзацы DOCX пронумерованы '
             'с единицы с учётом пустых абзацев и таблиц. Формулы, изображения, распознавание сканов, '
             'пересказ и внешние базы не проверены. Переносы и порядок извлечения влияют на результат. '
             'Ни оригинальность в системе ЮФУ, ни использование ИИ эта проверка не определяет.', '',
             '| Файл | '+' | '.join(f'Образец {i+1}' for i in range(len(refs)))+' |',
             '|'+'---|'*(len(refs)+1)]
    lines.extend('| '+p.name+' | '+' | '.join(map(str,row))+' |'
                 for p,row in zip(paths[:split],counts,strict=True))
    lines += ['', '## Контроль версий', '']
    for i,(p,d) in enumerate(zip(paths,fingerprints,strict=True)):
        kind = f'Рукопись {i+1}' if i<split else f'Образец {i-split+1}'
        lines += [f'- {kind} · {p.name} · SHA-256 {d}']
    lines += ['', '## Места для ручного просмотра', '', *(details or ['Общих цепочек заданной длины не найдено.'])]
    return '\n'.join(lines)+'\n'


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root',type=Path,required=True)
    cli.add_argument('--docx',nargs='+',required=True)
    cli.add_argument('--pdf',nargs='+',required=True)
    cli.add_argument('--output',type=Path,required=True)
    cli.add_argument('--window',type=int,default=WINDOW)
    a = cli.parse_args()
    base = a.root.resolve(strict=True)
    target = (base/a.output).resolve()
    if not target.is_relative_to(base) or target.suffix!='.md' or any((p/'.git').exists() for p in target.parents):
        cli.error('Для протокола укажите локальное имя MD вне Git')
    result = audit(base,a.docx,a.pdf,a.window)
    with target.open('x',encoding='utf8') as fp:
        fp.write(result)
    print(result.splitlines()[2])
