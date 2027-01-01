"""Read-only check of the Lab02 456/457 handoff. No external records or network."""
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LAB = 'experiments/article2-attack-state-lab-v02/'
FOLDER = HERE.relative_to(ROOT).as_posix()+'/'


def require(ok, tag):
    if not ok:
        raise ValueError(tag)


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def read(path):
    return (ROOT/path).read_text(encoding='utf8')


def links(name, paths):
    text = read(name)
    local = {link.split('#')[0].rstrip('/') for link in re.findall(r'\]\(([^)]+)\)',text)
             if not re.match(r'[a-zA-Z]+:|#|/',link)}
    require(not local-paths,(name,sorted(local-paths)))
    print(name,len(local),'distinct local targets in Git')
    return text


def frozen(tag, files):
    def load(name):
        return json.loads(read(FOLDER+name+tag+'.json'))
    data, seal = load('results'), load('seal')
    require(data['seal']==seal,'seal '+tag)
    sha = seal['program']
    require(re.fullmatch('[a-f0-9]{40}',sha),tag)
    git('merge-base','--is-ancestor',sha,'HEAD')
    for item in files:
        path = LAB+item[1:] if item.startswith('@') else FOLDER+item
        require(read(path).encode()==git('show',sha+':'+path),path)
    print(tag,sha[:8],len(files),'source files match')
    return data


def summary():
    m = frozen('456',['capture456.py','PLAN456.md','@phase_local_reader456.py'])['metrics']['local']
    for k in ('n','h','e','timely'):
        def v(x):
            return x[k] if k=='n' else x['either'][k]
        require(sum(v(m['q'+str(j)]) for j in range(6))==v(m['all']),k)
    r = m['routine']
    e = r['either']
    require(e['h']+e['e']==r['n'] and e['timely']<=e['h'],'routine')
    g = frozen('457',['PLAN457.md','capture457.py','score457.py','capture393d.py',
                      'score393d.py','capture420.py','@phase_case_frontier457.py',
                      '@phase_group_balance441.py','@phase_case_profile.py'])
    b = frozen('457b',['PLAN457B.md','capture457b.py','@phase_consent457b.py'])
    s = g['results']['full']
    tp = s['coverage'][0][0]
    require(sum(line[0] for line in s['coverage'][0])==g['seal']['blocks'],'GUIDE totals')
    require(g['seal']['cuts'][-1]==.95 and g['seal']['methods'][-1]=='transition'
            and g['seal']['windows'][2]==3600,'axis')
    covered = s['any_warning'][0][0][-1][-1]
    require(0<=covered<=tp[4]<=tp[-1]<=tp[1]<=tp[0],'warning coverage')
    cases = b['results']
    rev = cases['revision']['checked']
    common = cases['common']['checked']
    require(sum(c['checked']['pairs'] for c in cases.values())==b['seal']['blocks'],'pairs')
    text = (f"456, штатная линия, точная история. Верно {e['h']}/{r['n']}, "
            f"исключений {e['e']}, в строгий срок {e['timely']}/{r['n']}. "
            f"457, GUIDE. Предыдущий сигнал за час для {tp[4]}/{tp[0]} TP, "
            f"предупреждение при пороге 0,95 для {covered}/{tp[0]}. "
            f"457Б, переназначение. Верны {rev['pair_exact']}/{rev['pairs']} пар, "
            f"в срок {rev['pair_timely']}/{rev['pairs']}. При общей ошибке "
            f"исключений в {common['pair_e']}/{common['pairs']} парах.")
    return re.sub(r'\b[0-9]{4,}\b',lambda m: format(int(m.group()),',').replace(',',' '),text)


def confirm(text, line, name):
    records = [r for r in text.splitlines() if line in r]
    require(len(records)==1 and FOLDER+'REPORT457.md' in records[0],name)


def main():
    paths = set(git('ls-files','-z').decode('utf8').split('\0'))
    paths.update(str(p) for x in list(paths) for p in PurePosixPath(x).parents)
    line = summary()
    print(line)
    for name in ['PROJECT_MEMORY.md','LAB02_STATUS.md']:
        text = links(name,paths)
        confirm(text,line,name)
    print('456/457 numeric handoff matches both files')


if __name__=='__main__':
    main()
