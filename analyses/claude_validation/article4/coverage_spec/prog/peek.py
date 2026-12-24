import sys, zipfile, gzip, json
z = zipfile.ZipFile(sys.argv[1])
names = [n for n in z.namelist() if 'evaluation/episode-' in n]
print(len(z.namelist()), len(names), names[:3])
others = sorted(set(n.rsplit('/',1)[0] for n in z.namelist()))
print(others[:30])
rec = json.loads(gzip.decompress(z.read(names[int(sys.argv[2])])))
def show(o, pre='', depth=0):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, (dict, list)):
                print(pre+k, type(v).__name__, len(v))
                if depth < 2: show(v if isinstance(v, dict) else (v[0] if v else {}), pre+'  ', depth+1)
            else:
                print(pre+k, '=', repr(v)[:100])
show(rec)
