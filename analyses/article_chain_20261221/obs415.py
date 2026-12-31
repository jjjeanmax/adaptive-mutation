"""Passive OBS metadata audit. No package contents or untrusted code."""
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import time
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hot415 import check, digest, read_only, save

ROOT = 'https://api.opensuse.org/public/'
DEST = 'source/openSUSE:Factory/xz'
ALLOWED = re.compile(r'(request/\d+|source/openSUSE:Factory/xz(/_history|\?rev=\d+)'
                     r'|source/Base:System/xz\?rev=[a-f0-9]{32})')


def metadata(path):
    check(ALLOWED.fullmatch(path))
    time.sleep(.2)
    raw = read_only(ROOT + path)
    check(b'<!DOCTYPE' not in raw and b'<!ENTITY' not in raw)
    return ElementTree.fromstring(raw)


def seconds(value):
    t = datetime.fromisoformat(value)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return int(t.timestamp())


def payload(directory):
    check(directory.tag=='directory' and directory.get('name')=='xz')
    one, = [e for e in directory.findall('entry')
            if re.fullmatch(r'xz-[0-9.]+\.tar\.(?:gz|xz)',e.get('name'))]
    return (one.get('name'),int(one.get('size')),one.get('md5')), int(one.get('mtime'))


def approvals(request, start, cutoff):
    reasons, late = [], 0
    for rv in request.findall('review'):
        if rv.get('state') != 'accepted':
            continue
        if not (start <= seconds(rv.get('when')) < cutoff):
            late += 1
            continue
        category, = [k for k in ('by_user','by_group','by_project') if k in rv.attrib]
        other = bool(rv.get('who') and rv.get('who')!=request.get('creator'))
        reasons.append((category, other, cutoff - seconds(rv.get('when'))))
    return sorted(reasons), late


def query(revision):
    rev = revision.get('rev')
    cutoff = int(revision.findtext('time'))
    rid = revision.findtext('requestid')
    proposal = None
    if rid:
        req = metadata('request/'+rid)
        check(req.get('id')==rid)
        actions = [a for a in req.findall('action') if
                   a.get('type')=='submit' and a.find('target').get('package')=='xz'
                   and a.find('target').get('project')=='openSUSE:Factory']
        action, = actions
        source = action.find('source')
        check((source.get('project'),source.get('package'))==('Base:System','xz'))
        key = source.get('rev')
        inp = metadata('source/Base:System/xz?rev='+key)
        check(inp.get('srcmd5')==key)
        archive, mtime = payload(inp)
        start = seconds(req.find('state').get('created'))
        reviews, late = approvals(req,start,cutoff)
        proposal = (start,archive,mtime,reviews,late)
    # Verify the realised material separately. Neither acceptinfo nor
    # the final state of the request is a prior approval.
    dest = metadata(DEST+'?rev='+rev)
    check(dest.get('rev')==rev and dest.get('srcmd5')==revision.findtext('srcmd5'))
    realised,_ = payload(dest)
    lag = None
    if rid:
        acc = action.find('acceptinfo')
        check(acc.get('rev')==rev and acc.get('srcmd5')==dest.get('srcmd5'))
        check(req.find('state').get('name')=='accepted')
        lag = seconds(req.find('state').get('when')) - cutoff
    return (int(rev),cutoff,revision.findtext('version'),proposal,realised,lag)


def evaluate(rows):
    report, before, previous, public = Counter(), {}, {}, []
    for rev,cutoff,version,proposal,realised,lag in rows:
        report['revisions'] += 1
        check(all(t < cutoff for t in (row[0] for row in previous.values())))
        earlier = [i for i,(_,a) in previous.items() if a==realised]
        same_version = [i for i,(_,a) in previous.items() if a!=realised and before[i]==version]
        report['target_reuse'] += bool(earlier)
        report['version_seen_with_other_input'] += bool(same_version)
        row = dict(revision=rev, past_identical=earlier, same_version_different=same_version)
        if proposal is not None:
            start,archive,mtime,reviews,late = proposal
            early = start < cutoff and mtime < start
            candidates = [i for i,(t,a) in previous.items() if t < start and a==archive] if early else []
            profile = Counter(k for k,_,_ in reviews)
            report['requests'] += 1
            report['input_early'] += early
            report['identical_after'] += (archive==realised)
            report['input_reuse'] += bool(candidates)
            report['input_reuse_confirmed'] += bool(candidates and candidates==earlier)
            report['accepted_late'] += (lag>0)
            report['accepted_simultaneous'] += (lag==0)
            report['accepted_early'] += (lag<0)
            report['late_reviews'] += late
            row.update(early=early, reuse_prior=candidates, profile=dict(profile),
                       confirms=archive==realised, lag_s=lag, all_distinct_from_creator=all(
                           distinct for _,distinct,_ in reviews) if reviews else None,
                       last_margin_s=min((margin for _,_,margin in reviews),default=None))
        public.append(row)
        before[rev] = version
        previous[rev] = cutoff,realised
    return dict(total=dict(report), summary=public, metadata=digest(rows))


if __name__ == '__main__':
    source = metadata(DEST+'/_history')
    selected = sorted((x for x in source.findall('revision') if 78<=int(x.get('rev'))<=97),
                      key=lambda x:int(x.get('rev')))
    check([int(x.get('rev')) for x in selected]==list(range(78,98)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        report = evaluate(list(pool.map(query, selected)))
    print(report['total'])
    save('obs415.json',report)
