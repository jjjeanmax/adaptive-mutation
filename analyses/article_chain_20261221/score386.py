"""Confirm public publication metadata separately from the prior task-context replay."""
import base64
import json
from pathlib import Path
import sys
from urllib.error import HTTPError

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture386 import (TARGET,CI,EVENT,HERE,REPO,PUBLIC,DELAYS,require,metadata,save,digest)

VERSIONS=('0.22.0-pr3121.8746','0.22.0-pr3160.8749','0.22.0-pr3161.8762','0.22.0-pr3162.8764')
PRODUCTS=('cezar-cli','cezar-run','@open-mercato/cezar')
ORIGIN='https://registry.npmjs.org'
SLSA='https://slsa.dev/provenance/v1'
PUBLISH='https://github.com/npm/attestation/tree/main/specs/publish/v0.1'


def decode(item,identity,kind):
    env=item['bundle']['dsseEnvelope']
    obj=json.loads(base64.b64decode(env['payload'],validate=True))
    require(obj['predicateType']==kind,'wrong predicate')
    subject,=obj['subject']
    require(subject['name']==identity,'product')
    logs=item['bundle']['verificationMaterial']['tlogEntries']
    log,=logs
    return subject['digest']['sha512'],obj['predicate'],int(log['integratedTime'])


def assess(version,package,run,frozen):
    slug=package.replace('/','%2f')
    description=metadata(ORIGIN+'/'+slug+'/'+version)
    require((description['name'],description['version'])==(package,version),'unexpected metadata')
    loc=ORIGIN+'/-/npm/v1/attestations/'+slug+'@'+version
    dist=description['dist']
    require(dist['attestations']['url']==loc,'unexpected link')
    alg,body=dist['integrity'].split('-',1)
    check=base64.b64decode(body,validate=True)
    require(alg=='sha512' and len(check)==64,'integrity format')
    entries=metadata(loc)['attestations']
    subject='pkg:npm/'+package.replace('@','%40')+'@'+version
    def read(kind):
        row,=[e for e in entries if e['predicateType']==kind]
        return decode(row,subject,kind)
    d,p,t=read(SLSA)
    v,npm,w=read(PUBLISH)
    require(d==v==check.hex(),'subject mismatch')
    require(npm['name']==package and npm['version']==version and
            npm['registry'].rstrip('/')==ORIGIN,'registry mismatch')
    base=p['buildDefinition']
    gh=base['internalParameters']['github']
    wf=base['externalParameters']['workflow']
    url='https://github.com/'+REPO
    pr=version.split('-pr')[1].split('.')[0]
    ref='refs/pull/'+pr+'/merge'
    expected=f'{url}/actions/runs/{run}/attempts/1'
    invocation=p['runDetails']['metadata']['invocationId']
    refs=[dep['digest']['gitCommit'] for dep in base['resolvedDependencies']
          if dep.get('uri')=='git+'+url+'@'+ref]
    link=(gh['event_name']==EVENT and str(gh['repository_id'])==str(TARGET)
          and wf['ref']==ref and wf['path']==CI and wf['repository']==url
          and invocation==expected and len(refs)==1)
    return dict(bound=link,same_head=len(refs)==1 and digest(refs[0])==frozen['revision'],
                github_job_reported=('jobId' in p['runDetails']['metadata']),
                build_log_from_step=t-frozen['at'],publication_log_from_step=w-frozen['at'])


def main():
    frozen=json.loads((HERE/'seal386.json').read_bytes())
    totals={}
    for version,run in zip(VERSIONS,PUBLIC,strict=True):
        report=totals[str(run)]={}
        for package in PRODUCTS:
            try:
                x=assess(version,package,run,frozen['public'][str(run)])
            except HTTPError as exc:
                if exc.code not in (404,410):
                    raise
                x=dict(unavailable=exc.code)
            report[package]=x
            print(version,package,x,flush=True)
    by_delay={}
    for delay in DELAYS:
        signals=frozen['profiles'][str(delay)]['public']
        linked=[i for i,group in totals.items() if any(x.get('bound') for x in group.values())]
        by_delay[str(delay)]={'bound_runs':len(linked),
                'earlier_other_success':sum(signals[i]['prior_finish'] for i in linked),
                'earlier_other_registration':sum(signals[i]['clean'] for i in linked)}
    save('results386',dict(seal=digest(frozen),registry=totals,by_delay=by_delay))


if __name__=='__main__':
    main()
