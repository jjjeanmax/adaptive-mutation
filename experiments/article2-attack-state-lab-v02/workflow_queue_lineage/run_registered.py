"""Use the registered profile's method when the parent lab also contains method.py."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import sys

HERE=Path(__file__).resolve().parent
REGISTRATION="8246a9c7f95edc3d7a81d07bb8d296bb6e706af5cbc2c516dc5051fa24071423"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group()
    group.add_argument("--collect",type=Path,metavar="NEW_DIRECTORY",help="start a separate ordinary Linux replication")
    group.add_argument("--save",action="store_true",help="create a new result from existing measured data")
    args=parser.parse_args()
    registration=(HERE/"registration.json").read_bytes()
    if hashlib.sha256(registration).hexdigest()!=REGISTRATION:
        raise ValueError("unexpected registration")
    for path,sha in json.loads(registration)["files"].items():
        if hashlib.sha256((HERE/path).read_bytes()).hexdigest()!=sha:
            raise ValueError("registered file changed: "+path)
    spec=importlib.util.spec_from_file_location("method",HERE/"method.py")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules[spec.name]=module
    script=HERE/("live.py" if args.collect else "score.py")
    sys.argv=[str(script)]
    if args.collect:sys.argv.append(str(args.collect))
    if args.save:sys.argv.append("--save")
    runpy.run_path(str(script),run_name="__main__")


if __name__=="__main__":
    main()
