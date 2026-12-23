"""Additional replay with the frozen application code. Does not launch trials."""
import json
from check import HERE, check, summary
from run import FILES, digest, pool


def main():
    check(summary()==json.loads((HERE/"result.json").read_bytes()))
    manifest = json.loads((HERE/"protocol.json").read_bytes())
    check({f.name:digest(f) for f in FILES}==manifest["sha256_lf"])
    estimates = calls = 0
    for raw in (HERE/"records.jsonl").read_bytes().splitlines():
        x=json.loads(raw)
        for side, obs in enumerate(x["inputs"]):
            message=x["packets"][side]
            pkt=message["packet"]
            answer=pool.estimate(obs, x["begin"], pkt["answer"]["tick"], 250_000_000)
            projected=pool.seal(obs["key"], answer, x["begin"], pkt["issued"], 250_000_000)
            check(projected==pkt and pool.decision_digest(projected)==message["pin"])
            estimates+=1
            for stage in ("receipt","use"):
                observation=x[stage][side]
                for label, key in (("current",observation["record"]),("process",obs["key"])):
                    actual=pool.current(projected,message["pin"],key,
                                        observation["received"],observation["read"])
                    check(actual==observation[label])
                    calls+=1
    print(estimates,"estimates,",calls,"receipt or use checks reproduced")


if __name__=="__main__":
    main()
