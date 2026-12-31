"""Best case if new evidence distinguishes WHOLE matched pairs without error."""
from pathlib import Path
import json

# A still indistinguishable pair can supply one correct decision together
# with one exclusion, or two abstentions. Timeliness is granted for free.
def frontier(mixed, pure0, percent):
    n0, n1 = pure0 + mixed, mixed
    goal0, goal1 = (4*n0+4)//5, (4*n1+4)//5
    for resolved in range(mixed+1):
        for guess0 in range(min(mixed-resolved, n1*percent//100)+1):
            for guess1 in range(min(mixed-resolved-guess0, n0*percent//100)+1):
                if pure0+resolved+guess0 >= goal0 and resolved+guess1 >= goal1:
                    return resolved, guess0, guess1, mixed-resolved-guess0-guess1
    raise ValueError("invalid design")


def main():
    a = json.loads(Path(__file__).with_name("results391.json").read_text("utf8"))
    g = a["by_view"]["full"]
    n0, n1 = (a["rows"]["full.range.role."+r][0] for r in ("q0","q1"))
    if not (g["mixed"] == n1 and g["groups"] == g["ceiling"] == n0
            and g["total"] == n0+n1):
        raise ValueError("not singleton controls and one-to-one pairs")
    for percent in (5, 0):
        v = frontier(n1, n0-n1, percent)
        print(percent, "percent: resolved, guess0, guess1, abstain", *v)


if __name__ == "__main__":
    main()
