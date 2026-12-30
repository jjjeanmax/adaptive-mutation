"""Only the incident-level data given in the four named decisions. No pseudo-events."""
from datetime import date
from math import comb


def main():
    first = (date(2020, 2, 17), date(2020, 3, 4))
    found = date(2020, 3, 6)
    days = [(found-d).days for d in first]
    regenerated = 427
    to = sum(range(1, regenerated+1))
    excess = to-regenerated
    a, b = 179, 66
    incorrect = a + b - 1
    recovered = 178 + b - 1
    if not (days == [18, 2] and to == 91378 and excess == comb(427, 2) == 90951
            and 1+29+13 == 43 and incorrect == 244 and recovered == 243):
        raise ValueError("published counts")
    print("Teaching Council: 323 emails in total. Alert to discovery (date differences)", days)
    print("Option Gift: reconstructed To positions", to, "extra", excess,
          "messages with extra destinations", regenerated-1)
    print("SAP Asia: 1 own only, 29 mixed, 13 no delivery. No complete assignment matrix.")
    print("AIA: incorrect", incorrect, "retrieved unopened", recovered, "lost", incorrect-recovered)


if __name__ == "__main__":
    main()
