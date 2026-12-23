"""Generate the S2 plan.csv from the pre-registered condition table.

Usage: python3 s2_plan.py OUT_PLAN_CSV [OUT_PILOTS_CSV]
Prints the row count, per-phase and per-condition counts and the SHA-256.
The reviewer regenerates the plan independently and compares the SHA-256."""
import hashlib
import sys
from collections import Counter

import s2_conditions


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    rows = s2_conditions.write_plan(argv[1])
    digest = hashlib.sha256(open(argv[1], "rb").read()).hexdigest()
    print(f"rows {len(rows)}")
    for phase, n in sorted(Counter(r["phase"] for r in rows).items()):
        print(f"  {phase}: {n}")
    print("conditions " + " ".join(f"{c}={n}" for c, n in sorted(Counter(r["condition_id"] for r in rows).items())))
    print(f"sha256 {digest}")
    if len(argv) == 3:
        pilots = s2_conditions.write_pilots(argv[2])
        print(f"pilots {len(pilots)} " + " ".join(f"{c}={n}" for c, n in sorted(Counter(r["pilot_class"] for r in pilots).items())))
        print(f"pilots sha256 {hashlib.sha256(open(argv[2], 'rb').read()).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
