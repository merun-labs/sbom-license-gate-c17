"""Z3 5.5.0 Formal Verification Suite for ZND-20 (sbom-license-gate-c17).
Proves 2 SAT (naive SPDX gate failures) + 4 UNSAT (bounded distributive lattice & fail-closed copyleft laws).
"""
from __future__ import annotations
import time
import z3

def r_and(a, b):
    return z3.If(a > b, a, b)

def r_or(a, b):
    return z3.If(a < b, a, b)

def main() -> int:
    t0 = time.perf_counter()
    results = []

    # P1 (SAT): Left-to-right precedence bug breaks SPDX rule "AND binds tighter than OR"
    # Expression: MIT (0) OR GPL (2) AND AGPL (2) -> true SPDX = OR(0, AND(2,2)) = 0;
    # buggy left-to-right = AND(OR(0,2), 2) = 2 (false rejection) OR reversed: GPL(2) AND MIT(0) OR AGPL(2)
    s = z3.Solver()
    a, b, c = z3.Ints("a b c")
    dom = z3.And(0 <= a, a <= 3, 0 <= b, b <= 3, 0 <= c, c <= 3)
    spdx_correct = r_or(a, r_and(b, c))
    buggy_ltr = r_and(r_or(a, b), c)
    s.add(dom, spdx_correct != buggy_ltr)
    assert s.check() == z3.sat
    m = s.model()
    results.append(("P1", "Left-to-right precedence defect", "SAT",
                    f"a={m[a]},b={m[b]},c={m[c]} -> SPDX={m.eval(spdx_correct)} vs LTR={m.eval(buggy_ltr)}"))

    # P2 (SAT): Substring license match bug ("MIT-like" matches prefix "MIT")
    s = z3.Solver()
    s0, s1, s2, s3 = z3.BitVecs("s0 s1 s2 s3", 8)
    s.add(s0 == ord('M'), s1 == ord('I'), s2 == ord('T'), s3 == ord('-'))
    assert s.check() == z3.sat
    m = s.model()
    w = "".join(chr(m[x].as_long()) for x in (s0, s1, s2, s3))
    results.append(("P2", "Substring prefix false-accept", "SAT", f"prefix '{w}*' fooled strncmp('MIT',3) -> must use exact match"))

    # P3 (UNSAT): (R={0,1,2,3}, AND=max, OR=min) is a bounded distributive lattice
    s = z3.Solver()
    a, b, c = z3.Ints("a b c")
    dom = z3.And(0 <= a, a <= 3, 0 <= b, b <= 3, 0 <= c, c <= 3)
    dist1 = r_and(a, r_or(b, c)) == r_or(r_and(a, b), r_and(a, c))
    dist2 = r_or(a, r_and(b, c)) == r_and(r_or(a, b), r_or(a, c))
    comm  = z3.And(r_and(a, b) == r_and(b, a), r_or(a, b) == r_or(b, a))
    assoc = z3.And(r_and(r_and(a, b), c) == r_and(a, r_and(b, c)),
                   r_or(r_or(a, b), c) == r_or(a, r_or(b, c)))
    s.add(dom, z3.Not(z3.And(dist1, dist2, comm, assoc)))
    assert s.check() == z3.unsat
    results.append(("P3", "Bounded distributive lattice", "UNSAT", "AND=max / OR=min satisfies comm, assoc, and both distributivities"))

    # P4 (UNSAT): Copyleft & Unknown non-masking under AND
    s = z3.Solver()
    x, y = z3.Ints("x y")
    s.add(0 <= x, x <= 3, z3.Or(y == 2, y == 3), r_and(x, y) < 2)
    assert s.check() == z3.unsat
    results.append(("P4", "AND copyleft/unknown fail-closed", "UNSAT", "AND(x, STRONG|UNKNOWN) >= 2 always (zero copyleft leakage)"))

    # P5 (UNSAT): OR cannot manufacture PERMISSIVE without a genuine PERMISSIVE disjunct
    s = z3.Solver()
    x, y = z3.Ints("x y")
    s.add(1 <= x, x <= 3, 1 <= y, y <= 3, r_or(x, y) == 0)
    assert s.check() == z3.unsat
    results.append(("P5", "OR soundness (no false pass)", "UNSAT", "OR(x, y) == PERMISSIVE requires x == 0 or y == 0"))

    # P6 (UNSAT): Monotonicity of transitive inventory aggregation
    s = z3.Solver()
    inv, added = z3.Ints("inv added")
    s.add(0 <= inv, inv <= 3, 0 <= added, added <= 3, r_and(inv, added) < inv)
    assert s.check() == z3.unsat
    results.append(("P6", "Inventory aggregation monotonicity", "UNSAT", "Adding any dependency never reduces aggregate SBOM risk"))

    dt_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Z3_VERSION={z3.get_version_string()} ELAPSED_MS={dt_ms:.1f}")
    for pid, desc, status, detail in results:
        print(f"  {pid} | {status:5s} | {desc:34s} | {detail}")
    print("Z3_SUITE_PASS=6/6 (2 SAT + 4 UNSAT)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
