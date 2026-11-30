"""smoke_e84b.py — дымовая проверка str_eq E8.4b (LAB/ai).

Вход:  — (использует LAB/py: оракул UNIVM + оракул L4 + реальные
         байты KERNEL/L4-LIB/lib_s.uva).
Выход: [OK]/[FAIL] по каждой проверке; код 0/1.
Функция: быстрый (секунды) прогон ДО включения в батарею:
         (1) оракул lab_l4.str_eq == якорям EQ;
         (2) диффтест: программа с РЕАЛЬНОЙ lib_s.uva сверяет все
             пары якорей EQ (r1 = 1/0, консоль пуста, ловушек нет);
         (3) сверка якорей с Python-эталоном (== на слайсах до NUL —
             независимый счёт, прецедент "%02X" дыма E10.1).
Запуск: python3 LAB/ai/smoke_e84b.py  (из корня репозитория)
"""
import os
import sys

sys.path.insert(0, os.path.join("LAB", "py"))

import lab_l4 as L                       # noqa: E402
import lab_splice                        # noqa: E402
import lab_vm                            # noqa: E402
from lab_l4_cases import EQ              # noqa: E402

_ROOT = "projects/demo/demo.uva"
_LIB_S = "projects/demo/../../KERNEL/L4-LIB/lib_s.uva"
_MEM = 4096


def _kfile(rel):
    return open(os.path.join("KERNEL", rel), "rb").read()


def _run(prog):
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_S: _kfile("L4-LIB/lib_s.uva")}
    flat = lab_splice.splice(_ROOT, host).decode("utf-8")
    return lab_vm.run_asm(flat)


def _py_eq(a, b):
    """Независимый эталон: равенство видимых частей (до NUL)."""
    la = a.index(0) if 0 in a else len(a)
    lb = b.index(0) if 0 in b else len(b)
    return 1 if (la == lb and a[:la] == b[:lb]) else 0


def main():
    bad = []

    # (1) оракул == якорям
    for a, b, want in EQ:
        got = L.str_eq(a, b)
        if got != want:
            bad.append("оракул %r/%r: %d != %d" % (a, b, got, want))
    print("[%s] оракул str_eq == якорям EQ (%d)"
          % ("OK" if not bad else "FAIL", len(EQ)))

    # (2) диффтест: реальная lib_s.uva на всех парах якорей
    bad2 = []
    for a, b, want in EQ:
        hexa = " ".join("%02X" % x for x in (a + b"\x00"))
        hexb = " ".join("%02X" % x for x in (b + b"\x00"))
        prog = (
            ".mem %d\n"
            ".data %s\n"
            ".data %s\n"
            "const r1, 0\n"
            "const r2, %d\n"
            "call lib_str_eq\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
        ) % (_MEM, hexa, hexb, len(a) + 1)
        r = _run(prog)
        if r.trap != 0 or r.exit_code != 0 or r.regs[1] != want \
                or r.console != b"":
            bad2.append("%r/%r: trap=%d eq=%d != %d console=%r"
                        % (a, b, r.trap, r.regs[1], want, r.console))
    print("[%s] диффтест str_eq: реальная lib_s.uva == якорям (%d пар)"
          % ("OK" if not bad2 else "FAIL", len(EQ)))
    bad += bad2

    # (3) якоря == Python-эталон (независимый счёт)
    bad3 = []
    for a, b, want in EQ:
        ref = _py_eq(a, b)
        if ref != want:
            bad3.append("якорь %r/%r: эталон %d != %d" % (a, b, ref, want))
    print("[%s] якоря EQ == Python-эталону (независимый счёт)"
          % ("OK" if not bad3 else "FAIL"))
    bad += bad3

    if bad:
        print("ПРОВАЛЫ:")
        for b in bad:
            print("  -", b)
        return 1
    print("ИТОГ: дым E8.4b — все проверки OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
