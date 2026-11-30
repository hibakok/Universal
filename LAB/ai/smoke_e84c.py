"""smoke_e84c.py — дымовая проверка str_find E8.4c (LAB/ai).

Вход:  — (использует LAB/py: оракул UNIVM + оракул L4 + реальные
         байты KERNEL/L4-LIB/lib_s.uva).
Выход: [OK]/[FAIL] по каждой проверке; код 0/1.
Функция: быстрый (секунды) прогон ДО включения в батарею:
         (1) оракул lab_l4.str_find == якорям FIND;
         (2) диффтест: программа с РЕАЛЬНОЙ lib_s.uva сверяет все
             якоря FIND (r1 = смещение, консоль пуста, ловушек нет);
         (3) сверка якорей с Python-эталоном (первый байт ==
             искомому или NUL — независимый счёт).
Запуск: python3 LAB/ai/smoke_e84c.py  (из корня репозитория)
"""
import os
import sys

sys.path.insert(0, os.path.join("LAB", "py"))

import lab_l4 as L                       # noqa: E402
import lab_splice                        # noqa: E402
import lab_vm                            # noqa: E402
from lab_l4_cases import FIND             # noqa: E402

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


def _py_find(a, b):
    """Независимый эталон: смещение первого байта == b (AND 255) или NUL."""
    bb = b & 0xFF
    for i, x in enumerate(a):
        if x == 0 or x == bb:
            return i
    return len(a)


def main():
    bad = []

    # (1) оракул == якорям
    for a, b, want in FIND:
        got = L.str_find(a, b)
        if got != want:
            bad.append("оракул %r/%#x: %d != %d" % (a, b, got, want))
    print("[%s] оракул str_find == якорям FIND (%d)"
          % ("OK" if not bad else "FAIL", len(FIND)))

    # (2) диффтест: реальная lib_s.uva на всех якорях
    bad2 = []
    for a, b, want in FIND:
        hexa = " ".join("%02X" % x for x in a)
        prog = (
            ".mem %d\n"
            ".data %s\n"
            "const r1, 0\n"
            "const r2, %d\n"
            "call lib_str_find\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
        ) % (_MEM, hexa, b)
        r = _run(prog)
        if r.trap != 0 or r.exit_code != 0 or r.regs[1] != want \
                or r.console != b"":
            bad2.append("%r/%#x: trap=%d find=%d != %d console=%r"
                        % (a, b, r.trap, r.regs[1], want, r.console))
    print("[%s] диффтест str_find: реальная lib_s.uva == якорям (%d)"
          % ("OK" if not bad2 else "FAIL", len(FIND)))
    bad += bad2

    # (3) якоря == Python-эталон (независимый счёт)
    bad3 = []
    for a, b, want in FIND:
        ref = _py_find(a, b)
        if ref != want:
            bad3.append("якорь %r/%#x: эталон %d != %d"
                        % (a, b, ref, want))
    print("[%s] якоря FIND == Python-эталону (независимый счёт)"
          % ("OK" if not bad3 else "FAIL"))
    bad += bad3

    if bad:
        print("ПРОВАЛЫ:")
        for b in bad:
            print("  -", b)
        return 1
    print("ИТОГ: дым E8.4c — все проверки OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
