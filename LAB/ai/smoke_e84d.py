"""smoke_e84d.py — дымовая проверка str_cpy E8.4d (LAB/ai).

Вход:  — (использует LAB/py: оракул UNIVM + оракул L4 + реальные
         байты KERNEL/L4-LIB/lib_s.uva).
Выход: [OK]/[FAIL] по каждой проверке; код 0/1.
Функция: быстрый (секунды) прогон ДО включения в батарею:
         (1) оракул lab_l4.str_cpy == якорям CPYS (len + копия
             dst-зоны len+1 байт);
         (2) диффтест: программа с РЕАЛЬНОЙ lib_s.uva сверяет все
             якоря CPYS (r1 = len, копия в RAM, консоль пуста,
             ловушек нет; сверка ПО ВСЕЙ RAM против модели оракула);
         (3) сверка якорей с Python-эталоном (независимый «байт
             читается до записи» — трассировка копии).
Запуск: python3 LAB/ai/smoke_e84d.py  (из корня репозитория)
"""
import os
import sys

sys.path.insert(0, os.path.join("LAB", "py"))

import lab_l4 as L                       # noqa: E402
import lab_splice                        # noqa: E402
import lab_vm                            # noqa: E402
from lab_l4_cases import CPYS            # noqa: E402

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


def _py_cpy(s, dst):
    """Независимый эталон: копия до первого нуля, «чтение ДО записи»."""
    ram = bytearray(256)
    ram[0:len(s)] = s
    n = 0
    while True:
        b = ram[0 + n] & 0xFF
        ram[dst + n] = b
        if b == 0:
            break
        n += 1
    return n, bytes(ram[dst:dst + n + 1])


def main():
    bad = []

    # (1) оракул == якорям
    for s, dst, want_copy, want_len in CPYS:
        m = bytearray(_MEM)
        m[0:len(s)] = s
        got = L.str_cpy(m, dst, 0)
        if got != want_len or bytes(m[dst:dst + got + 1]) != want_copy:
            bad.append("оракул %r/%d: len=%d != %d copy=%r != %r"
                       % (s, dst, got, want_len,
                          bytes(m[dst:dst + got + 1]), want_copy))
    print("[%s] оракул str_cpy == якорям CPYS (%d)"
          % ("OK" if not bad else "FAIL", len(CPYS)))

    # (2) диффтест: реальная lib_s.uva на всех якорях — сверка ПО ВСЕЙ
    # RAM (эффект кирпича — в памяти, как у ветви M; консоль пуста)
    bad2 = []
    for s, dst, want_copy, want_len in CPYS:
        hexa = " ".join("%02X" % x for x in s)
        prog = (
            ".mem %d\n"
            ".data %s\n"                # строка -> RAM[0..)
            "const r1, 0\n"             # src = 0
            "const r2, %d\n"           # dst
            "call lib_str_cpy\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
        ) % (_MEM, hexa, dst)
        r = _run(prog)
        m = bytearray(_MEM)
        m[0:len(s)] = s
        want = L.str_cpy(m, dst, 0)     # модель оракула на ВСЕЙ RAM
        if r.trap != 0 or r.exit_code != 0 or r.regs[1] != want \
                or r.console != b"" \
                or bytes(r.mem[0:_MEM]) != bytes(m[0:_MEM]):
            bad2.append("%r/%d: trap=%d len=%d != %d ram_eq=%s"
                        % (s, dst, r.trap, r.regs[1], want,
                           bytes(r.mem[0:_MEM]) == bytes(m[0:_MEM])))
    print("[%s] диффтест str_cpy: реальная lib_s.uva == оракулу на ВСЕЙ "
          "RAM (%d)" % ("OK" if not bad2 else "FAIL", len(CPYS)))
    bad += bad2

    # (3) якоря == Python-эталон (независимая трассировка копии)
    bad3 = []
    for s, dst, want_copy, want_len in CPYS:
        ref_len, ref_copy = _py_cpy(s, dst)
        if ref_len != want_len or ref_copy != want_copy:
            bad3.append("якорь %r/%d: эталон %d/%r != %d/%r"
                        % (s, dst, ref_len, ref_copy, want_len,
                           want_copy))
    print("[%s] якоря CPYS == Python-эталону (независимая трассировка)"
          % ("OK" if not bad3 else "FAIL"))
    bad += bad3

    if bad:
        print("ПРОВАЛЫ:")
        for b in bad:
            print("  -", b)
        return 1
    print("ИТОГ: дым E8.4d — все проверки OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
