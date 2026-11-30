"""smoke_e1032.py — дым E10.3-2 (подъём hexdb_byte в L4 + команда dump).

Шаги: (1) КИРПИЧ K4-N006 lib_hex_byte через ОРАКУЛ: демо-программа
(lib_c + lib_n, байт грузится ldb из .data — путь sext8 как у
потребителей) для каждого значения — вывод сверен с НЕЗАВИСИМЫМИ
литералами «%02X»; (2) РЕГРЕСС hexdump после рефакторинга на
библиотечный кирпич — вывод == якорю T-P-03 (НЕ меняется: формула
этапа «рефакторинг без потери функциональности»); (3) CONSOLE с
командой dump через ОРАКУЛ UNIVM (lab_vm.run_up с inp — как smoke_
e103.py): дефолтный регион 0..32, аргумент (частичная строка,
NUL-усечение, байты >= 0x80), мультистрока 20 байт (адрес +16),
пустой аргумент (нет строк), EOF-хвост.

Использование: python3 LAB/ai/smoke_e1032.py  (из корня репозитория).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "py"))

import lab_splice                       # noqa: E402
import lab_vm                           # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


def _host(name, branches):
    """Виртуальная ФС склейки (как _host в lab_t_prj.py): проект + части."""
    files = {"projects/%s/%s.uva" % (name, name):
             open(os.path.join(ROOT, "PROJECTS", name, name + ".uva"),
                  "rb").read()}
    for b in branches:
        p = os.path.join(ROOT, "KERNEL/L4-LIB/lib_%s.uva" % b)
        files["projects/%s/../../KERNEL/L4-LIB/lib_%s.uva" % (name, b)] = \
            open(p, "rb").read()
    return files


def _run(files, root, inp=b""):
    """Склейка -> сборка -> прогон оракулом UNIVM (консоль/код/ловушка)."""
    flat = lab_splice.splice(root, files)
    up = lab_vm.assemble(flat.decode("utf-8"))
    return lab_vm.run_up(up, inp=inp)


# (1) кирпич: значение -> НЕЗАВИСИМЫЙ литерал «%02X» (выписаны вручную)
BRICK_CASES = [
    (0x00, b"00", "оба нуля"),
    (0x05, b"05", "ведущий нуль"),
    (0x0A, b"0A", "первая буква в младшей"),
    (0x10, b"10", "перенос разряда"),
    (0x7F, b"7F", "последний ASCII-байт"),
    (0x80, b"80", "байт >= 0x80 (sext8 от ldb)"),
    (0xAB, b"AB", "обе буквы"),
    (0xF0, b"F0", "буква + нуль"),
    (0xFF, b"FF", "максимум байта"),
    (0x1234, b"34", "v AND 255: старшие биты игнорируются"),
]

_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"
_LIB_N = "projects/demo/../../KERNEL/L4-LIB/lib_n.uva"

# (2) регресс hexdump: якорь T-P-03 (вывод НЕ менялся с E10.1)
HEXDUMP_WANT = (b"0: 55 4E 49 56 45 52 53 41 4C 00 0D 0A 44 55 4D 50\r\n"
                b"10: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
                b"\r\n")

# (3) console + dump: (inp, want, что покрывает) — литералы вручную
CONSOLE_CASES = [
    (b"echo HELLO\nexit\n", b"HELLO\r\n", "echo — регресс ядра консоли"),
    (b"dump HELLO\nexit\n", b"260: 48 45 4C 4C 4F\r\n",
     "dump аргумента: частичная строка (5 Б), адрес ABUF 0x260"),
    (b"dump\nexit\n",
     b"0: 65 78 69 74 00 65 63 68 6F 00 64 75 6D 70 00 00\r\n"
     b"10: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump без ' ': дефолтный регион 0..32 (.data + нули), как hexdump"),
    (b"dump \x80\x41\x00X\nexit\n", b"260: 80 41\r\n",
     "NUL усекает аргумент + байт >= 0x80 (sext8)"),
    (b"dump " + b"Z" * 20 + b"\nexit\n",
     b"260: " + b" ".join([b"5A"] * 16) + b"\r\n"
     b"270: 5A 5A 5A 5A\r\n",
     "мультистрока: 16 Б + хвост 4 Б, адрес строки +16 (0x260 -> 0x270)"),
    (b"dump \nexit\n", b"",
     "пустой аргумент после ' ' — пустая область: нет строк (нет вывода)"),
    (b"dump A", b"260: 41\r\n", "EOF-хвост без '\\n' — строка"),
]


def main():
    fails = 0

    # (1) кирпич lib_hex_byte: демо-программа, байт из .data через ldb
    for v, want, title in BRICK_CASES:
        prog = (
            ".mem 4096\n"
            ".data %02X\n"
            "const r13, 4000\n"
            "const r14, 4096\n"
            "const r1, 0\n"
            "ldb r1, r1+0\n"          # r1 = RAM[0] — путь sext8 (как у потребителей)
            "const r2, 200\n"         # буфер цифр (ABI: буфер выделяет вызывающий)
            "call lib_hex_byte\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
            "!include ../../KERNEL/L4-LIB/lib_n.uva\n"
        ) % (v & 0xFF)
        host = {"projects/demo/demo.uva": prog.encode("utf-8"),
                _LIB_C: open(os.path.join(ROOT, "KERNEL/L4-LIB/lib_c.uva"),
                             "rb").read(),
                _LIB_N: open(os.path.join(ROOT, "KERNEL/L4-LIB/lib_n.uva"),
                             "rb").read()}
        r = _run(host, "projects/demo/demo.uva")
        ok = r.console == want and r.exit_code == 0 and r.trap == 0 \
            and r.regs[13] == 4000           # баланс sp: кадр снят
        fails += 0 if ok else 1
        print("%-46s v=0x%-6X out=%-8r %s" % (title, v, r.console,
                                              "OK" if ok else "FAIL"))
        if not ok:
            print("  WANT: %r trap=%d code=%d r13=%d"
                  % (want, r.trap, r.exit_code, r.regs[13]))

    # (2) регресс hexdump: рефакторинг БЕЗ потери функциональности
    r = _run(_host("hexdump", "cn"), "projects/hexdump/hexdump.uva")
    ok = r.console == HEXDUMP_WANT and r.exit_code == 0 and r.trap == 0
    fails += 0 if ok else 1
    print("%-46s out=%dБ %s" % ("hexdump == якорь T-P-03 (регресс)",
                                len(r.console), "OK" if ok else "FAIL"))
    if not ok:
        print("  WANT: %r\n  GOT : %r" % (HEXDUMP_WANT, r.console))

    # (3) console: команда dump (формула этапа «ввод -> дамп» закрыта)
    for inp, want, title in CONSOLE_CASES:
        r = _run(_host("console", "csn"), "projects/console/console.uva",
                 inp=inp)
        ok = r.console == want and r.exit_code == 0 and r.trap == 0
        fails += 0 if ok else 1
        print("%-46s inp=%-24r out=%dБ %s"
              % (title, inp[:22], len(r.console), "OK" if ok else "FAIL"))
        if not ok:
            print("  WANT: %r\n  GOT : %r" % (want, r.console))

    print("SMOKE E10.3-2:", "OK" if not fails else "FAIL (%d)" % fails)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
