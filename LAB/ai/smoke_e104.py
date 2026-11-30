"""smoke_e104.py — дым E10.4 (парсер u64 из hex-строки + dump <hex-адрес>).

Шаги: (1) КИРПИЧ K4-N007 lib_hex_dig через ОРАКУЛ UNIVM: демо-программа
(lib_c + lib_n, байт грузится ldb из .data — путь sext8, как у
потребителей), результат печатается lib_print_u64 — сверка с
НЕЗАВИСИМЫМИ литералами; (2) КИРПИЧ K4-N008 lib_hex_to_u64:
строка в .data, печать значения и длины префикса — литералы вручную
(края: регистр не важен, 16 цифр, ПЕРЕНОС 17-й, стоп внутри, NUL
сразу); (3) CONSOLE с E10.4 через ОРАКУЛ UNIVM (как smoke_e103.py):
регресс echo/dump-дефолт + новые сценарии dump <hex-адрес> (буквы
адреса, LBUF липкий хвост, ABUF по адресу, строчные + клэмп последней
строки, вне RAM / не число / пусто — '?').

Использование: python3 LAB/ai/smoke_e104.py  (из корня репозитория).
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


# (1) кирпич hex_dig: байт -> литерал 0..15|16 (выписаны вручную)
DIG_CASES = [
    (0x30, b"0\r\n", "'0' — край цифр"),
    (0x39, b"9\r\n", "'9' — верх цифр"),
    (0x41, b"10\r\n", "'A' — первая буква"),
    (0x46, b"15\r\n", "'F' — максимум"),
    (0x61, b"10\r\n", "'a' — строчная (маска 223)"),
    (0x66, b"15\r\n", "'f' — строчная максимум"),
    (0x3A, b"16\r\n", "':' — между '9' и 'A'"),
    (0x47, b"16\r\n", "'G' — за 'F'"),
    (0x00, b"16\r\n", "NUL — не цифра (парсер стоп)"),
    (0xFF, b"16\r\n", "байт >= 0x80 (sext8 — отрицательный)"),
]

_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"
_LIB_N = "projects/demo/../../KERNEL/L4-LIB/lib_n.uva"

# (2) кирпич hex_to_u64: строка -> (значение, длина префикса) — литералы
# вручную; печать: значение + CRLF + длина + CRLF
HEXU_CASES = [
    (b"0\x00", b"0\r\n1\r\n", "один нуль"),
    (b"f\x00", b"15\r\n1\r\n", "строчная буква"),
    (b"260\x00", b"608\r\n3\r\n", "адрес ABUF консоли (0x260)"),
    (b"DEADBEEF\x00", b"3735928559\r\n8\r\n", "легаси-слово (заглавные)"),
    (b"deadbeef\x00", b"3735928559\r\n8\r\n", "строчные — то же значение"),
    (b"FFFFFFFFFFFFFFFF\x00", b"18446744073709551615\r\n16\r\n",
     "16 цифр — максимум u64"),
    (b"10000000000000000\x00", b"0\r\n17\r\n",
     "ПЕРЕНОС: 17-я цифра теряется (mod 2^64)"),
    (b"12G\x00", b"18\r\n2\r\n", "стоп внутри: префикс '12', 'G' — не hex"),
    (b"\x00TAIL", b"0\r\n0\r\n", "NUL сразу — нет цифр"),
    (b"AB\x00CD", b"171\r\n2\r\n", "хвост за NUL невидим (0xAB = 171)"),
]

# (3) console с E10.4: (inp, want, что покрывает) — литералы вручную
CONSOLE_CASES = [
    (b"echo UNIVERSAL\nexit\n", b"UNIVERSAL\r\n",
     "echo — регресс ядра консоли"),
    (b"dump\nexit\n",
     b"0: 65 78 69 74 00 65 63 68 6F 00 64 75 6D 70 00 00\r\n"
     b"10: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump без ' ': дефолтный регион 0..32 (регресс E10.3-2)"),
    (b"dump A\nexit\n",
     b"A: 64 75 6D 70 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
     b"1A: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump <буква>: адрес 0xA — хвост .data «dump\\0» + нули; перенос"
     " адреса строки A -> 1A"),
    (b"echo UNIVERSAL\ndump 200\nexit\n",
     b"UNIVERSAL\r\n"
     b"200: 64 75 6D 70 00 32 30 30 00 45 52 53 41 4C 00 00\r\n"
     b"210: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump 200: LBUF — «dump\\0 200\\0» (граница слова ' ' -> NUL"
     " ТОКЕНИЗАТОРОМ) + ЛИПКИЙ хвост «ERSAL\\0» от строки «echo UNIVERSAL»"
     " (длиннее)"),
    (b"echo HELLO\ndump 260\nexit\n",
     b"HELLO\r\n"
     b"260: 48 45 4C 4C 4F 00 00 00 00 00 00 00 00 00 00 00\r\n"
     b"270: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump 260: ABUF — «HELLO\\0» от echo (рабочее состояние сессии;"
     " с E10.4 dump сам ABUF не пишет)"),
    (b"dump 300\nexit\n",
     b"300: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
     b"310: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump 300: нулевой регион — адрес пробрасывается в вывод"),
    (b"dump ff0\nexit\n",
     b"FF0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n",
     "dump ff0: СТРОЧНЫЕ цифры + КЛЭМП конца (v+32 > 4096 -> одна"
     " строка 16 Б; адрес в выводе — ЗАГЛАВНЫЙ print_hex)"),
    (b"dump FFFFFFFFFFFFFFFF\nexit\n", b"?\r\n",
     "dump FFFFFFFFFFFFFFFF: вне RAM — беззнаковый гвард (v >> 12),"
     " не ловушка 3"),
    (b"dump 12G\nexit\n", b"?\r\n",
     "dump 12G: не всё число (n=2 != len=3) — '?'"),
    (b"dump G\nexit\n", b"?\r\n",
     "dump G: нет цифр (n=0) — '?'"),
    (b"dump HELLO\nexit\n", b"?\r\n",
     "dump HELLO: семантика E10.3-2 (дамп байтов аргумента) снята —"
     " не число, '?'"),
    (b"dump \nexit\n", b"?\r\n",
     "dump с пустым аргументом: n=0 — '?' (было: нет строк)"),
]


def main():
    fails = 0

    # (1) кирпич lib_hex_dig: байт из .data через ldb (путь sext8),
    # результат печатается lib_print_u64
    for v, want, title in DIG_CASES:
        prog = (
            ".mem 4096\n"
            ".data %02X\n"
            "const r13, 4000\n"
            "const r14, 4096\n"
            "const r1, 0\n"
            "ldb r1, r1+0\n"          # r1 = RAM[0] — путь sext8
            "call lib_hex_dig\n"
            "mov r5, r1\n"            # результат в сохраняемый r5
            "const r2, 200\n"
            "mov r1, r5\n"
            "call lib_print_u64\n"
            "call lib_crlf_out\n"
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
            and r.regs[13] == 4000           # баланс sp: кадр не нужен
        fails += 0 if ok else 1
        print("%-52s v=0x%-4X out=%-14r %s" % (title, v, r.console,
                                                "OK" if ok else "FAIL"))
        if not ok:
            print("  WANT: %r trap=%d code=%d r13=%d"
                  % (want, r.trap, r.exit_code, r.regs[13]))

    # (2) кирпич lib_hex_to_u64: строка в .data, печать v и n
    for data, want, title in HEXU_CASES:
        prog = (
            ".mem 4096\n"
            ".data %s\n"
            "const r13, 4000\n"      # sp — кадр кирпича [sp-24, sp)
            "const r14, 4096\n"
            "const r1, 0\n"
            "call lib_hex_to_u64\n"   # r1 = v, r2 = n
            "mov r5, r1\n"            # v — в сохраняемый r5
            "mov r6, r2\n"            # n — в сохраняемый r6
            "mov r1, r5\n"
            "const r2, 200\n"
            "call lib_print_u64\n"
            "call lib_crlf_out\n"
            "mov r1, r6\n"
            "const r2, 200\n"
            "call lib_print_u64\n"
            "call lib_crlf_out\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
            "!include ../../KERNEL/L4-LIB/lib_n.uva\n"
        ) % " ".join("%02X" % b for b in data)
        host = {"projects/demo/demo.uva": prog.encode("utf-8"),
                _LIB_C: open(os.path.join(ROOT, "KERNEL/L4-LIB/lib_c.uva"),
                             "rb").read(),
                _LIB_N: open(os.path.join(ROOT, "KERNEL/L4-LIB/lib_n.uva"),
                             "rb").read()}
        r = _run(host, "projects/demo/demo.uva")
        ok = r.console == want and r.exit_code == 0 and r.trap == 0 \
            and r.regs[13] == 4000           # баланс sp: кадр снят
        fails += 0 if ok else 1
        print("%-52s out=%-26r %s" % (title, r.console[:26],
                                      "OK" if ok else "FAIL"))
        if not ok:
            print("  WANT: %r trap=%d code=%d r13=%d"
                  % (want, r.trap, r.exit_code, r.regs[13]))

    # (3) console: dump <hex-адрес> (консоль — отладчик памяти)
    for inp, want, title in CONSOLE_CASES:
        r = _run(_host("console", "csn"), "projects/console/console.uva",
                 inp=inp)
        ok = r.console == want and r.exit_code == 0 and r.trap == 0
        fails += 0 if ok else 1
        print("%-52s out=%dБ %s" % (title, len(r.console),
                                    "OK" if ok else "FAIL"))
        if not ok:
            print("  WANT: %r\n  GOT : %r" % (want, r.console))

    print("SMOKE E10.4:", "OK" if not fails else "FAIL (%d)" % fails)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
