"""smoke_e84a.py — дымовая проверка hex-кирпичей E8.4a (LAB/ai).

Вход:  — (использует LAB/py: оракул UNIVM + оракул L4 + реальные
         байты KERNEL/L4-LIB/lib_n.uva и lib_c.uva).
Выход: [OK]/[FAIL] по каждой проверке; код 0/1.
Функция: быстрый (секунды) прогон ДО включения в батарею:
         (1) оракул lab_l4.u64_to_hex_rev/print_hex == якорям HEX/HEXP;
         (2) диффтест: программа с РЕАЛЬНОЙ lib_n.uva печатает все
             якоря HEXP (консоль == оракулу), ABI-сентинелы целы,
             sp сбалансирован, буфер N004 == реверс-цифрам якоря HEX;
         (3) композиция hex+dec в одной программе (смешанный вывод).
Запуск: python3 LAB/ai/smoke_e84a.py  (из корня репозитория)
"""
import os
import sys

sys.path.insert(0, os.path.join("LAB", "py"))

import lab_l4 as L                       # noqa: E402
import lab_splice                        # noqa: E402
import lab_vm                            # noqa: E402
from lab_l4_cases import HEX, HEXP       # noqa: E402

_ROOT = "projects/demo/demo.uva"
_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"
_LIB_N = "projects/demo/../../KERNEL/L4-LIB/lib_n.uva"
_MEM = 4096
_SP = 4000
_BUF = 200                               # буфер hex-цифр: RAM[200..216)


def _kfile(rel):
    return open(os.path.join("KERNEL", rel), "rb").read()


def _run(prog):
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_C: _kfile("L4-LIB/lib_c.uva"),
            _LIB_N: _kfile("L4-LIB/lib_n.uva")}
    flat = lab_splice.splice(_ROOT, host).decode("utf-8")
    return lab_vm.run_asm(flat)


def main():
    bad = []

    # (1) оракул == якорям
    for v, rev, ln in HEX:
        got, gotln = L.u64_to_hex_rev(v)
        if got != rev.encode("ascii") or gotln != ln:
            bad.append("N004 %d: %r/%d != %r/%d"
                       % (v, got, gotln, rev, ln))
    for v, want in HEXP:
        if L.print_hex(v) != want.encode("ascii"):
            bad.append("N005 %d: %r != %r"
                       % (v, L.print_hex(v), want))
    print("[%s] оракул N004/N005 == якорям HEX(%d)/HEXP(%d)"
          % ("OK" if not bad else "FAIL", len(HEX), len(HEXP)))

    # (2) диффтест: реальная lib_n.uva печатает все якоря HEXP
    lines = [".mem %d" % _MEM]
    off = 0
    for v, _w in HEXP:
        lines.append(".data " + " ".join(
            "%02X" % b for b in (v & 0xFFFFFFFFFFFFFFFF)
            .to_bytes(8, "little")))
        off += 8
    lines += [
        "const r13, %d" % _SP,
        "const r14, %d" % _MEM,
        "const r5, 5005", "const r6, 5006", "const r7, 5007",
        "const r8, 5008", "const r9, 5009", "const r10, 5010",
        "const r11, 5011", "const r12, 5012", "const r15, 5015",
        "const r5, 8",                    # r5 переиспользуется: шаг (врем. нет)
    ]
    # шаг цикла держим в r6 (сохраняемый, кирпичи его вернут)
    lines += [
        "const r6, 8",                    # шаг
        "const r7, 0",                    # курсор
        "const r8, %d" % (8 * len(HEXP)),  # конец
    ]
    for _i in range(len(HEXP)):
        pass                              # цикл строится ниже вручную
    # тело: ldq r1, [r7]; call lib_print_hex; CRLF; r7 += r6; пока r7 < r8
    lines += [
        "h_loop:",
        "ldq r1, r7+0",
        "const r2, %d" % _BUF,
        "call lib_print_hex",
        "call lib_crlf_out",
        "add r7, r7, r6",
        "lt r9, r7, r8",
        "jnz r9, h_loop",
        "halt 0",
        "!include ../../KERNEL/L4-LIB/lib_c.uva",
        "!include ../../KERNEL/L4-LIB/lib_n.uva",
    ]
    # r5..r8 переиспользованы под шаг/курсор/конец — сентинелы НЕ те:
    # проверяем только r9..r12/r15 как сохранные (r5-r8 затираем сами)
    r = _run("\n".join(lines) + "\n")
    want = b"".join(L.print_hex(v) + L.crlf_out() for v, _w in HEXP)
    anchor = b"".join((s + "\r\n").encode("ascii") for _v, s in HEXP)
    ok2 = (r.trap == 0 and r.exit_code == 0 and r.console == want
           and r.console == anchor and r.regs[13] == _SP
           and r.regs[14] == _MEM
           and r.regs[10] == 5010 and r.regs[11] == 5011
           and r.regs[12] == 5012 and r.regs[15] == 5015)
    if not ok2:
        bad.append("диффтест: trap=%d code=%d console=%r r13=%d"
                   % (r.trap, r.exit_code, r.console[:40], r.regs[13]))
    print("[%s] диффтест N005: реальная lib_n.uva == оракулу == якорю "
          "(%d строк)" % ("OK" if ok2 else "FAIL", len(HEXP)))

    # (3) буфер N004 == реверс-цифрам якоря HEX (последний прогон
    # оставил буфер от печати максимума: FFFFFFFFFFFFFFFF)
    v, rev, ln = HEX[-1]
    buf = bytes(r.mem[_BUF:_BUF + ln])
    ok3 = buf == rev.encode("ascii")
    if not ok3:
        bad.append("буфер N004: %r != %r" % (buf, rev))
    print("[%s] буфер N004 == реверс-цифрам HEX (максимум, %d Б)"
          % ("OK" if ok3 else "FAIL", ln))

    # (4) композиция hex+dec в одной программе: memsize hex-цифрами
    # и то же значение десятичными (смешанный вывод парой кирпичей)
    prog = (
        ".mem %d\n"
        "const r13, %d\n"
        "const r14, %d\n"
        "const r1, %d\n"                 # memsize = 4096 = 0x1000
        "const r2, %d\n"
        "call lib_print_hex\n"           # "1000"
        "const r1, 32\n"
        "call lib_chr_out\n"
        "const r1, %d\n"
        "const r2, %d\n"
        "call lib_print_u64\n"           # "4096"
        "call lib_crlf_out\n"
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
        "!include ../../KERNEL/L4-LIB/lib_n.uva\n"
    ) % (_MEM, _SP, _MEM, _MEM, _BUF, _MEM, _BUF)
    r2 = _run(prog)
    ok4 = r2.trap == 0 and r2.console == b"1000 4096\r\n"
    if not ok4:
        bad.append("композиция: %r" % r2.console)
    print("[%s] композиция: hex + dec одной программой" % ("OK" if ok4
                                                           else "FAIL"))

    if bad:
        print("ПРОВАЛЫ:")
        for b in bad:
            print("  -", b)
        return 1
    print("ИТОГ: дым E8.4a — все проверки OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
