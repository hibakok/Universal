"""smoke_e101.py — дым HEXDUMP (срез E10.1): проект через ОРАКУЛ.

Шаги: (1) splice-оракул склеивает hexdump.uva (как ядро быстрой батареи
делает для banner/fib — полный круг инструментами делает T-P-03 батареи
уже на реальных инструментах); (2) lab_vm.assemble + Machine гоняет
программу; (3) вывод сверяется с НЕЗАВИСИМЫМ ожиданием (эталон
формируется прямо здесь, "%X" Python — как якоря HEX E8.4a).

Использование: python3 LAB/ai/smoke_e101.py  (из корня репозитория).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "py"))

import lab_splice                       # noqa: E402
import lab_vm                           # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


def expected():
    """Независимый эталон: 2 строки по 16 байт (0..15 образец, 16..31 нули)."""
    data = b"UNIVERSAL\x00\r\nDUMP"          # RAM[0..16) — как .data
    assert len(data) == 16
    out = b""
    for base in (0, 16):
        out += ("%X" % base).encode("ascii") + b":"
        for j in range(16):
            b = data[j] if base == 0 else 0
            out += b" " + ("%02X" % b).encode("ascii")
        out += b"\r\n"
    return out


def _host():
    """Виртуальная ФС склейки (как _host в lab_t_prj.py): проект + части L4."""
    files = {"projects/hexdump/hexdump.uva":
             open(os.path.join(ROOT, "PROJECTS/hexdump/hexdump.uva"),
                  "rb").read()}
    for b in "cn":
        p = os.path.join(ROOT, "KERNEL/L4-LIB/lib_%s.uva" % b)
        files["projects/hexdump/../../KERNEL/L4-LIB/lib_%s.uva" % b] = \
            open(p, "rb").read()
    return files


def main():
    flat = lab_splice.splice("projects/hexdump/hexdump.uva", _host())
    up = lab_vm.assemble(flat.decode("utf-8"))            # .UP
    r = lab_vm.run_up(up)                                 # разбор + исполнение
    want = expected()
    ok = r.console == want and r.exit_code == 0 and r.trap == 0
    print("console:")
    print(r.console.decode("ascii", "replace"))
    print("steps=%d exit=%d trap=%d" % (r.steps, r.exit_code, r.trap))
    if not ok:
        print("WANT:")
        print(want.decode("ascii", "replace"))
    print("SMOKE E10.1:", "OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
