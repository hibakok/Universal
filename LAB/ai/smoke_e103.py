"""smoke_e103.py — дым CONSOLE (срез E10.3-1): проект через ОРАКУЛ.

Шаги: (1) splice-оракул склеивает console.uva (!include ветвей C+S —
как _host в lab_t_prj.py); (2) lab_vm.assemble + lab_vm.run_up с
ВХОДНЫМ ПОТОКОМ inp (E10.2-1: параметр оракула — как stdin у ядра);
(3) вывод сверяется с НЕЗАВИСИМЫМИ ожиданиями (литералы выписаны
вручную из контракта программы — как якоря T-PROJECTS.md).

Использование: python3 LAB/ai/smoke_e103.py  (из корня репозитория).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "py"))

import lab_splice                       # noqa: E402
import lab_vm                           # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

# (inp, want, что покрывает) — ожидания выписаны ВРУЧНУЮ по контракту:
CASES = [
    (b"echo HELLO\nexit\n", b"HELLO\r\n", "echo с аргументом"),
    (b"echo\nexit\n", b"\r\n", "echo без ' ' — пустой аргумент"),
    (b"junk\nexit\n", b"?\r\n", "неизвестная команда"),
    (b"\nexit\n", b"?\r\n", "пустая строка — неизвестное слово"),
    (b"echo TAIL", b"TAIL\r\n", "EOF-хвост без '\\n' — строка"),
    (b"", b"", "пустой ввод: EOF на пустой строке — тихий halt"),
    (b"exit\necho NO\n", b"", "exit: ввод после не потребляется"),
    (b"echo \x80\x41\x00X\nexit\n", b"\x80A\r\n",
     "NUL в строке + байт >= 0x80 (sext8)"),
]


def _host():
    """Виртуальная ФС склейки (как _host в lab_t_prj.py): проект + части L4."""
    files = {"projects/console/console.uva":
             open(os.path.join(ROOT, "PROJECTS/console/console.uva"),
                  "rb").read()}
    for b in "cs":
        p = os.path.join(ROOT, "KERNEL/L4-LIB/lib_%s.uva" % b)
        files["projects/console/../../KERNEL/L4-LIB/lib_%s.uva" % b] = \
            open(p, "rb").read()
    return files


def main():
    flat = lab_splice.splice("projects/console/console.uva", _host())
    up = lab_vm.assemble(flat.decode("utf-8"))            # .UP
    fails = 0
    for inp, want, title in CASES:
        r = lab_vm.run_up(up, inp=inp)
        ok = r.console == want and r.exit_code == 0 and r.trap == 0
        fails += 0 if ok else 1
        print("%-38s inp=%-28r out=%r steps=%d exit=%d trap=%d %s"
              % (title, inp[:26], r.console, r.steps, r.exit_code,
                 r.trap, "OK" if ok else "FAIL"))
        if not ok:
            print("  WANT: %r" % want)
    print("SMOKE E10.3-1:", "OK" if not fails else "FAIL (%d)" % fails)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
