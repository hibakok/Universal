"""smoke_e1022b.py — корпус секции 14 на ПЕРЕСОБРАННОМ ядре (LAB/ai).

Вход:  KERNEL/L3-UNIVM/kernel.exe (артефакты E10.2-2 уже записаны
       kernel_test.py) + новый T-E7-37.
Выход: [OK]/[FAIL] по всем проверкам секции 14 (T-E7-09..18, 32..34,
       37) — БЕЗ пересборки (артефакты на диске; фикс-пункт T-E7-09
       сверяет их со свежей сборкой из kernel.wall — потому здесь
       прогоняется вся секция, включая сборку).
Запуск: python3 LAB/ai/smoke_e1022b.py  (из корня репозитория)
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_t_kernel       # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
KERNEL = os.path.join(ROOT, "KERNEL")


def kpath(rel):
    return os.path.join(KERNEL, rel)


def kfile(rel):
    return open(os.path.join(KERNEL, rel), "rb").read()


def kernel_host():
    files = {}
    for root, _dirs, fs in os.walk(KERNEL):
        for f in fs:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, KERNEL).replace(os.sep, "/").lower()
            files[rel] = open(p, "rb").read()
    return files


def main():
    print("=== smoke E10.2-2b: секция 14 на пересобранном ядре ===")

    class _C:
        def __init__(self):
            self.n = 0
            self.fails = []

        def __call__(self, name, ok_, note_=""):
            self.n += 1
            print("[%s] %s  %s" % ("OK" if ok_ else "FAIL", name, note_))
            if not ok_:
                self.fails.append(name)

    chk = _C()
    lab_t_kernel.run(chk, kpath, kfile, kernel_host)
    print("корпус: %d проверок, провалов: %d" % (chk.n, len(chk.fails)))
    return 0 if not chk.fails else 1


if __name__ == "__main__":
    sys.exit(main())
