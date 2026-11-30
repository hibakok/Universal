"""smoke_e1022.py — дым порта клавиатуры E10.2-2 (LAB/ai; до батареи).

Вход:  KERNEL/L3-UNIVM/kernel.wall (+ части; stdin-порт E10.2-2).
Выход: [OK]/[FAIL]: (1) splice + компиляция оракулом WALL (синтаксис
       новых кирпичей get_kbd/op_ldb окна+1/+2 — до тяжёлой пересборки);
       (2) прогон smoke-программ клавиатуры СТАРЫМ kernel.exe с stdin
       эмулятора: KEYW (запись игнор) и эхо KEY_VM на пустом stdin —
       старое ядро обязано дать v0-резерв (0/пусто) — проверка того,
       что stdin-механика эмулятора не ломает старое поведение.
Запуск: python3 LAB/ai/smoke_e1022.py  (из корня репозитория)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_l2            # noqa: E402
import lab_splice        # noqa: E402
import lab_run           # noqa: E402
import lab_vm            # noqa: E402
import lab_t_vm_corpus as corpus   # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
KERNEL = os.path.join(ROOT, "KERNEL")


def main():
    print("=== smoke E10.2-2: клавиатура в kernel.exe (stdin) ===")
    # (1) синтаксис: splice + оракул WALL на изменённом kernel.wall
    files = {}
    for root, _dirs, fs in os.walk(KERNEL):
        for f in fs:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, KERNEL).replace(os.sep, "/").lower()
            files[rel] = open(p, "rb").read()
    try:
        flat = lab_splice.splice("L3-UNIVM/kernel.wall", files)
        b2 = lab_l2.compile_wall(flat.decode("latin1"))
        print("[OK] оракул WALL компилирует kernel.wall (%d байт b2)"
              % len(b2))
    except Exception as e:                       # noqa: BLE001
        print("[FAIL] компиляция: %r" % (e,))
        return 1

    # (2) старое ядро + stdin-механика эмулятора: v0-резерв
    exe = os.path.join(KERNEL, "L3-UNIVM", "kernel.exe")
    keyw = lab_vm.assemble(corpus.KEYW_VM)       # запись игнор, вход пуст
    o = lab_vm.run_up(keyw, inp=b"")
    r = lab_run.run_kv(exe, ["t.up"], {"t.up": keyw}, stdin=b"")
    ok = (r.stdout == o.console and r.exit_code == o.exit_code)
    print("[%s] старое ядро KEYW на пустом stdin: %r код=%s (оракул %r)"
          % ("OK" if ok else "FAIL", r.stdout[:20], r.exit_code,
             o.console[:20]))
    if not ok:
        return 1
    print("smoke: синтаксис и v0-резерв зелёные; пересборка — ядро "
          "kernel_test.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
