"""oracle_round.py — ОРАКУЛЬНЫЙ круг (чистый Python, без эмулятора) для
всех пригодных реальных образцов песочницы (E9.5-3): t.b2/t.peg моста ->
lab_enc -> lab_brick -> тело; lab_pegen.wrap2(тело, t.peg) == ОБРАЗУ
байт-в-байт. Сессия 92 доказала это для w64.exe; здесь — расширение
свидетельства на cli-64/gui-64/t64 ДО инструментального прогона.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_brick                             # noqa: E402
import lab_bridge                            # noqa: E402
import lab_enc                               # noqa: E402
import lab_pegen                             # noqa: E402

IMAGES = {
    "cli-64": "/home/z/.venv/lib/python3.12/site-packages/"
              "setuptools/cli-64.exe",
    "gui-64": "/home/z/.venv/lib/python3.12/site-packages/"
              "setuptools/gui-64.exe",
    "w64": "/home/z/.local/share/uv/python/cpython-3.12.16-linux-x86_64"
           "/gnu/lib/python3.12/site-packages/pip/_vendor/distlib/w64.exe",
    "t64": "/home/z/.local/share/uv/python/cpython-3.12.16-linux-x86_64"
           "/gnu/lib/python3.12/site-packages/pip/_vendor/distlib/t64.exe",
}


def main():
    fails = []
    for name, path in IMAGES.items():
        if not os.path.exists(path):
            print("%-8s SKIP (нет файла)" % name)
            continue
        data = open(path, "rb").read()
        b2, st = lab_bridge.emit_b2_foreign(data)
        peg = lab_bridge.emit_peg_v2(data)
        body = lab_brick.assemble(lab_enc.normalize(b2).encode("utf-8"))
        made = lab_pegen.wrap2(body, peg)
        ok = made == data
        if not ok:
            fails.append(name)
        note = ""
        if not ok and len(made) == len(data):
            for i, (a, b) in enumerate(zip(made, data)):
                if a != b:
                    note = " первая разница @%X: %02X != %02X" % (i, a, b)
                    break
        print("%-8s %6d Б: круг %s (тело %d Б, b2 %d Б, peg %d Б,"
              " M=%d H=%d)%s"
              % (name, len(data), "== образу" if ok else "РАСХОЖДЕНИЕ",
                 len(body), len(b2), len(peg), st["m"], st["h"], note))
    print("итог: %d провалов из %d" % (len(fails), len(IMAGES)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
