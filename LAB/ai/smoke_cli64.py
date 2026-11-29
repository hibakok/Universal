"""smoke_cli64.py — быстрый замер (E9.5-3): ОДИН прогон bridge.exe
(артефакт репозитория, с портом isfg E9.5-3b) под эмулятором lab_run
на реальном mingw-образце cli-64.exe: факт-строка + t.b2 + t.peg
== оракулу; замер шагов/времени для оценки полного круга.
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_bridge                            # noqa: E402
import lab_run                                # noqa: E402
import lab_t_bridge_corpus as K               # noqa: E402

ROOT = os.path.join(os.path.dirname(HERE), "..")
IMG = ("/home/z/.venv/lib/python3.12/site-packages/"
       "setuptools/cli-64.exe")


def main():
    data = open(IMG, "rb").read()
    want_fact = K.foreign_line(data)
    want_b2, _st = lab_bridge.emit_b2_foreign(data)
    want_peg = lab_bridge.emit_peg_v2(data)
    print("образец %d Б: b2 %d, peg %d, M=%d H=%d"
          % (len(data), len(want_b2), len(want_peg), _st["m"], _st["h"]))
    t0 = time.time()
    r = lab_run.run_kv(os.path.join(ROOT, "KERNEL/L5-BRIDGE/bridge.exe"),
                       ["in.exe", "t.b2", "t.peg"], {"in.exe": data})
    dt = time.time() - t0
    ok = (r.exit_code == 0 and r.stdout == want_fact
          and r.files.get("t.b2") == want_b2.encode("utf-8")
          and r.files.get("t.peg") == want_peg.encode("utf-8"))
    print("код=%s ok=%s шаги=%d время=%.1f c (%.0f тыс.шагов/с)"
          % (r.exit_code, ok, r.steps, dt, r.steps / max(dt, 1e-9) / 1000))
    print("факт: %r" % r.stdout[:100])
    if not ok:
        if r.stdout != want_fact:
            print("want: %r" % want_fact[:100])
        gb = r.files.get("t.b2") or b""
        wb = want_b2.encode("utf-8")
        if gb != wb:
            for i in range(min(len(gb), len(wb))):
                if gb[i] != wb[i]:
                    print("b2 первая разница @%d: %r vs %r"
                          % (i, gb[i-40:i+40], wb[i-40:i+40]))
                    break
            else:
                print("b2 длины %d/%d" % (len(gb), len(wb)))
        gp = r.files.get("t.peg") or b""
        wp = want_peg.encode("utf-8")
        if gp != wp:
            print("peg длины %d/%d" % (len(gp), len(wp)))
            for i in range(min(len(gp), len(wp))):
                if gp[i] != wp[i]:
                    print("peg первая разница @%d" % i)
                    break
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
