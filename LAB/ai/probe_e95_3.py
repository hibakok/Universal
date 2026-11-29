"""probe_e95_3.py — зонд E9.5-3 (DoD этапа 9.5): ПЕРВЫЙ ИНСТРУМЕНТАЛЬНЫЙ
КРУГ НА РЕАЛЬНОМ ОБРАЗЦЕ. Образец — cli-64.exe (mingw, 14336 Б, 6 секций,
10 DLL, спуск 302 инструкции, реальный паддинг vsize 0x17BC < raw 0x1800 —
развилка raw>bss E9.5-3b в деле).

Проверки (все под эмулятором lab_run, артефакты репозитория):
  (1) ФРОНТ: bridge.exe(in.exe) -> t.b2 + t.peg == оракулу байт-в-байт;
  (2) КРУГ: t.b2 -> enc.exe -> t.brick -> brick.exe -> t.bin ->
      pegen.exe(t.bin, t.peg) -> t.exe == ОБРАЗУ БАЙТ-В-БАЙТ;
  (3) НЕЙТРАЛЬНОСТЬ: realpad-крафт + семья 12 артефактов (факт-строка,
      t.b2, t.peg == оракулу — isfg уже в артефакте, должны остаться
      зелёными).

Сводка шагов эмуляции по стадиям. Запуск: python3 LAB/ai/probe_e95_3.py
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
from lab_t_bridge_realpad import realpad_image   # noqa: E402

ROOT = os.path.join(os.path.dirname(HERE), "..")
KERNEL = os.path.join(ROOT, "KERNEL")
IMG = ("/home/z/.venv/lib/python3.12/site-packages/"
       "setuptools/cli-64.exe")

ARTIFACTS = ["L0-SEED/seed", "L0-SEED2/seed2", "L0-HXDUMP/hxdump",
             "L0-HEXGEN/hexgen", "L0-PEGEN/pegen", "L1-BRICK/brick",
             "L1-ENC/enc", "L1-SPLICE/splice", "L2-WALL/wall",
             "L3-UNIVM/kernel", "L3-UVA/uva", "L5-BRIDGE/bridge"]


def kpath(rel):
    return os.path.join(KERNEL, rel)


def fact_line(data):
    fam = lab_bridge.parse_family(data)
    pe = fam["pe"]
    _t, st = lab_bridge.emit_b2(data)
    return ("U-L5-BRIDGE MODULE=%s ENTRY=%08X VSIZE=%08X RAW=%08X IMP=%d"
            " INS=%d TARGET=%08X BSS=%08X M=%d H=%d\r\n"
            % (fam["module"], pe["addr_entry_point"], fam["vsize"],
               fam["raw"], len(pe["imports"][0]["funcs"]),
               len(fam["ins"]), fam["target"], fam["bss"],
               st["m"], st["h"])
            ).encode("latin1")


def run_family(bexe, data, total):
    want_b2, _st = lab_bridge.emit_b2(data)
    want_peg = lab_bridge.emit_peg(data)
    want_fact = fact_line(data)
    r = lab_run.run_kv(bexe, ["in.exe", "t.b2", "t.peg"], {"in.exe": data})
    total[0] += r.steps
    ok = (r.exit_code == 0
          and r.files.get("t.b2") == want_b2.encode("utf-8")
          and r.files.get("t.peg") == want_peg.encode("utf-8")
          and r.stdout == want_fact)
    return ok, r, want_fact


def run_foreign(bexe, data, total, max_steps=None):
    want_fact = K.foreign_line(data)
    want_b2, _st = lab_bridge.emit_b2_foreign(data)
    want_peg = lab_bridge.emit_peg_v2(data)
    kw = {}
    if max_steps:
        kw["max_steps"] = max_steps
    r = lab_run.run_kv(bexe, ["in.exe", "t.b2", "t.peg"],
                       {"in.exe": data}, **kw)
    total[0] += r.steps
    ok = (r.exit_code == 0
          and r.stdout == want_fact
          and r.files.get("t.b2") == want_b2.encode("utf-8")
          and r.files.get("t.peg") == want_peg.encode("utf-8"))
    return ok, r, want_fact, want_b2


def diff_note(got, want):
    for a, b in zip(got.split(b"\n"), want.split(b"\n")):
        if a != b:
            return "первая разница: got=%r want=%r" % (a[:60], b[:60])
    return "длины %d/%d" % (len(got), len(want))


def stage(name, r, total):
    total[0] += r.steps
    ok = r.exit_code == 0
    print("  [%s] %-6s шаги %10d  %r"
          % ("OK" if ok else "FAIL", name, r.steps, r.stdout[:60]))
    return ok


def main():
    print("=== probe E9.5-3: первый инструментальный круг на РЕАЛЬНОМ"
          " образце (cli-64.exe) ===")
    bexe = kpath("L5-BRIDGE/bridge.exe")
    data = open(IMG, "rb").read()
    fails = []
    total = [0]
    t_all = time.time()

    # (1) ФРОНТ: факты + выходы моста == оракулу
    print("--- (1) ФРОНТ: bridge.exe на cli-64.exe == оракулу ---")
    t0 = time.time()
    ok, r, want_fact, want_b2 = run_foreign(bexe, data, total)
    print("[%s] фронт: шаги %d (%.1f c)  %r"
          % ("OK" if ok else "FAIL", r.steps, time.time() - t0,
             r.stdout[:96]))
    if not ok:
        fails.append("front")
        print("     код=%s факт: got=%r want=%r"
              % (r.exit_code, r.stdout[:96], want_fact[:96]))
        got = r.files.get("t.b2") or b""
        print("     b2: %s" % diff_note(got, want_b2.encode("utf-8")))
        got = r.files.get("t.peg") or b""
        print("     peg: %s" % diff_note(
            got, lab_bridge.emit_peg_v2(data).encode("utf-8")))
        return finish(fails, total, t_all)

    # (2) КРУГ: выходы моста -> enc -> brick -> pegen == образу
    print("--- (2) КРУГ: t.b2 -> enc -> brick -> pegen == образу ---")
    r1 = lab_run.run_kv(kpath("L1-ENC/enc.exe"), ["t.b2", "t.brick"],
                        {"t.b2": r.files["t.b2"]})
    if not stage("enc", r1, total):
        fails.append("round:enc")
    r2 = lab_run.run_kv(kpath("L1-BRICK/brick.exe"), ["t.brick", "t.bin"],
                        {"t.brick": r1.files.get("t.brick", b"")})
    if not stage("brick", r2, total):
        fails.append("round:brick")
    r3 = lab_run.run_kv(kpath("L0-PEGEN/pegen.exe"),
                        ["t.bin", "t.peg", "t.exe"],
                        {"t.bin": r2.files.get("t.bin", b""),
                         "t.peg": r.files["t.peg"]})
    if not stage("pegen", r3, total):
        fails.append("round:pegen")
    made = r3.files.get("t.exe")
    ok = made == data
    print("[%s] КРУГ: %d/%d Б (enc %d + brick %d + pegen %d шагов)"
          % ("OK" if ok else "FAIL",
             len(made or b""), len(data),
             r1.steps, r2.steps, r3.steps))
    if not ok:
        fails.append("round")
        if made is not None and len(made) == len(data):
            for i, (a, b) in enumerate(zip(made, data)):
                if a != b:
                    print("     первая разница @%X: %02X != %02X"
                          % (i, a, b))
                    break
        else:
            print("     длины %d/%d" % (len(made or b""), len(data)))

    # (3) НЕЙТРАЛЬНОСТЬ: realpad-крафт + семья 12
    print("--- (3) НЕЙТРАЛЬНОСТЬ: realpad + семья 12 артефактов ---")
    img = realpad_image()
    ok, r, want_fact = run_foreign(bexe, img, total)[:3]
    print("[%s] %-10s шаги %8d  %r"
          % ("OK" if ok else "FAIL", "realpad", r.steps, r.stdout[:64]))
    if not ok:
        fails.append("realpad")
    for m in ARTIFACTS:
        d2 = open(kpath("%s.exe" % m), "rb").read()
        ok, r, want_fact = run_family(bexe, d2, total)
        print("[%s] %-10s шаги %8d  %r"
              % ("OK" if ok else "FAIL", m.split("/")[-1], r.steps,
                 r.stdout[:64]))
        if not ok:
            fails.append(m)
    return finish(fails, total, t_all)


def finish(fails, total, t_all):
    print("итог: %d провалов, шагов %d, время %.1f c"
          % (len(fails), total[0], time.time() - t_all))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
