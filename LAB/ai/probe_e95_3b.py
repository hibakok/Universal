"""probe_e95_3b.py — зонд E9.5-3b (ДО канонической пересборки конвейером):
сборка bridge.exe ОРАКУЛАМИ (splice + compile_wall -> b2; lab_enc/
lab_brick/lab_pegen — чистый Python, без эмуляции конвейера) и прогоны
под эмулятором lab_run:
  (1) ПОРТ РАЗВИЛКИ raw>bss — крафт realpad_image (E9.5-3a: .text
      vsize 0x40 < raw 0x200, хвост — ПАДДИНГ 0xCC): bridge.exe
      ПРИНИМАЕТ образ (до порта — ложный ERR=FAMILY «длина тела
      больше VirtualSize» от семейной вилки calc_target):
      чужая факт-строка FOREIGN с TARGET=200/BSS=0 + M=/H= ==
      оракулу (parse_foreign/emit_b2_foreign), t.b2 и t.peg ==
      оракулу байт-в-байт, код 0;
  (2) ИНСТРУМЕНТАЛЬНЫЙ КРУГ realpad: t.b2 -> enc -> t.brick ->
      brick -> t.bin -> pegen(t.bin, t.peg) == образу БАЙТ-В-БАЙТ
      (паддинг 0xCC — часть тела; как T-E9-33 для прежних крафтов,
      но на РЕАЛЬНОМ паддинге mingw/MSVC-макета);
  (3) НЕЙТРАЛЬНОСТЬ семейства — 12 артефактов: факт-строка + t.b2 +
      t.peg == оракулу (isfg == 0 на семейном пути — выход не
      меняется ПОСТРОЕНИЕМ; якоря T-E9-25 не задеты);
  (4) НЕЙТРАЛЬНОСТЬ прежних чужих крафтов — foreign/foreign2/
      big/b256k/huge: факт-строка + t.b2 + t.peg == оракулу
      (vsize >= raw у всех — ветка isfg != 0 даёт те же значения:
      target <= vsize <= raw, отказ target > rawsize недостижим,
      bss = max(0, vsize - target) == vsize - target).

Выход: таблица [OK]/[FAIL] + сводка шагов эмуляции.
Запуск: python3 LAB/ai/probe_e95_3b.py  (из корня репозитория)
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_brick                             # noqa: E402
import lab_bridge                            # noqa: E402
import lab_enc                               # noqa: E402
import lab_l2                                # noqa: E402
import lab_pegen                             # noqa: E402
import lab_run                               # noqa: E402
import lab_splice                            # noqa: E402
import lab_t_bridge_corpus as K              # noqa: E402
from lab_t_bridge_realpad import realpad_image   # noqa: E402

ROOT = os.path.join(os.path.dirname(HERE), "..")
KERNEL = os.path.join(ROOT, "KERNEL")

ARTIFACTS = ["L0-SEED/seed", "L0-SEED2/seed2", "L0-HXDUMP/hxdump",
             "L0-HEXGEN/hexgen", "L0-PEGEN/pegen", "L1-BRICK/brick",
             "L1-ENC/enc", "L1-SPLICE/splice", "L2-WALL/wall",
             "L3-UNIVM/kernel", "L3-UVA/uva", "L5-BRIDGE/bridge"]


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


def build_oracle():
    """Быстрая сборка моста оракулами LAB (без эмуляции конвейера)."""
    src = lab_splice.splice("L5-BRIDGE/bridge.wall", kernel_host())
    b2 = lab_l2.compile_wall(src.decode("latin1"))
    body = lab_brick.assemble(lab_enc.normalize(b2).encode("utf-8"))
    exe = lab_pegen.wrap(body, kfile("L5-BRIDGE/bridge.peg").decode())
    return b2, body, exe


def fact_line(data):
    """Ожидаемая семейная факт-строка (копия facts_line lab_t_bridge)."""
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
    """Один семейный прогон: факты + t.b2 + t.peg == оракулу."""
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


def run_foreign(bexe, data, total):
    """Один ЧУЖОЙ прогон: факт-строка с M=/H= == оракулу (foreign_line),
    код 0, t.b2 == emit_b2_foreign, t.peg == emit_peg_v2."""
    want_fact = K.foreign_line(data)
    want_b2, _st = lab_bridge.emit_b2_foreign(data)
    want_peg = lab_bridge.emit_peg_v2(data)
    r = lab_run.run_kv(bexe, ["in.exe", "t.b2", "t.peg"], {"in.exe": data})
    total[0] += r.steps
    ok = (r.exit_code == 0
          and r.stdout == want_fact
          and r.files.get("t.b2") == want_b2.encode("utf-8")
          and r.files.get("t.peg") == want_peg.encode("utf-8"))
    return ok, r, want_fact, want_b2


def diff_note(got, want):
    """Первая разница двух текстов — для диагностики."""
    for a, b in zip(got.split(b"\n"), want.split(b"\n")):
        if a != b:
            return "первая разница: got=%r want=%r" % (a[:60], b[:60])
    return "длины %d/%d" % (len(got), len(want))


def big_image(text_raw=0x8000, rdata_raw=0x28000):
    """Крафт big (копия lab_t_bridge_round.big_image — нейтральность)."""
    import struct
    import lab_t_bridge_round as R
    return R.big_image(text_raw, rdata_raw)


def main():
    print("=== probe E9.5-3b: развилка raw>bss в bridge.exe (порт"
          " calc_target) ===")
    b2, body, exe = build_oracle()
    print("b2 %d Б, тело %d Б, exe %d Б" % (len(b2.encode()), len(body),
                                            len(exe)))
    fd, bexe = tempfile.mkstemp(suffix=".exe")
    os.close(fd)
    with open(bexe, "wb") as f:
        f.write(exe)
    fails = []
    total = [0]
    try:
        # (1) ПОРТ: realpad-крафт принимается, факты/выход == оракулу
        print("--- (1) ПОРТ: realpad (vsize 0x40 < raw 0x200, паддинг"
              " 0xCC) ---")
        img = realpad_image()
        ok, r, want_fact, want_b2 = run_foreign(bexe, img, total)
        tag = "OK" if ok else "FAIL"
        if not ok:
            fails.append("realpad")
        print("[%s] %-9s шаги %8d  %r" % (tag, "realpad", r.steps,
                                          r.stdout[:74]))
        if not ok:
            print("     код=%s факт: got=%r want=%r"
                  % (r.exit_code, r.stdout[:96], want_fact[:96]))
            got = r.files.get("t.b2") or b""
            print("     b2: %s" % diff_note(got,
                                            want_b2.encode("utf-8")))
            got = r.files.get("t.peg") or b""
            print("     peg: %s" % diff_note(
                got, lab_bridge.emit_peg_v2(img).encode("utf-8")))

        # (2) ИНСТРУМЕНТАЛЬНЫЙ КРУГ realpad (как T-E9-33)
        print("--- (2) КРУГ realpad: bridge -> enc -> brick -> pegen"
              " == образ ---")
        r0 = lab_run.run_kv(bexe, ["in.exe", "t.b2", "t.peg"],
                            {"in.exe": img})
        total[0] += r0.steps
        if r0.exit_code != 0:
            fails.append("round:bridge")
            print("[FAIL] bridge код=%s %r" % (r0.exit_code,
                                               r0.stdout[:40]))
        else:
            r1 = lab_run.run_kv(kpath("L1-ENC/enc.exe"),
                                ["t.b2", "t.brick"],
                                {"t.b2": r0.files["t.b2"]})
            r2 = lab_run.run_kv(kpath("L1-BRICK/brick.exe"),
                                ["t.brick", "t.bin"],
                                {"t.brick": r1.files["t.brick"]})
            r3 = lab_run.run_kv(kpath("L0-PEGEN/pegen.exe"),
                                ["t.bin", "t.peg", "t.exe"],
                                {"t.bin": r2.files["t.bin"],
                                 "t.peg": r0.files["t.peg"]})
            total[0] += r1.steps + r2.steps + r3.steps
            made = r3.files.get("t.exe")
            ok = (r1.exit_code == 0 and r2.exit_code == 0
                  and r3.exit_code == 0 and made == img)
            tag = "OK" if ok else "FAIL"
            if not ok:
                fails.append("round")
            print("[%s] круг realpad: %d/%d Б (enc %d + brick %d +"
                  " pegen %d шагов)"
                  % (tag, len(made or b""), len(img), r1.steps, r2.steps,
                     r3.steps))
            if not ok and made is not None and len(made) == len(img):
                for i, (a, b) in enumerate(zip(made, img)):
                    if a != b:
                        print("     первый расхождения @%X: %02X != %02X"
                              % (i, a, b))
                        break

        # (3) НЕЙТРАЛЬНОСТЬ семейства (12 артефактов)
        print("--- (3) нейтральность семейства (12 артефактов) ---")
        for m in ARTIFACTS:
            data = kfile("%s.exe" % m)
            ok, r, want_fact = run_family(bexe, data, total)
            tag = "OK" if ok else "FAIL"
            if not ok:
                fails.append(m)
            print("[%s] %-10s шаги %8d  %r" % (tag, m.split("/")[-1],
                                               r.steps, r.stdout[:64]))
            if not ok:
                print("     код=%s факт: got=%r want=%r"
                      % (r.exit_code, r.stdout[:80], want_fact[:80]))

        # (4) НЕЙТРАЛЬНОСТЬ прежних чужих крафтов (vsize >= raw)
        print("--- (4) нейтральность чужих крафтов (vsize >= raw) ---")
        cases = [("foreign", K.foreign_image()),
                 ("foreign2", K.foreign2_image()),
                 ("big", big_image()),
                 ("b256k", big_image(rdata_raw=0x38800)),
                 ("huge", big_image(rdata_raw=0x2F8800))]
        for name, data in cases:
            kw = {}
            if name == "huge":
                kw["max_steps"] = 300_000_000
            want_fact = K.foreign_line(data)
            want_b2, _st = lab_bridge.emit_b2_foreign(data)
            want_peg = lab_bridge.emit_peg_v2(data)
            r = lab_run.run_kv(bexe, ["in.exe", "t.b2", "t.peg"],
                               {"in.exe": data}, **kw)
            total[0] += r.steps
            ok = (r.exit_code == 0
                  and r.stdout == want_fact
                  and r.files.get("t.b2") == want_b2.encode("utf-8")
                  and r.files.get("t.peg") == want_peg.encode("utf-8"))
            tag = "OK" if ok else "FAIL"
            if not ok:
                fails.append("f:%s" % name)
            print("[%s] %-9s шаги %8d  %r" % (tag, name, r.steps,
                                              r.stdout[:74]))
            if not ok:
                print("     код=%s факт: got=%r want=%r"
                      % (r.exit_code, r.stdout[:96], want_fact[:96]))
                got = r.files.get("t.b2") or b""
                print("     b2: %s" % diff_note(got,
                                                want_b2.encode("utf-8")))
    finally:
        os.unlink(bexe)
    print("итог: %d провалов, шагов %d" % (len(fails), total[0]))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
