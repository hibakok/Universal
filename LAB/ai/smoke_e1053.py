"""smoke_e1053.py — ДЫМ среза E10.5-3 (ветвь V LIB-2: растр) ДО батареи
(прецедент smoke_e84c.py / smoke_e104.py — рост LIB-1/библиотеки).

Вход:  части KERNEL/L4-LIB/lib_v.uva, оракул lab_l4v.py, якоря
       lab_l4v_cases.py, ассемблер/машина оракула lab_vm.py,
       склейщик lab_splice.py; ядро kernel.exe (круг, без пересборки
       — R7). Запуск из корня репозитория.
Выход: сводка PASS/FAIL по кругу ветви V:
       (1) оракул == якорям WINLE/DESC/PX (свидетель №2 — ручные
       литералы; якоря FRAME — кадр 4x2 из восьми пикселей);
       (2) диффтест дескриптора: desc_set+present на корпусе кадров
       (в границах RAM) — r.frames == оракулу, сентинелы r5..r12/r15
       целы, r13 = 4000 (баланс кадра), r14 = 4096, консоль пуста;
       (3) диффтест px_set: все якоря PX (программа на якорь) —
       ВСЯ RAM == модели оракула + сентинелы + баланс sp;
       (4) полный круг «пиксели -> дескриптор -> PRESENT x2»
       (кадр 1 не меняется от позднейших записей — снимок): 2 кадра
       == оракулу;
       (5) круг инструментами: splice.exe -> uva.exe -> kernel.exe —
       байты .up == ассемблеру оракула, файл demo.up.frames ==
       кадрам оракула, stdout пуст; детерминизм — 2 прогона.
Функция: перехват дефектов среза ДО батареи (правило LAB/README —
         красный дым = правка до фиксации; уроки E10.5-1 о побайтной
         сборке и младшем байте stb учтены при написании кирпича).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_run             # noqa: E402
import lab_splice          # noqa: E402
import lab_vm              # noqa: E402
import lab_l4v as V        # noqa: E402
from lab_l4v_cases import WINLE, DESC, PX, FRAME_W, FRAME_H, FRAME_ADDR, FRAME   # noqa: E402

ROOT = os.path.join(HERE, "..", "..")
LIB_V = os.path.join(ROOT, "KERNEL", "L4-LIB", "lib_v.uva")
SPLICE = os.path.join(ROOT, "KERNEL", "L1-SPLICE", "splice.exe")
UVA = os.path.join(ROOT, "KERNEL", "L3-UVA", "uva.exe")
KEXE = os.path.join(ROOT, "KERNEL", "L3-UNIVM", "kernel.exe")
MEM = 4096                         # memsize программ дыма
SP = 4000                          # r13 = sp (кадры кирпичей ниже SP)

SENT = ((5, 5005), (6, 5006), (7, 5007), (8, 5008), (9, 5009),
        (10, 5010), (11, 5011), (12, 5012), (15, 5015))


def hx(s):
    """Hex-литерал якоря (с пробелами) -> bytes."""
    return bytes.fromhex(s.replace(" ", ""))


def prog(text):
    """Программа-потребитель + lib_v.uva -> плоский текст (splice)."""
    root = "projects/demo/demo.uva"
    host = {root: text.encode("utf-8"),
            "projects/demo/../../KERNEL/L4-LIB/lib_v.uva":
                open(LIB_V, "rb").read()}
    return lab_splice.splice(root, host).decode("utf-8")


def run(text):
    """Плоский текст -> прогон машиной оракула (RunResult)."""
    return lab_vm.run_asm(prog(text))


def sentinels():
    """Строки постановки сентинелов r5..r12/r15 (до r13/r14)."""
    return ["const r%d, %d" % (i, v) for i, v in SENT]


def ok_sent(r):
    """Сентинелы целы + r13 = SP (баланс кадра) + r14 = MEM."""
    return ([r.regs[i] for i, v in SENT] == [v for _i, v in SENT]
            and r.regs[13] == SP and r.regs[14] == MEM)


# --- (2) корпус дескриптора: (W, H, ADDR=24, пиксели) -> 1 кадр ------
# fdesc — в .data с адреса 0 (24 Б), буфер кадра — сразу за ним
# (ADDR = 24); пиксели — счётный шаблон (байт i = (i*7+3) AND 255).
DESC_FRAMES = [
    (4, 2), (1, 1), (8, 1), (2, 3),
    (0, 0), (3, 0), (0, 3),        # пустые кадры (W*H*3 = 0)
]


def desc_prog(w, h):
    n = w * h * 3
    px = [(i * 7 + 3) & 0xFF for i in range(n)]
    data = [w.to_bytes(8, "little"), h.to_bytes(8, "little"),
            (24).to_bytes(8, "little"), bytes(px)]
    lines = [".mem %d" % MEM,
             ".data " + " ".join("%02X" % b for b in b"".join(data))]
    lines += sentinels()
    lines += ["const r13, %d" % SP, "const r14, %d" % MEM,
              "const r1, 0", "call lib_vid_desc_set",
              "call lib_vid_present", "halt 0",
              "!include ../../KERNEL/L4-LIB/lib_v.uva"]
    return "\n".join(lines) + "\n", bytes(px)


def desc_oracle(w, h, px):
    """Модель: RAM = .data (fdesc + пиксели); кадр — снимок с ADDR=24."""
    ram = bytearray(MEM)
    ram[0:8] = w.to_bytes(8, "little")
    ram[8:16] = h.to_bytes(8, "little")
    ram[16:24] = (24).to_bytes(8, "little")
    ram[24:24 + len(px)] = px
    return [V.vid_present(ram, w, h, 24)]


# --- (3) программа на якорь PX: .data = fdesc, один px_set ----------
def px_prog(w, addr, x, y, color):
    lines = [".mem %d" % MEM,
             ".data " + " ".join(
                 "%02X" % b for b in (w.to_bytes(8, "little")
                                      + (FRAME_H).to_bytes(8, "little")
                                      + addr.to_bytes(8, "little")))]
    lines += sentinels()
    lines += ["const r13, %d" % SP, "const r14, %d" % MEM,
              "const r1, 0", "const r2, %d" % x, "const r3, %d" % y,
              "const r4, 0x%X" % color, "call lib_px_set", "halt 0",
              "!include ../../KERNEL/L4-LIB/lib_v.uva"]
    return "\n".join(lines) + "\n"


def px_oracle(w, addr, x, y, color):
    """Полная модель RAM: fdesc + эффект px_set + СТЕК-СЛОТЫ кирпича
    (прецедент T-E8-24: кадр [sp-32, sp) снимается — r13 восстановлен,
    но БАЙТЫ слотов остаются: слот[0] = fdesc, [8] = x, [16] = y,
    [24] = цвет — карточка K4-V004)."""
    ram = bytearray(MEM)
    ram[0:8] = w.to_bytes(8, "little")
    ram[8:16] = FRAME_H.to_bytes(8, "little")
    ram[16:24] = addr.to_bytes(8, "little")
    V.px_set(ram, w, addr, x, y, color)
    ram[SP - 32:SP - 24] = (0).to_bytes(8, "little")       # слот[0] = fdesc
    ram[SP - 24:SP - 16] = x.to_bytes(8, "little")         # слот[8] = x
    ram[SP - 16:SP - 8] = y.to_bytes(8, "little")          # слот[16] = y
    ram[SP - 8:SP] = color.to_bytes(8, "little")           # слот[24] = цвет
    return ram


# --- (4) полный круг «пиксели -> дескриптор -> PRESENT x2» ----------
CIRCLE = """\
.mem %d
.data 04 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 64 00 00 00 00 00 00 00
const r13, %d
const r14, %d
const r1, 0
const r2, 0
const r3, 0
const r4, 0xFF0000
call lib_px_set
const r1, 0
const r2, 1
const r3, 0
const r4, 0x00FF00
call lib_px_set
const r1, 0
const r2, 2
const r3, 0
const r4, 0x0000FF
call lib_px_set
const r1, 0
const r2, 3
const r3, 0
const r4, 0xAABBCC
call lib_px_set
const r1, 0
const r2, 0
const r3, 1
const r4, 0x112233
call lib_px_set
const r1, 0
const r2, 1
const r3, 1
const r4, 0x445566
call lib_px_set
const r1, 0
const r2, 2
const r3, 1
const r4, 0x778899
call lib_px_set
const r1, 0
const r2, 3
const r3, 1
const r4, 0xC0FFEE
call lib_px_set
const r1, 0
call lib_vid_desc_set
call lib_vid_present
const r1, 0
const r2, 0
const r3, 0
const r4, 0xFFFFFF
call lib_px_set
call lib_vid_present
halt 0
!include ../../KERNEL/L4-LIB/lib_v.uva
""" % (MEM, SP, MEM)


def circle_oracle():
    """2 кадра: 8 пикселей якоря FRAME; после 1-го PRESENT пиксель
    (0,0) перекрашен в белый — снимок 1 НЕ меняется (SPEC/12 п. 6)."""
    ram = bytearray(MEM)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 0, 0, 0xFF0000)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 1, 0, 0x00FF00)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 2, 0, 0x0000FF)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 3, 0, 0xAABBCC)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 0, 1, 0x112233)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 1, 1, 0x445566)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 2, 1, 0x778899)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 3, 1, 0xC0FFEE)
    f1 = V.vid_present(ram, FRAME_W, FRAME_H, FRAME_ADDR)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 0, 0, 0xFFFFFF)
    f2 = V.vid_present(ram, FRAME_W, FRAME_H, FRAME_ADDR)
    return [f1, f2]


def parse_frames(data):
    """Файл кадров -> [(W, H, байты)] (формат SPEC/12 п. 6); мусор -> None."""
    out = []
    k = 0
    while k + 8 <= len(data):
        w = int.from_bytes(data[k:k + 4], "little")
        h = int.from_bytes(data[k + 4:k + 8], "little")
        n = w * h * 3
        if k + 8 + n > len(data):
            return None
        out.append((w, h, bytes(data[k + 8:k + 8 + n])))
        k += 8 + n
    return out if k == len(data) else None


def main():
    bad = []

    # (1) оракул == якорям
    for v, n, s in WINLE:
        if V.win_put_le(v, n) != hx(s):
            bad.append("WINLE %X/%d" % (v, n))
    print("[%s] оракул win_put_le == якорям WINLE (%d)"
          % ("OK" if not bad else "FAIL", len(WINLE)))
    for w, h, a, s in DESC:
        if V.vid_desc_set(w, h, a) != hx(s):
            bad.append("DESC %d/%d/%d" % (w, h, a))
    print("[%s] оракул vid_desc_set == якорям DESC (%d)"
          % ("OK" if not [b for b in bad if b.startswith("DESC")]
             else "FAIL", len(DESC)))
    for w, a, x, y, c, p, s in PX:
        ram = V.px_set(bytearray(256), w, a, x, y, c)
        if bytes(ram[p:p + 3]) != hx(s):
            bad.append("PX %d/%d/%d" % (w, x, y))
    print("[%s] оракул px_set == якорям PX (%d)"
          % ("OK" if not [b for b in bad if b.startswith("PX")]
             else "FAIL", len(PX)))
    fr = circle_oracle()
    if fr[0][2] != hx(FRAME):
        bad.append("FRAME")
    print("[%s] кадр 8 пикселей == якорю FRAME (24 Б)"
          % ("OK" if "FRAME" not in bad else "FAIL"))

    # (2) диффтест дескриптора: кадры == оракулу + ABI
    for w, h in DESC_FRAMES:
        text, px = desc_prog(w, h)
        r = run(text)
        want = desc_oracle(w, h, px)
        if not (r.trap == 0 and r.exit_code == 0 and r.console == b""
                and r.frames == want and ok_sent(r)):
            bad.append("desc %dx%d: trap=%d fr=%r"
                       % (w, h, r.trap, r.frames[:1]))
    print("[%s] диффтест дескриптора: desc_set+present == оракулу (%d)"
          % ("OK" if not [b for b in bad if b.startswith("desc")]
             else "FAIL", len(DESC_FRAMES)))

    # (3) диффтест px_set: ВСЯ RAM == модели + ABI
    for w, a, x, y, c, _p, _s in PX:
        r = run(px_prog(w, a, x, y, c))
        want = px_oracle(w, a, x, y, c)
        if not (r.trap == 0 and r.exit_code == 0
                and r.mem == bytes(want) and ok_sent(r)):
            bad.append("px %d/%d/%d: trap=%d r13=%d"
                       % (w, x, y, r.trap, r.regs[13]))
    print("[%s] диффтест px_set: ВСЯ RAM == модели (%d)"
          % ("OK" if not [b for b in bad if b.startswith("px ")]
             else "FAIL", len(PX)))

    # (4) полный круг в машине: 2 кадра (снимок не меняется)
    r = run(CIRCLE)
    if not (r.trap == 0 and r.exit_code == 0 and r.console == b""
            and r.frames == circle_oracle()):
        bad.append("circle: trap=%d frames=%d" % (r.trap, len(r.frames)))
    print("[%s] круг «пиксели->дескриптор->PRESENT x2» == оракулу (снимок)"
          % ("OK" if "circle" not in bad else "FAIL"))

    # (5) круг инструментами: splice -> uva -> kernel (+ детерминизм)
    try:
        root = "projects/demo/demo.uva"
        host = {root: CIRCLE.encode("utf-8"),
                "projects/demo/../../KERNEL/L4-LIB/lib_v.uva":
                    open(LIB_V, "rb").read()}
        rs = lab_run.run_kv(SPLICE, ["projects/demo/demo.uva",
                                     "demo.flat.uva"], host)
        flat = rs.files.get("demo.flat.uva", b"")
        ru = lab_run.run_kv(UVA, ["demo.flat.uva", "demo.up"],
                            {"demo.flat.uva": flat})
        up = ru.files.get("demo.up", b"")
        rk = lab_run.run_kv(KEXE, ["demo.up"], {"demo.up": up})
        rk2 = lab_run.run_kv(KEXE, ["demo.up"], {"demo.up": up})
        fdata = rk.files.get("demo.up.frames")
        ok = (rs.exit_code == 0 and ru.exit_code == 0
              and rk.exit_code == 0 and rk.stdout == b""
              and up == lab_vm.assemble(flat.decode("utf-8"))
              and parse_frames(fdata) == circle_oracle()
              and rk2.stdout == rk.stdout
              and rk2.files.get("demo.up.frames") == fdata)
        detail = ("splice=%d uva=%d kernel=%d up=%dБ кадры=%dБ"
                  % (rs.exit_code, ru.exit_code, rk.exit_code, len(up),
                     len(fdata or b"")))
    except Exception as e:                    # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    print("[%s] круг инструментами (splice->uva->kernel) + детерминизм %s"
          % ("OK" if ok else "FAIL", detail))
    if not ok:
        bad.append("tools")

    print("ИТОГ:", "ЗЕЛЁНЫЙ" if not bad else "КРАСНЫЙ: " + "; ".join(bad))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
