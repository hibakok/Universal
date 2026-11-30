"""lab_t_l4_v.py — секция 16-V батареи: диффтесты ветви V (РАСТР —
слой LIB-2, срез 1 E10.5-3: K4-V001 win_put_le + K4-V002
vid_desc_set + K4-V003 vid_present + K4-V004 px_set; SPEC/14 п. 8).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций); kfile читает реальную часть KERNEL/L4-LIB/
         lib_v.uva; вызывается из lab_t_l4.run (конец секции 16;
         прецеденты делегирования 16-S/16-M/16-X/16-Y/16-Z/16-W/16-N/
         16-H — лимит 500 строк). Self-contained: своя композиция
         _flat (хост — часть V) и прогон _run.
Выход: проверки T-E8-45..47 — диффтесты ветви V (SPEC/14 п. 8):
         реальные байты lib_v.uva (метки lib_win_put_le/
         lib_vid_desc_set/lib_vid_present/lib_px_set); ветвь
         АВТОНОМНАЯ — ОДНО !include (прецеденты S/M).
Функция: сверка реализации K4-V001..V004 с оракулом lab_l4v.py на
         якорях WINLE/DESC/PX/FRAME (lab_l4v_cases.py) по трём
         каналам: ОКНО-через-КАДРЫ (дескриптор не читается — ldb = 0,
         SPEC/12 п. 6; байты окна наблюдаемы ПОСЛЕДСТВИЕМ: PRESENT ->
         кадр), RAM (эффект px_set + СТЕК-СЛОТЫ кадра — прецедент
         T-E8-24) и КРУГ инструментами:
         (45) T-E8-45 дескриптор — оракул == якорям WINLE (9) и
              DESC (6) + диффтест desc_set+present на корпусе
              DESC_FRAMES (7 кадров в границах RAM, вкл. пустые
              W/H=0) — r.frames == оракулу; сентинелы r5..r12/r15,
              r13 = 4000 (баланс кадра [sp-8,sp)), r14 = 4096,
              консоль пуста, ловушек нет;
         (46) T-E8-46 px_set — все якоря PX (8; программа на якорь):
              ВСЯ RAM == модели оракула (эффект + стек-слоты кадра
              [sp-32,sp)) + сентинелы + баланс sp; ПЛЮС полный круг
              «пиксели -> дескриптор -> PRESENT x2» (кадр 1 не
              меняется от позднейшей записи — снимок, SPEC/12 п. 6):
              r.frames == оракулу (2 кадра);
         (47) T-E8-47 сквозной круг ИНСТРУМЕНТАМИ (эмуляция):
              splice.exe -> uva.exe -> kernel.exe: байты .up ==
              ассемблеру оракула, stdout ПУСТ, файл demo.up.frames
              (парсинг по формату SPEC/12 п. 6) == кадрам оракула,
              детерминизм (2 прогона — stdout/файл идентичны).
              Ядро не пересобирается (R7).
"""
import lab_l4v as V
import lab_run
import lab_splice
import lab_vm
from lab_l4v_cases import WINLE, DESC, PX, FRAME_W, FRAME_H, FRAME_ADDR, FRAME

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_V = "projects/demo/../../KERNEL/L4-LIB/lib_v.uva"   # !include SPEC/14 п. 2
_MEM = 4096                            # memsize программ диффтеста
_SP = 4000                             # r13 = sp: кадры V — RAM[SP-32, SP)
_SENT = ((5, 5005), (6, 5006), (7, 5007), (8, 5008), (9, 5009),
         (10, 5010), (11, 5011), (12, 5012), (15, 5015))


def _hx(s):
    """Hex-литерал якоря (с пробелами) -> bytes."""
    return bytes.fromhex(s.replace(" ", ""))


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2 (self-contained по лимиту 500 строк):
    хост — ОДНА часть V (автономная ветвь, прецеденты S/M)."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_V: kfile("L4-LIB/lib_v.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def _sent_lines():
    return ["const r%d, %d" % (i, v) for i, v in _SENT]


def _ok_sent(r):
    """Сентинелы целы + r13 = _SP (баланс кадра) + r14 = _MEM."""
    return ([r.regs[i] for i, v in _SENT] == [v for _i, v in _SENT]
            and r.regs[13] == _SP and r.regs[14] == _MEM)


# --- корпус дескриптора: (W, H) -> программа desc_set+present --------
# fdesc — в .data с адреса 0 (24 Б), буфер кадра — сразу за ним
# (ADDR = 24); пиксели — счётный шаблон (байт i = (i*7+3) AND 255);
# пустые кадры (W*H*3 = 0) — по SPEC/12 п. 6 без чтения RAM.
_DESC_FRAMES = [(4, 2), (1, 1), (8, 1), (2, 3), (0, 0), (3, 0), (0, 3)]


def _desc_prog(w, h):
    n = w * h * 3
    px = [(i * 7 + 3) & 0xFF for i in range(n)]
    data = b"".join((w.to_bytes(8, "little"), h.to_bytes(8, "little"),
                     (24).to_bytes(8, "little"), bytes(px)))
    lines = [".mem %d" % _MEM,
             ".data " + " ".join("%02X" % b for b in data)]
    lines += _sent_lines()
    lines += ["const r13, %d" % _SP, "const r14, %d" % _MEM,
              "const r1, 0", "call lib_vid_desc_set",
              "call lib_vid_present", "halt 0",
              "!include ../../KERNEL/L4-LIB/lib_v.uva"]
    return "\n".join(lines) + "\n", bytes(px)


def _desc_oracle(w, h, px):
    """Модель: RAM = .data (fdesc + пиксели); кадр — снимок с ADDR=24."""
    ram = bytearray(_MEM)
    ram[0:8] = w.to_bytes(8, "little")
    ram[8:16] = h.to_bytes(8, "little")
    ram[16:24] = (24).to_bytes(8, "little")
    ram[24:24 + len(px)] = px
    return [V.vid_present(ram, w, h, 24)]


# --- программа на якорь PX: .data = fdesc (W/H/ADDR), один px_set ----
def _px_prog(w, addr, x, y, color):
    data = b"".join((w.to_bytes(8, "little"),
                     FRAME_H.to_bytes(8, "little"),
                     addr.to_bytes(8, "little")))
    lines = [".mem %d" % _MEM,
             ".data " + " ".join("%02X" % b for b in data)]
    lines += _sent_lines()
    lines += ["const r13, %d" % _SP, "const r14, %d" % _MEM,
              "const r1, 0", "const r2, %d" % x, "const r3, %d" % y,
              "const r4, 0x%X" % color, "call lib_px_set", "halt 0",
              "!include ../../KERNEL/L4-LIB/lib_v.uva"]
    return "\n".join(lines) + "\n"


def _px_oracle(w, addr, x, y, color):
    """Полная модель RAM: fdesc + эффект px_set + СТЕК-СЛОТЫ кирпича
    (прецедент T-E8-24: кадр [sp-32, sp) снимается — r13 восстановлен,
    но БАЙТЫ слотов остаются: слот[0] = fdesc, [8] = x, [16] = y,
    [24] = цвет — карточка K4-V004)."""
    ram = bytearray(_MEM)
    ram[0:8] = w.to_bytes(8, "little")
    ram[8:16] = FRAME_H.to_bytes(8, "little")
    ram[16:24] = addr.to_bytes(8, "little")
    V.px_set(ram, w, addr, x, y, color)
    ram[_SP - 32:_SP - 24] = (0).to_bytes(8, "little")   # слот[0] = fdesc
    ram[_SP - 24:_SP - 16] = x.to_bytes(8, "little")     # слот[8] = x
    ram[_SP - 16:_SP - 8] = y.to_bytes(8, "little")      # слот[16] = y
    ram[_SP - 8:_SP] = color.to_bytes(8, "little")       # слот[24] = цвет
    return ram


# --- полный круг «пиксели -> дескриптор -> PRESENT x2» ---------------
# (сентинелы r5..r12/r15 — как у корпусов px_set: ABI проверяется
# и на составной программе; r13 = sp, r14 = memsize)
_CIRCLE = """\
.mem %d
.data 04 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 64 00 00 00 00 00 00 00
%s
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
""" % (_MEM, "\n".join(_sent_lines()), _SP, _MEM)


def _circle_oracle():
    """2 кадра: 8 пикселей якоря FRAME; после 1-го PRESENT пиксель
    (0,0) перекрашен в белый — снимок 1 НЕ меняется (SPEC/12 п. 6)."""
    ram = bytearray(_MEM)
    for x, y, c in ((0, 0, 0xFF0000), (1, 0, 0x00FF00),
                    (2, 0, 0x0000FF), (3, 0, 0xAABBCC),
                    (0, 1, 0x112233), (1, 1, 0x445566),
                    (2, 1, 0x778899), (3, 1, 0xC0FFEE)):
        V.px_set(ram, FRAME_W, FRAME_ADDR, x, y, c)
    f1 = V.vid_present(ram, FRAME_W, FRAME_H, FRAME_ADDR)
    V.px_set(ram, FRAME_W, FRAME_ADDR, 0, 0, 0xFFFFFF)
    f2 = V.vid_present(ram, FRAME_W, FRAME_H, FRAME_ADDR)
    return [f1, f2]


def _parse_frames(data):
    """Файл кадров -> [(W, H, байты)] по формату SPEC/12 п. 6
    (кадр = W u32 LE + H u32 LE + W*H*3 байт RGB); мусор/обрезка —
    None (провал парсинга)."""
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


def run(check, kpath, kfile, kernel_host):
    """Секция 16-V: T-E8-45..47 (диффтесты ветви V — растр, E10.5-3)."""

    # T-E8-45: дескриптор — оракул == якорям WINLE/DESC + диффтест
    # desc_set+present (кадры — окно наблюдаемо ПОСЛЕДСТВИЕМ PRESENT)
    # + ABI: сентинелы, баланс кадра r13, r14, консоль пуста
    bad = []
    for v, n, s in WINLE:
        if V.win_put_le(v, n) != _hx(s):
            bad.append("WINLE %X/%d" % (v, n))
    for w, h, a, s in DESC:
        if V.vid_desc_set(w, h, a) != _hx(s):
            bad.append("DESC %d/%d/%d" % (w, h, a))
    note = "якоря: WINLE %d + DESC %d" % (len(WINLE), len(DESC))
    for w, h in _DESC_FRAMES:
        text, px = _desc_prog(w, h)
        r = _run(kfile, text)
        want = _desc_oracle(w, h, px)
        if not (r.trap == 0 and r.exit_code == 0 and r.console == b""
                and r.frames == want and _ok_sent(r)):
            bad.append("desc %dx%d: trap=%d fr=%r r13=%d"
                       % (w, h, r.trap, r.frames[:1], r.regs[13]))
    check("T-E8-45 диффтест V: дескриптор == якорям + кадрам оракула"
          " (%d корпусов; ABI + баланс sp)" % len(_DESC_FRAMES),
          not bad, note + "; " + "; ".join(bad[:2]))

    # T-E8-46: px_set — все якоря PX (программа на якорь): ВСЯ RAM ==
    # модели (эффект + стек-слоты кадра) + сентинелы + баланс sp;
    # ПЛЮС полный круг «пиксели -> дескриптор -> PRESENT x2» (снимок)
    bad = []
    for w, a, x, y, c, _p, _s in PX:
        r = _run(kfile, _px_prog(w, a, x, y, c))
        want = bytes(_px_oracle(w, a, x, y, c))
        if not (r.trap == 0 and r.exit_code == 0
                and r.mem == want and _ok_sent(r)):
            bad.append("px %d/%d/%d: trap=%d r13=%d"
                       % (w, x, y, r.trap, r.regs[13]))
    note = "якоря: PX %d" % len(PX)
    r = _run(kfile, _CIRCLE)
    want = _circle_oracle()
    if not (r.trap == 0 and r.exit_code == 0 and r.console == b""
            and r.frames == want and _ok_sent(r)
            and want[0][2] == _hx(FRAME)):
        bad.append("circle: trap=%d frames=%d (хотели %d)"
                   % (r.trap, len(r.frames), len(want)))
    check("T-E8-46 диффтест V: px_set == якорям PX (%d) + полная RAM"
          " + круг «пиксели->PRESENT x2» (снимок)" % len(PX),
          not bad, note + "; " + "; ".join(bad[:2]))

    # T-E8-47: сквозной круг инструментами — ветвь V в реальном
    # конвейере (эмуляция): splice.exe -> uva.exe (байты .up ==
    # ассемблеру оракула) -> kernel.exe (stdout ПУСТ — кадры уходят
    # в ФАЙЛ demo.up.frames, канал консоли не смешивается R8;
    # парсинг == кадрам оракула) + детерминизм (2 прогона).
    # Ядро не пересобирается (R7).
    try:
        host = {_ROOT: _CIRCLE.encode("utf-8"),
                _LIB_V: kfile("L4-LIB/lib_v.uva")}
        rs = lab_run.run_kv(kpath("L1-SPLICE/splice.exe"),
                            ["projects/demo/demo.uva", "demo.flat.uva"],
                            host)
        flat = rs.files.get("demo.flat.uva", b"")
        ru = lab_run.run_kv(kpath("L3-UVA/uva.exe"),
                            ["demo.flat.uva", "demo.up"],
                            {"demo.flat.uva": flat})
        up = ru.files.get("demo.up", b"")
        rk = lab_run.run_kv(kpath("L3-UNIVM/kernel.exe"), ["demo.up"],
                            {"demo.up": up})
        rk2 = lab_run.run_kv(kpath("L3-UNIVM/kernel.exe"), ["demo.up"],
                             {"demo.up": up})
        fdata = rk.files.get("demo.up.frames")
        ok = (rs.exit_code == 0 and ru.exit_code == 0
              and rk.exit_code == 0 and rk.stdout == b""
              and up == lab_vm.assemble(flat.decode("utf-8"))
              and _parse_frames(fdata) == _circle_oracle()
              and rk2.stdout == rk.stdout and rk2.exit_code == rk.exit_code
              and rk2.files.get("demo.up.frames") == fdata)
        detail = ("splice=%d uva=%d kernel=%d up=%dБ кадры=%dБ"
                  % (rs.exit_code, ru.exit_code, rk.exit_code, len(up),
                     len(fdata or b"")))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("T-E8-47 круг инструментами ветвь V (1 часть): "
          "splice->uva->kernel == кадрам оракула (+детерминизм)",
          ok, detail)
