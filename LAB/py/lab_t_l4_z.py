"""lab_t_l4_z.py — секция 16-Z батареи: диффтесты str_find (E8.4c).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций; kfile читает реальные части KERNEL/L4-LIB);
         вызывается из lab_t_l4.run (конец секции 16; прецедент
         делегирования 16-S/16-M/16-X/16-Y — лимит 500 строк).
         Self-contained: своя композиция _flat (хост — часть S) и
         прогон _run_c.
Выход: проверки T-E8-33..35 — диффтест кирпича K4-S004 str_find
         (SPEC/14 п. 4, рост LIB-1, срез E8.4c): реальные байты
         lib_s.uva; ветвь S — автономная (без зависимостей и без
         стека), ОДНО !include; r13/r14 программе не нужны.
Функция: сверка реализации K4-S004 с оракулом lab_l4.str_find
         на якорях FIND (lab_l4_cases.py):
         (33) T-E8-33 str_find — все якоря FIND: r1 = смещение,
              консоль пуста, trap = 0, код 0 (хвосты после NUL
              невидимы; строки без NUL — до нулевой RAM за .data);
         (34) T-E8-34 ABI — сентинелы r5..r13/r15 (r13 —
              сентинелом: str_find стек НЕ использует — обязан
              вернуться нетронутым), r14 = 4096, RAM-слог
              результата;
         (35) T-E8-35 сквозной круг ИНСТРУМЕНТАМИ: ОДНА часть
              (lib_s.uva) — splice.exe -> uva.exe (байты .UP ==
              ассемблеру оракула) -> kernel.exe; программа печатает
              смещение каждого якоря САМА («0»+r1 -> stb r14+0 —
              индексы якорей <= 9; без ветвей C/N — автономность S);
              stdout == «<инд>»+CRLF по последовательности якорей.
              Ядро не пересобирается (R7).
"""
import lab_l4 as L
import lab_run
import lab_splice
import lab_vm
from lab_l4_cases import FIND

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_S = "projects/demo/../../KERNEL/L4-LIB/lib_s.uva"   # !include SPEC/14 п. 2
_MEM = 4096                            # memsize программ диффтеста
_RES = 300                             # RAM-слог результата str_find: [300..308)


def _hex2(bs):
    """Байты -> строка .data (hex2 через пробел; E7.4-3b)."""
    return " ".join("%02X" % b for b in bs)


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2 (как lab_t_l4_y._flat — self-contained
    по лимиту 500 строк): хост — часть S (str_find автономен; для
    круга T-E8-35 печатающий цикл — САМ программный, ветвь C не нужна).
    Оракул не нормализует ../ лексически — ключ host = полный путь."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_S: kfile("L4-LIB/lib_s.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run_c(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def run(check, kpath, kfile, kernel_host):
    """Секция 16-Z: T-E8-33..35 (диффтест str_find, E8.4c, SPEC/14)."""

    # T-E8-33: диффтест S: str_find — все якоря FIND (r1 = смещение;
    # консоль пуста — не печатающий кирпич, r14 не нужен; r13 не
    # нужен — без стека). Одна .data на якорь — якорь без NUL
    # («12345»/«не найден») лезет в нулевую RAM за .data (= len).
    bad = []
    for a, b, want in FIND:
        prog = (
            ".mem %d\n"
            ".data %s\n"                 # строка -> RAM[0..)
            "const r1, 0\n"              # addr = 0
            "const r2, %d\n"             # байт (v(r2) AND 255)
            "call lib_str_find\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
        ) % (_MEM, _hex2(a), b)
        r = _run_c(kfile, prog)
        if r.trap != 0 or r.exit_code != 0 or r.regs[1] != want \
                or r.console != b"":
            bad.append("%r/%#x: trap=%d find=%d != %d"
                       % (a, b, r.trap, r.regs[1], want))
    check("T-E8-33 диффтест S: str_find == якорям FIND (%d; r1=смещение)"
          % len(FIND), not bad, "; ".join(bad[:2]))

    # T-E8-34: диффтест S: ABI — сентинелы r5..r13/r15 (r13 — СЕНТИНЕЛОМ:
    # str_find стек НЕ использует — r13 обязан вернуться нетронутым),
    # r14 = memsize (не нужен, но ставится — кирпич вернуть обязан),
    # результат r1 сохраняется в RAM-слог stq
    a, b, want = FIND[0]                 # "dump 100"+NUL, пробел -> 4
    prog = (
        ".mem %d\n"
        ".data %s\n"
        "const r14, %d\n"
        "const r5, 5005\n"
        "const r6, 5006\n"
        "const r7, 5007\n"
        "const r8, 5008\n"
        "const r9, 5009\n"
        "const r10, 5010\n"
        "const r11, 5011\n"
        "const r12, 5012\n"
        "const r13, 5013\n"             # сентинел (S без стека)
        "const r15, 5015\n"
        "const r1, 0\n"
        "const r2, %d\n"
        "call lib_str_find\n"            # r1 = 4 (смещение пробела)
        "const r2, %d\n"
        "stq r2+0, r1\n"                # RAM[_RES.._RES+8) = 4 (LE)
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
    ) % (_MEM, _hex2(a), _MEM, b, _RES)
    r = _run_c(kfile, prog)
    saved = [r.regs[i] for i in range(5, 14)] + [r.regs[15]]
    want_saved = list(range(5005, 5014)) + [5015]
    ok = (r.trap == 0 and r.exit_code == 0 and r.console == b""
          and saved == want_saved and r.regs[14] == _MEM
          and bytes(r.mem[_RES:_RES + 8]) == want.to_bytes(8, "little"))
    check("T-E8-34 диффтест S: ABI str_find — r5..r13/r15 нетронуты, "
          "RAM-слог результата", ok,
          "trap=%d code=%d console=%r saved=%r r14=%d"
          % (r.trap, r.exit_code, r.console, saved, r.regs[14]))

    # T-E8-35: сквозной круг инструментами — ОДНА часть (lib_s.uva):
    # splice.exe -> uva.exe -> kernel.exe. Программа печатает
    # смещение каждого якоря САМА (цифра '0'+r1 -> stb r14+0 —
    # индексы якорей <= 9; без ветвей C/N: автономность S доказана
    # кругом), по одному символу на строку. Якорь без NUL пакуется с
    # дописанным NUL (результат тот же: NUL на краю видимой части);
    # ядро не пересобирается (R7).
    lines = [".mem %d" % _MEM]
    addrs = []
    off = 0
    for a, b, _w in FIND:
        addrs.append((off, b))
        lines.append(".data " + _hex2(a + b"\x00"))
        off += len(a) + 1
    lines += ["const r14, %d" % _MEM]
    for a1, b1 in addrs:
        lines += [
            "const r1, %d" % a1,
            "const r2, %d" % b1,
            "call lib_str_find",           # r1 = смещение
            "const r2, 48",                 # '0'
            "add r1, r1, r2",               # '0' + r1 -> цифра индекса
            "stb r14+0, r1",               # консоль += символ
            "const r1, 13",
            "stb r14+0, r1",               # CR
            "const r1, 10",
            "stb r14+0, r1",               # LF
        ]
    lines += ["halt 0", "!include ../../KERNEL/L4-LIB/lib_s.uva"]
    prog = "\n".join(lines) + "\n"
    want_out = b"".join((str(w).encode("ascii") + b"\r\n")
                        for _a, _b, w in FIND)
    try:
        rs = lab_run.run_kv(kpath("L1-SPLICE/splice.exe"),
                            ["projects/demo/demo.uva", "demo.flat.uva"],
                            {_ROOT: prog.encode("utf-8"),
                             _LIB_S: kfile("L4-LIB/lib_s.uva")})
        flat = rs.files.get("demo.flat.uva", b"")
        ru = lab_run.run_kv(kpath("L3-UVA/uva.exe"),
                            ["demo.flat.uva", "demo.up"],
                            {"demo.flat.uva": flat})
        up = ru.files.get("demo.up", b"")
        rk = lab_run.run_kv(kpath("L3-UNIVM/kernel.exe"), ["demo.up"],
                            {"demo.up": up})
        ok = (rs.exit_code == 0 and ru.exit_code == 0
              and rk.exit_code == 0 and rk.stdout == want_out
              and up == lab_vm.assemble(flat.decode("utf-8")))
        detail = ("splice=%d uva=%d kernel=%d up=%dБ out=%r"
                 % (rs.exit_code, ru.exit_code, rk.exit_code,
                    len(up), rk.stdout))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("T-E8-35 круг инструментами str_find (1 часть): "
          "splice->uva->kernel", ok, detail)
