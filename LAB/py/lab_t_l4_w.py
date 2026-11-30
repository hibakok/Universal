"""lab_t_l4_w.py — секция 16-W батареи: диффтесты str_cpy (E8.4d).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций; kfile читает реальные части KERNEL/L4-LIB);
         вызывается из lab_t_l4.run (конец секции 16; прецедент
         делегирования 16-S/16-M/16-X/16-Y/16-Z — лимит 500 строк).
         Self-contained: своя композиция _flat (хост — часть S) и
         прогон _run_c.
Выход: проверки T-E8-36..38 — диффтест кирпича K4-S005 str_cpy
         (SPEC/14 п. 4, рост LIB-1, срез E8.4d): реальные байты
         lib_s.uva; ветвь S — автономная (без зависимостей и без
         стека), ОДНО !include; r13/r14 программе не нужны.
Функция: сверка реализации K4-S005 с оракулом lab_l4.str_cpy
         на якорях CPYS (lab_l4_cases.py) — эффект кирпича в RAM
         (как у ветви M): тройной свидетель «инструмент == оракул
         == якорь» ПО ВСЕЙ RAM:
         (36) T-E8-36 str_cpy — все якоря CPYS: r1 = len, копия
              dst-зоны == якорю, ВСЯ RAM == модели оракула, консоль
              пуста, trap = 0, код 0 (терминатор NUL пишется, в len
              не входит; байты >= 0x80 проходят sext8/stb);
         (37) T-E8-37 ABI — сентинелы r5..r13/r15 (r13 —
              сентинелом: str_cpy стек НЕ использует — обязан
              вернуться нетронутым), r14 = 4096, RAM-слог
              результата len;
         (38) T-E8-38 сквозной круг ИНСТРУМЕНТАМИ: ОДНА часть
              (lib_s.uva) — splice.exe -> uva.exe (байты .UP ==
              ассемблеру оракула) -> kernel.exe; программа печатает
              len каждого якоря САМА (цифра '0'+r1 -> stb r14+0 —
              значения якорей <= 5; без ветвей C/N — автономность S);
              stdout == «<len>»+CRLF по последовательности якорей.
              Ядро не пересобирается (R7).
"""
import lab_l4 as L
import lab_run
import lab_splice
import lab_vm
from lab_l4_cases import CPYS

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_S = "projects/demo/../../KERNEL/L4-LIB/lib_s.uva"   # !include SPEC/14 п. 2
_MEM = 4096                            # memsize программ диффтеста
_RES = 300                             # RAM-слог результата str_cpy: [300..308)


def _hex2(bs):
    """Байты -> строка .data (hex2 через пробел; E7.4-3b)."""
    return " ".join("%02X" % b for b in bs)


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2 (как lab_t_l4_z._flat — self-contained
    по лимиту 500 строк): хост — часть S (str_cpy автономен; для круга
    T-E8-38 печатающий цикл — САМ программный, ветвь C не нужна).
    Оракул не нормализует ../ лексически — ключ host = полный путь."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_S: kfile("L4-LIB/lib_s.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run_c(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def run(check, kpath, kfile, kernel_host):
    """Секция 16-W: T-E8-36..38 (диффтест str_cpy, E8.4d, SPEC/14)."""

    # T-E8-36: диффтест S: str_cpy — все якоря CPYS (r1 = len; консоль
    # пуста — не печатающий кирпич, r14 не нужен; r13 не нужен — без
    # стека). Эффект — в RAM: сверка ПО ВСЕЙ RAM против модели оракула
    # (как ветвь M, T-E8-22..23) И копия dst-зоны — против якоря.
    # Якорь без NUL — ПОСЛЕДНИЙ (за .data нулевая RAM даёт терминатор).
    bad = []
    for s, dst, want_copy, want_len in CPYS:
        prog = (
            ".mem %d\n"
            ".data %s\n"                # строка -> RAM[0..)
            "const r1, 0\n"             # src = 0
            "const r2, %d\n"           # dst
            "call lib_str_cpy\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
        ) % (_MEM, _hex2(s), dst)
        r = _run_c(kfile, prog)
        m = bytearray(_MEM)
        m[0:len(s)] = s
        want = L.str_cpy(m, dst, 0)     # модель оракула на ВСЕЙ RAM
        if r.trap != 0 or r.exit_code != 0 or r.regs[1] != want \
                or r.console != b"" \
                or bytes(r.mem[0:_MEM]) != bytes(m[0:_MEM]) \
                or bytes(r.mem[dst:dst + want_len + 1]) != want_copy:
            bad.append("%r/%d: trap=%d len=%d != %d ram_eq=%s copy=%r"
                       % (s, dst, r.trap, r.regs[1], want,
                          bytes(r.mem[0:_MEM]) == bytes(m[0:_MEM]),
                          bytes(r.mem[dst:dst + r.regs[1] + 1])))
    check("T-E8-36 диффтест S: str_cpy == якорям CPYS (%d; len+копия; "
          "ВСЯ RAM == оракулу)" % len(CPYS), not bad,
          "; ".join(bad[:2]))

    # T-E8-37: диффтест S: ABI — сентинелы r5..r13/r15 (r13 — СЕНТИНЕЛОМ:
    # str_cpy стек НЕ использует — обязан вернуться нетронутым),
    # r14 = memsize (не нужен, но ставится — кирпич вернуть обязан),
    # результат r1 (len) сохраняется в RAM-слог stq
    s, dst, _wc, _wl = CPYS[0]          # "hello\0" -> 100, len = 5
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
        "call lib_str_cpy\n"            # r1 = 5 (len «hello»)
        "const r2, %d\n"
        "stq r2+0, r1\n"                # RAM[_RES.._RES+8) = 5 (LE)
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_s.uva\n"
    ) % (_MEM, _hex2(s), _MEM, dst, _RES)
    r = _run_c(kfile, prog)
    saved = [r.regs[i] for i in range(5, 14)] + [r.regs[15]]
    want_saved = list(range(5005, 5014)) + [5015]
    ok = (r.trap == 0 and r.exit_code == 0 and r.console == b""
          and saved == want_saved and r.regs[14] == _MEM
          and bytes(r.mem[_RES:_RES + 8]) == (5).to_bytes(8, "little"))
    check("T-E8-37 диффтест S: ABI str_cpy — r5..r13/r15 нетронуты, "
          "RAM-слог результата", ok,
          "trap=%d code=%d console=%r saved=%r r14=%d"
          % (r.trap, r.exit_code, r.console, saved, r.regs[14]))

    # T-E8-38: сквозной круг инструментами — ОДНА часть (lib_s.uva):
    # splice.exe -> uva.exe -> kernel.exe. Программа печатает len
    # каждого якоря САМА (цифра '0'+r1 -> stb r14+0 — значения якорей
    # <= 5, однозначные цифры; без ветвей C/N: автономность S доказана
    # кругом), по одному символу на строку. Строки якорей лежат в .data
    # ПОДРЯД (все .data копятся по порядку, E7.4-3b): src очередной
    # строки = накопленное смещение off (как T-E8-35 в lab_t_l4_z);
    # dst-адрес якоря непригоден для записи поверх соседей — копия
    # пишется в СВОЙ рабочий слот dst_work = 200 + k*32 (вне .data-зоны
    # строк); ядро не пересобирается (R7).
    lines = [".mem %d" % _MEM]
    addrs = []
    off = 0
    for s, _dst, _wc, _wl in CPYS:
        addrs.append(off)
        lines.append(".data " + _hex2(s))
        off += len(s)
    lines += ["const r14, %d" % _MEM]
    for k, (s, _dst, _wc, _wl) in enumerate(CPYS):
        lines += [
            "const r1, %d" % addrs[k],    # src = смещение строки
            "const r2, %d" % (200 + 32 * k),   # dst_work — свой слот
            "call lib_str_cpy",           # r1 = len
            "const r2, 48",               # '0'
            "add r1, r1, r2",             # '0' + len -> цифра
            "stb r14+0, r1",             # консоль += цифра
            "const r1, 13",
            "stb r14+0, r1",             # CR
            "const r1, 10",
            "stb r14+0, r1",             # LF
        ]
    lines += ["halt 0", "!include ../../KERNEL/L4-LIB/lib_s.uva"]
    prog = "\n".join(lines) + "\n"
    want_out = b"".join((str(wl).encode("ascii") + b"\r\n")
                        for _s, _d, _wc, wl in CPYS)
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
                  % (rs.exit_code, ru.exit_code, rk.exit_code, len(up),
                     rk.stdout[:24]))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("T-E8-38 круг инструментами S (1 часть): splice->uva->kernel",
          ok, detail)
