"""lab_t_l4_h.py — секция 16-H батареи: диффтесты ПАРСЕРА u64 из hex-строки
K4-N007 hex_dig + K4-N008 hex_to_u64 (E10.4 — рост LIB-1, SPEC/14 п. 7:
обращение hex-пары E8.4a; первый потребитель — команда `dump <hex-адрес>`
проекта console).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций); kfile читает реальные части KERNEL/L4-LIB;
         вызывается из lab_t_l4.run (конец секции 16; прецеденты
         делегирования 16-S/16-M/16-X/16-Y/16-Z/16-W/16-N — лимит 500
         строк). Self-contained: своя композиция _flat (хост — части
         C и N) и прогон _run_c.
Выход: проверки T-E8-42..44 — диффтесты ветви N (SPEC/14 п. 4, рост
         LIB-1, срез E10.4): реальные байты lib_n.uva (новые метки
         lib_hex_dig/lib_hex_to_u64); зависимость ветви — hex-пара
         E8.4a (программа включает ОБЕ части: C и N — lib_print_hex
         зовёт lib_buf_out_rev; T-E8-44 печатает через lib_print_u64).
Функция: сверка реализации K4-N007/N008 с оракулом lab_l4.py на якорях
         DIG/HEXU (lab_l4_cases.py):
         (42) T-E8-42 hex_dig — все якоря DIG: программа ЦИКЛОМ по
              байтам .data (курсор r7, шаг r6, конец r8 — сохраняемые,
              вызовы в теле цикла; условие — во временной r1) кладёт
              результат stb в RAM[200+i]; сентинелы r5..r12/r15 целы,
              r13 — СЕНТИНЕЛОМ (hex_dig стек НЕ использует, как ветвь
              S), r14 = memsize; сверка: байты результатов == якорям,
              сентинелы целы, консоль пуста;
         (43) T-E8-43 hex_to_u64 — все якоря HEXU (одна программа на
              якорь: строка в .data, грузится адресом 0; сентинелы
              r5..r12/r15, r13 = sp = 4000 — кадр [sp-24, sp)):
              результаты stq в слоги [300]/[308]; сверка: v/n == якорю,
              сентинелы целы, r13 = 4000 (баланс кадра), trap = 0;
              ПЛЮС раунд-трип hex_to_u64(print_hex(v)) == (v, len) на
              якорях HEXP (чистый Python — обращение пары E8.4a);
         (44) T-E8-44 сквозной круг ИНСТРУМЕНТАМИ (эмуляция):
              splice.exe -> uva.exe -> kernel.exe: развёрнутая
              программа (блок на якорь: адрес строки const, вызов,
              печать v + CRLF + n + CRLF через lib_print_u64 — строки
              в .data через NUL-разделитель, адреса — накопленные
              смещения) печатает все якоря; консоль kernel == оракулу
              == якорным литералам, байты .UP == ассемблеру оракула.
              Ядро не пересобирается (R7).
"""
import lab_l4 as L
import lab_run
import lab_splice
import lab_vm
from lab_l4_cases import DIG, HEXU, HEXP

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"   # !include SPEC/14 п. 2
_LIB_N = "projects/demo/../../KERNEL/L4-LIB/lib_n.uva"   # hex-парсер E10.4
_MEM = 4096                            # memsize программ диффтеста
_SP = 4000                             # r13 = sp: кадр N008 — RAM[3976..4000)
_SLOT = 300                            # слоги результатов: [300] = v, [308] = n


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2 (как lab_t_l4_n._flat — self-contained
    по лимиту 500 строк): хост — части C и N (print_u64 зависит от
    lib_buf_out_rev — ОБЯЗАТЕЛЬНЫ обе части, SPEC/14)."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_C: kfile("L4-LIB/lib_c.uva"),
            _LIB_N: kfile("L4-LIB/lib_n.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run_c(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def _dig_prog(sentinels):
    """Программа-цикл по якорям DIG: байты в .data подряд, результат
    каждого — stb в RAM[200+i]; сентинелы r5..r12/r15 (r13 — СЕНТИНЕЛОМ:
    hex_dig стек НЕ использует), r14 = memsize. Регистры: r6 = шаг,
    r7 = курсор, r8 = конец (сохраняемые — вызов в теле цикла);
    r1/r2/r3/r4 — временные (аргумент/результат/адрес слота)."""
    lines = [".mem %d" % _MEM,
             ".data " + " ".join("%02X" % (b & 0xFF) for b, _w in DIG)]
    if sentinels:
        lines += ["const r%d, %d" % (i, s)
                  for i, s in ((5, 5005), (9, 5009), (10, 5010),
                               (11, 5011), (12, 5012), (15, 5015))]
    lines += [
        "const r13, %d" % (5013 if sentinels else 4000),
        "const r14, %d" % _MEM,
        "const r6, 1",                   # шаг (сохраняемый — цикл жив)
        "const r7, 0",                    # курсор (индекс байта в .data)
        "const r8, %d" % len(DIG),       # конец
        "d_loop:",
        "mov r1, r7",
        "ldb r1, r1+0",                  # байт якоря (sext8 при >= 0x80)
        "call lib_hex_dig",               # r1 = 0..15 | 16
        "const r2, 200",                  # массив результатов: 200+i
        "add r2, r2, r7",
        "stb r2+0, r1",
        "add r7, r7, r6",
        "lt r1, r7, r8",                  # r1 = r7 < r8 (временная — ABI)
        "jnz r1, d_loop",
        "halt 0",
        "!include ../../KERNEL/L4-LIB/lib_c.uva",
        "!include ../../KERNEL/L4-LIB/lib_n.uva",
    ]
    return "\n".join(lines) + "\n"


def _u64_prog(data):
    """Программа на якорь HEXU: строка в .data (адрес 0), сентинелы
    r5..r12/r15 (НЕ трогаются: v/n пишутся stq из r1/r2 через адресный
    r4 — программа не занимает сохраняемые), r13 = sp (кадр N008
    [sp-24, sp)), результаты — слоги [300] = v, [308] = n."""
    return (
        ".mem %d\n"
        ".data %s\n"
        "const r5, 5005\n"
        "const r6, 5006\n"
        "const r7, 5007\n"
        "const r8, 5008\n"
        "const r9, 5009\n"
        "const r10, 5010\n"
        "const r11, 5011\n"
        "const r12, 5012\n"
        "const r15, 5015\n"
        "const r13, %d\n"          # sp — кадр N008 [sp-24, sp)
        "const r14, %d\n"
        "const r1, 0\n"           # addr строки (в .data с адреса 0)
        "call lib_hex_to_u64\n"    # r1 = v, r2 = n (r3/r4 — мусор ABI)
        "const r4, %d\n"
        "stq r4+0, r1\n"           # слог [300] = v
        "const r4, %d\n"
        "stq r4+0, r2\n"           # слог [308] = n
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
        "!include ../../KERNEL/L4-LIB/lib_n.uva\n"
    ) % (_MEM, " ".join("%02X" % b for b in data), _SP, _MEM,
         _SLOT, _SLOT + 8)


def _circle_prog():
    """Развёрнутая программа по всем якорям HEXU (блок на якорь):
    строки в .data через NUL-разделитель, адреса — накопленные смещения;
    блок: const r1, <адрес> -> call lib_hex_to_u64 -> v в r5, n в r6 ->
    печать v + CRLF + n + CRLF (lib_print_u64; r5/r6 — сохраняемые)."""
    lines = [".mem %d" % _MEM]
    off, blocks = 0, []
    for data, _v, _n in HEXU:
        lines.append(".data " + " ".join("%02X" % b for b in data)
                     + " 00")                # NUL-разделитель строк
        blocks.append((off, len(data)))
        off += len(data) + 1
    lines += ["const r13, %d" % _SP, "const r14, %d" % _MEM]
    for off, _ln in blocks:
        lines += [
            "const r1, %d" % off,           # addr строки якоря
            "call lib_hex_to_u64",           # r1 = v, r2 = n
            "mov r5, r1",                    # v — в сохраняемый r5
            "mov r6, r2",                    # n — в сохраняемый r6
            "mov r1, r5",
            "const r2, 200",                 # буфер цифр (ABI: даёт вызывающий)
            "call lib_print_u64",
            "call lib_crlf_out",
            "mov r1, r6",
            "const r2, 200",
            "call lib_print_u64",
            "call lib_crlf_out",
        ]
    lines += ["halt 0",
              "!include ../../KERNEL/L4-LIB/lib_c.uva",
              "!include ../../KERNEL/L4-LIB/lib_n.uva"]
    return "\n".join(lines) + "\n"


def run(check, kpath, kfile, kernel_host):
    """Секция 16-H: T-E8-42..44 (диффтесты hex-парсера, E10.4)."""

    # T-E8-42: hex_dig — цикл по всем якорям DIG: результаты == якорям
    # (байты грузятся ldb — путь sext8, как у потребителей), сентинелы
    # r5..r12/r15 целы, r13 — сентинелом (стек не используется), r14 =
    # memsize, консоль пуста
    r = _run_c(kfile, _dig_prog(True))
    got = bytes(r.mem[200:200 + len(DIG)])
    want = bytes(w for _b, w in DIG)
    saved = [r.regs[i] for i in (5, 9, 10, 11, 12, 15)]
    ok = (r.trap == 0 and r.exit_code == 0 and r.console == b""
          and got == want
          and saved == [5005, 5009, 5010, 5011, 5012, 5015]
          and r.regs[13] == 5013 and r.regs[14] == _MEM)
    check("T-E8-42 диффтест H: hex_dig == якорям DIG (%d) + сентинелы"
          " (r13 — сентинел)" % len(DIG), ok,
          "trap=%d code=%d got=%r want=%r saved=%r r13=%d r14=%d"
          % (r.trap, r.exit_code, got, want, saved, r.regs[13],
             r.regs[14]))

    # T-E8-43: hex_to_u64 — все якоря HEXU (одна программа на якорь:
    # строка в .data, v/n — в слоги [300]/[308]); сентинелы r5..r12/r15
    # (r5/r6 заняты результатами ПОСЛЕ вызова — сентинелы ставятся ДО,
    # проверяются r9..r12/r15 + баланс sp: r13 = 4000 — кадр снят);
    # ПЛЮС раунд-трип hex_to_u64(print_hex(v)) == (v, len) на HEXP
    bad = []
    for data, v, n in HEXU:
        r = _run_c(kfile, _u64_prog(data))
        gotv = int.from_bytes(r.mem[_SLOT:_SLOT + 8], "little")
        gotn = int.from_bytes(r.mem[_SLOT + 8:_SLOT + 16], "little")
        if r.trap != 0 or r.exit_code != 0 \
                or gotv != v or gotn != n \
                or r.regs[13] != _SP or r.regs[14] != _MEM \
                or [r.regs[i] for i in range(5, 13)] != \
                list(range(5005, 5013)) or r.regs[15] != 5015:
            bad.append("%r: trap=%d v=%X n=%d (хотели %X/%d) r13=%d"
                       % (data[:8], r.trap, gotv, gotn, v, n, r.regs[13]))
    # раунд-трип на якорях HEXP (чистый Python): разбор того, что печатает
    # print_hex, возвращает то же значение и длину записи
    rtok = all(L.hex_to_u64(s.encode("ascii")) == (v, len(s))
               for v, s in HEXP)
    check("T-E8-43 диффтест H: hex_to_u64 == якорям HEXU (%d) + ABI"
          " (баланс sp) + раунд-трип HEXP (%d)" % (len(HEXU), len(HEXP)),
          not bad and rtok, "; ".join(bad[:2]))

    # T-E8-44: сквозной круг инструментами — hex-парсер в реальном
    # конвейере (эмуляция): splice.exe (две части C+N) -> uva.exe (байты
    # .UP == ассемблеру оракула) -> kernel.exe (stdout == оракулу И
    # якорным литералам «v\r\nn\r\n»). Ядро не пересобирается (R7).
    prog = _circle_prog()
    want = b"".join(L.print_u64(v) + L.crlf_out() + L.print_u64(n)
                    + L.crlf_out() for _d, v, n in HEXU)
    anchor = b"".join((str(v) + "\r\n" + str(n) + "\r\n").encode("ascii")
                      for _d, v, n in HEXU)
    try:
        rs = lab_run.run_kv(kpath("L1-SPLICE/splice.exe"),
                            ["projects/demo/demo.uva", "demo.flat.uva"],
                            {_ROOT: prog.encode("utf-8"),
                             _LIB_C: kfile("L4-LIB/lib_c.uva"),
                             _LIB_N: kfile("L4-LIB/lib_n.uva")})
        flat = rs.files.get("demo.flat.uva", b"")
        ru = lab_run.run_kv(kpath("L3-UVA/uva.exe"),
                            ["demo.flat.uva", "demo.up"],
                            {"demo.flat.uva": flat})
        up = ru.files.get("demo.up", b"")
        rk = lab_run.run_kv(kpath("L3-UNIVM/kernel.exe"), ["demo.up"],
                            {"demo.up": up})
        ok = (rs.exit_code == 0 and ru.exit_code == 0
              and rk.exit_code == 0 and rk.stdout == want
              and rk.stdout == anchor
              and up == lab_vm.assemble(flat.decode("utf-8")))
        detail = ("splice=%d uva=%d kernel=%d up=%dБ out=%dБ"
                  % (rs.exit_code, ru.exit_code, rk.exit_code, len(up),
                     len(rk.stdout)))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("T-E8-44 круг инструментами hex-парсер (2 части): "
          "splice->uva->kernel == якорям", ok, detail)
