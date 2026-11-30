"""lab_t_l4_n.py — секция 16-N батареи: диффтесты байтового hex-кирпича
K4-N006 lib_hex_byte (E10.3-2 — подъём проектного кирпича hexdb_byte
E10.1 в библиотеку L4: второй потребитель — проекты hexdump и console).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций); kfile читает реальные части KERNEL/L4-LIB;
         вызывается из lab_t_l4.run (конец секции 16; прецеденты
         делегирования 16-S/16-M/16-X/16-Y/16-Z/16-W — лимит 500
         строк). Self-contained: своя композиция _flat (хост — части
         C и N) и прогон _run_c.
Выход: проверки T-E8-39..41 — диффтест кирпича ветви N (SPEC/14 п. 4,
         рост LIB-1, срез E10.3-2): реальные байты lib_n.uva (новая
         метка lib_hex_byte); зависимость ветви — та же, что у hex-пары
         E8.4a (программа включает ОБЕ части: C и N — lib_print_hex
         зовёт lib_buf_out_rev).
Функция: сверка реализации K4-N006 с оракулом lab_l4.py на якорях
         HEXB (lab_l4_cases.py):
         (39) T-E8-39 hex_byte — все якоря HEXB: консоль == оракулу
              И якорному литералу «%02X» на якорь (байт грузится ldb
              из .data — путь sext8, как у потребителей; значения
              шире imm32 не нужны: байт один);
         (40) T-E8-40 ABI hex_byte — программа ЦИКЛОМ печатает все
              якоря HEXB + CRLF: сентинелы r5..r12/r15 целы, r13 = sp
              СБАЛАНСИРОВАН после вызовов (кадр [sp-16,sp) снят),
              r14 = memsize;
         (41) T-E8-41 сквозной круг ИНСТРУМЕНТАМИ (эмуляция):
              splice.exe -> uva.exe -> kernel.exe печатают все якоря;
              консоль kernel == оракулу == якорю, байты .UP ==
              ассемблеру оракула. Ядро не пересобирается (R7).
"""
import lab_l4 as L
import lab_run
import lab_splice
import lab_vm
from lab_l4_cases import HEXB

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"   # !include SPEC/14 п. 2
_LIB_N = "projects/demo/../../KERNEL/L4-LIB/lib_n.uva"   # lib_hex_byte E10.3-2
_MEM = 4096                            # memsize программ диффтеста
_SP = 4000                             # r13 = sp: кадр N006 — RAM[3984..4000)
_BUF = 200                             # буфер цифр: RAM[200..216) (>= 16 Б)


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2 (как lab_t_l4_x._flat — self-contained
    по лимиту 500 строк): хост — части C и N (hex-кирпичи зависят
    от lib_buf_out_rev — ОБЯЗАТЕЛЬНЫ обе части, SPEC/14)."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_C: kfile("L4-LIB/lib_c.uva"),
            _LIB_N: kfile("L4-LIB/lib_n.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run_c(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def _loop_prog(data, sentinels):
    """Программа-цикл по якорям HEXB: байты в .data подряд, курсор r7,
    шаг r6, конец r8 (сохраняемые — вызовы кирпичей, ABI); условие
    цикла — во ВРЕМЕННУЮ r1 (lt затирает её — урок T-E8-28)."""
    lines = [".mem %d" % _MEM,
             ".data " + " ".join("%02X" % (v & 0xFF) for v, _w in HEXB)]
    if sentinels:
        lines += ["const r%d, %d" % (i, s)
                  for i, s in ((5, 5005), (9, 5009), (10, 5010),
                               (11, 5011), (12, 5012), (15, 5015))]
    lines += [
        "const r13, %d" % _SP,           # sp — ветвь N использует стек
        "const r14, %d" % _MEM,
        "const r6, 1",                   # шаг (сохраняемый — цикл жив)
        "const r7, 0",                   # курсор (индекс байта в .data)
        "const r8, %d" % len(HEXB),      # конец
        "n_loop:",
        "mov r1, r7",
        "ldb r1, r1+0",                  # байт якоря (sext8 при >= 0x80)
        "const r2, %d" % _BUF,           # буфер цифр (ABI: даёт вызывающий)
        "call lib_hex_byte",
        "call lib_crlf_out",
        "add r7, r7, r6",
        "lt r1, r7, r8",                 # r1 = r7 < r8 (временная — ABI)
        "jnz r1, n_loop",
        "halt 0",
        "!include ../../KERNEL/L4-LIB/lib_c.uva",
        "!include ../../KERNEL/L4-LIB/lib_n.uva",
    ]
    return "\n".join(lines) + "\n"


def run(check, kpath, kfile, kernel_host):
    """Секция 16-N: T-E8-39..41 (диффтест байтового hex-кирпича, E10.3-2)."""

    # T-E8-39: диффтест N006: hex_byte — все якоря HEXB (консоль ==
    # оракулу И якорному литералу; байт грузится ldb из .data — путь
    # sext8, как у потребителей hexdump/console)
    bad = []
    for v, w in HEXB:
        prog = (
            ".mem %d\n"
            ".data %02X\n"                # байт якоря -> RAM[0]
            "const r13, %d\n"             # sp — ветвь N использует стек
            "const r14, %d\n"
            "const r1, 0\n"
            "ldb r1, r1+0\n"              # r1 = RAM[0] (sext8 при >= 0x80)
            "const r2, %d\n"              # буфер цифр
            "call lib_hex_byte\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
            "!include ../../KERNEL/L4-LIB/lib_n.uva\n"
        ) % (_MEM, v & 0xFF, _SP, _MEM, _BUF)
        r = _run_c(kfile, prog)
        if r.trap != 0 or r.exit_code != 0 \
                or r.console != L.hex_byte(v) \
                or r.console != w.encode("ascii"):
            bad.append("%d: trap=%d out=%r != %r"
                       % (v, r.trap, r.console.decode("latin1"), w))
    check("T-E8-39 диффтест N: hex_byte == оракулу и якорям HEXB (%d)"
          % len(HEXB), not bad, "; ".join(bad[:2]))

    # T-E8-40: ABI hex_byte — цикл по всем якорям: сентинелы r5..r12/r15
    # целы, r13 = sp сбалансирован (кадр [sp-16,sp) снят КАЖДЫМ вызовом),
    # r14 = memsize; консоль == оракулу (составные CRLF после каждого)
    r = _run_c(kfile, _loop_prog(None, True))
    want = b"".join(L.hex_byte(v) + L.crlf_out() for v, _w in HEXB)
    anchor = b"".join((w + "\r\n").encode("ascii") for _v, w in HEXB)
    saved = [r.regs[i] for i in (5, 9, 10, 11, 12, 15)]
    ok = (r.trap == 0 and r.exit_code == 0 and r.console == want
          and r.console == anchor
          and saved == [5005, 5009, 5010, 5011, 5012, 5015]
          and r.regs[13] == _SP and r.regs[14] == _MEM)
    check("T-E8-40 диффтест N: ABI hex_byte == оракулу (%d) + сентинелы + "
          "баланс sp" % len(HEXB), ok,
          "trap=%d code=%d console=%r saved=%r r13=%d r14=%d"
          % (r.trap, r.exit_code, r.console[:32], saved, r.regs[13],
             r.regs[14]))

    # T-E8-41: сквозной круг инструментами — lib_hex_byte в реальном
    # конвейере (эмуляция): splice.exe (две части C+N) -> uva.exe (байты
    # .UP == ассемблеру оракула) -> kernel.exe (stdout == оракулу И
    # якорю). Ядро не пересобирается (R7) — библиотека внешние исходники.
    prog = _loop_prog(None, False)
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
              and up == lab_vm.assemble(flat.decode("utf-8")))
        detail = ("splice=%d uva=%d kernel=%d up=%dБ console=%r"
                  % (rs.exit_code, ru.exit_code, rk.exit_code,
                     len(up), rk.stdout[:24]))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("T-E8-41 круг инструментами hex_byte (2 части): "
          "splice->uva->kernel", ok, detail)
