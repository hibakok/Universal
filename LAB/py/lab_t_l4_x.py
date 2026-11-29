"""lab_t_l4_x.py — секция 16-X батареи: диффтесты hex-кирпичей (E8.4a).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций); kfile читает реальные части KERNEL/L4-LIB;
         вызывается из lab_t_l4.run (конец секции 16; прецедент 16-S/16-M
         — делегирование по лимиту 500 строк). Self-contained: своя
         композиция _flat (хост — части C и N) и прогон _run_c.
Выход: проверки T-E8-27..29 — диффтест hex-пары ветви N (SPEC/14 п. 4,
         рост LIB-1, срез E8.4a): реальные байты lib_n.uva (новые метки
         lib_u64_to_hex_rev/lib_print_hex); зависимость ветви та же,
         что у N001/N002 — программа включает ОБЕ части (C и N).
Функция: сверка реализации K4-N004/K4-N005 с оракулом lab_l4.py
         на якорях HEX/HEXP (lab_l4_cases.py):
         (27) T-E8-27 u64_to_hex_rev — все якоря HEX: r1 = len И
              RAM-цифры после прогона (полный контракт карточки;
              реверс-порядок buf[0] = младшая цифра, заглавные A..F,
              без ведущих нулей; 0 -> len=1 "0");
         (28) T-E8-28 print_hex — все якоря HEXP: консоль == оракулу
              И якорным литералам; ABI: сентинелы r5..r12/r15 целы,
              r13 = sp сбалансирован (стек-слоты сняты), r14 = memsize;
         (29) T-E8-29 сквозной круг ИНСТРУМЕНТАМИ (эмуляция):
              splice.exe -> uva.exe -> kernel.exe печатают все якоря
              HEXP; консоль kernel == оракулу == якорю, байты .UP ==
              ассемблеру оракула. Ядро не пересобирается (R7).
"""
import lab_l4 as L
import lab_run
import lab_splice
import lab_vm
from lab_l4_cases import HEX, HEXP

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"   # !include SPEC/14 п. 2
_LIB_N = "projects/demo/../../KERNEL/L4-LIB/lib_n.uva"   # hex-кирпичи E8.4a
_MEM = 4096                            # memsize программ диффтеста
_SP = 4000                             # r13 = sp: слот стека N — RAM[3992..4000)
_BUF = 200                             # буфер hex-цифр: RAM[200..216) (>= 16 Б)


def _data64(v):
    """u64 -> 8 байтов LE строкой .data (значения шире imm32 грузятся
    ldq — const умеет только знаковый imm32, SPEC/12 п. 5)."""
    return " ".join("%02X" % b for b in (v & 0xFFFFFFFFFFFFFFFF)
                    .to_bytes(8, "little"))


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2 (как lab_t_l4._flat — self-contained
    по лимиту 500 строк): хост — части C и N (hex-кирпичи зависят
    от lib_buf_out_rev — ОБЯЗАТЕЛЬНЫ обе части, SPEC/14)."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_C: kfile("L4-LIB/lib_c.uva"),
            _LIB_N: kfile("L4-LIB/lib_n.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run_c(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def run(check, kpath, kfile, kernel_host):
    """Секция 16-X: T-E8-27..29 (диффтест hex-кирпичей, E8.4a)."""

    # T-E8-27: диффтест N004: u64_to_hex_rev — все якоря HEX
    # (r1 = len + RAM-цифры после прогона — полный контракт карточки)
    bad = []
    for v, rev, ln in HEX:
        prog = (
            ".mem %d\n"
            ".data %s\n"                # значение u64 -> RAM[0..8) (LE)
            "const r13, %d\n"           # sp — ветвь N использует стек
            "const r2, 0\n"
            "ldq r1, r2+0\n"            # r1 = значение (шире imm32)
            "const r2, %d\n"            # буфер hex-цифр
            "call lib_u64_to_hex_rev\n"
            "halt 0\n"
            "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
            "!include ../../KERNEL/L4-LIB/lib_n.uva\n"
        ) % (_MEM, _data64(v), _SP, _BUF)
        r = _run_c(kfile, prog)
        digits = r.mem[_BUF:_BUF + ln]
        if r.trap != 0 or r.exit_code != 0 or r.regs[1] != ln \
                or digits != rev.encode("ascii"):
            bad.append("%d: trap=%d len=%d mem=%r != %r/%d"
                       % (v, r.trap, r.regs[1], digits.decode("latin1"),
                          rev, ln))
    check("T-E8-27 диффтест N: u64_to_hex_rev == якорям HEX (%d; RAM+r1)"
          % len(HEX), not bad, "; ".join(bad[:2]))

    # T-E8-28: диффтест N005: print_hex — все якоря HEXP + ABI.
    # Значения грузятся ldq из .data; шаг/курсор/конец — в СОХРАНЯЕМЫХ
    # r6/r7/r8 (само ABI проверяется выполнением цикла); условие
    # цикла — во ВРЕМЕННУЮ r1 (lt затирает её — сентинелы r5/r9..r12/
    # r15 + баланс sp = r13 + r14 = memsize проверяются после halt).
    lines = [".mem %d" % _MEM]
    for v, _w in HEXP:
        lines.append(".data " + _data64(v))
    lines += [
        "const r13, %d" % _SP,           # sp — ветвь N использует стек
        "const r14, %d" % _MEM,
        "const r5, 5005",
        "const r9, 5009",
        "const r10, 5010",
        "const r11, 5011",
        "const r12, 5012",
        "const r15, 5015",
        "const r6, 8",                   # шаг (сохраняемый — цикл жив)
        "const r7, 0",                   # курсор
        "const r8, %d" % (8 * len(HEXP)),   # конец
        "x_loop:",
        "ldq r1, r7+0",
        "const r2, %d" % _BUF,
        "call lib_print_hex",
        "call lib_crlf_out",
        "add r7, r7, r6",
        "lt r1, r7, r8",                 # r1 = r7 < r8 (временная — ABI)
        "jnz r1, x_loop",
        "halt 0",
        "!include ../../KERNEL/L4-LIB/lib_c.uva",
        "!include ../../KERNEL/L4-LIB/lib_n.uva",
    ]
    r = _run_c(kfile, "\n".join(lines) + "\n")
    want = b"".join(L.print_hex(v) + L.crlf_out() for v, _w in HEXP)
    anchor = b"".join((s + "\r\n").encode("ascii") for _v, s in HEXP)
    saved = [r.regs[i] for i in (5, 9, 10, 11, 12, 15)]
    ok = (r.trap == 0 and r.exit_code == 0 and r.console == want
          and r.console == anchor
          and saved == [5005, 5009, 5010, 5011, 5012, 5015]
          and r.regs[13] == _SP and r.regs[14] == _MEM)
    check("T-E8-28 диффтест N: print_hex == оракулу и якорям HEXP (%d) "
          "+ ABI" % len(HEXP), ok,
          "trap=%d code=%d console=%r saved=%r r13=%d r14=%d"
          % (r.trap, r.exit_code, r.console[:40], saved, r.regs[13],
             r.regs[14]))

    # T-E8-29: сквозной круг инструментами — hex-кирпичи в реальном
    # конвейере (эмуляция): splice.exe (две части C+N) -> uva.exe
    # (байты .UP == ассемблеру оракула) -> kernel.exe (stdout ==
    # оракулу И якорю). Ядро не пересобирается (R7) — библиотека
    # внешние исходники.
    prog = "\n".join(lines[:1 + len(HEXP)]) + "\n" + "\n".join([
        "const r13, %d" % _SP,
        "const r14, %d" % _MEM,
        "const r6, 8",
        "const r7, 0",
        "const r8, %d" % (8 * len(HEXP)),
        "x_loop:",
        "ldq r1, r7+0",
        "const r2, %d" % _BUF,
        "call lib_print_hex",
        "call lib_crlf_out",
        "add r7, r7, r6",
        "lt r1, r7, r8",
        "jnz r1, x_loop",
        "halt 0",
        "!include ../../KERNEL/L4-LIB/lib_c.uva",
        "!include ../../KERNEL/L4-LIB/lib_n.uva",
    ]) + "\n"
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
    check("T-E8-29 круг инструментами hex (2 части): splice->uva->kernel",
          ok, detail)
