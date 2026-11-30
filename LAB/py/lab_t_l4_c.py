"""lab_t_l4_c.py — секция 16-C батареи: диффтесты ветви C (E8.2a).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций; kfile читает реальные части KERNEL/L4-LIB);
         вызывается из lab_t_l4.run (прецедент делегирования
         16-S/16-M/16-X/16-Y/16-Z/16-W — лимит 500 строк, сессия 101).
         Self-contained: своя композиция _flat (хост — часть C) и
         прогон _run_c.
Выход: проверки T-E8-08..11 — диффтесты ветви C (консоль, E8.2a):
         реальные байты lib_c.uva; ОДНО !include (без зависимостей).
Функция: (08) chr_out/crlf_out == оракулу; (09) buf_out/
         buf_out_rev == якорям BUF (вкл. len=0); (10) ABI —
         сентинелы r5..r13/r15 + r14 = memsize; (11) сквозной круг
         инструментами splice.exe -> uva.exe -> kernel.exe.
"""
import lab_l4 as L
import lab_run
import lab_splice
import lab_vm
from lab_l4_cases import BUF

_ROOT = "projects/demo/demo.uva"       # программа-потребитель (виртуальный путь)
_LIB_C = "projects/demo/../../KERNEL/L4-LIB/lib_c.uva"   # !include SPEC/14 п. 2
_MEM = 4096                            # memsize программ диффтеста


def _flat(kfile, prog):
    """Композиция SPEC/14 п. 2: хост — часть C (как в lab_t_l4._flat)."""
    host = {_ROOT: prog.encode("utf-8"),
            _LIB_C: kfile("L4-LIB/lib_c.uva")}
    return lab_splice.splice(_ROOT, host).decode("utf-8")


def _run_c(kfile, prog):
    """Плоский текст -> прогон оракулом UNIVM (lab_vm.run_asm)."""
    return lab_vm.run_asm(_flat(kfile, prog))


def run(check, kpath, kfile, kernel_host):
    """Секция 16-C: T-E8-08..11 (диффтесты ветви C, E8.2a, SPEC/14)."""

    # T-E8-08: диффтест chr_out/crlf_out — lib_c.uva == оракулу
    prog = (
        ".mem %d\n"
        "const r14, %d\n"
        "const r1, 321\n"                # 0x141 -> байт 0x41 'A' (AND 255)
        "call lib_chr_out\n"
        "const r1, 0\n"
        "call lib_chr_out\n"
        "const r1, 255\n"
        "call lib_chr_out\n"
        "call lib_crlf_out\n"
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
    ) % (_MEM, _MEM)
    r = _run_c(kfile, prog)
    want = L.chr_out(321) + L.chr_out(0) + L.chr_out(255) + L.crlf_out()
    check("T-E8-08 диффтест C: chr_out/crlf_out (splice+run_asm)",
          r.trap == 0 and r.exit_code == 0 and r.console == want,
          "trap=%d code=%d console=%r != %r"
          % (r.trap, r.exit_code, r.console, want))

    # T-E8-09: диффтест buf_out/buf_out_rev — все якоря BUF (+ len=0)
    bad = []
    for buf, direct, rev in BUF:
        lines = [".mem %d" % _MEM]
        if buf:                          # пустой буфер — без .data (нет байтов)
            lines.append(".data " + " ".join("%02X" % b for b in buf))
        lines += [
            "const r14, %d" % _MEM,
            "const r1, 0",
            "const r2, %d" % len(buf),
            "call lib_buf_out",
            "const r1, 0",
            "const r2, %d" % len(buf),
            "call lib_buf_out_rev",
            "call lib_crlf_out",
            "halt 0",
            "!include ../../KERNEL/L4-LIB/lib_c.uva",
        ]
        r = _run_c(kfile, "\n".join(lines) + "\n")
        want = (direct.encode("latin1") + rev.encode("latin1")
                + L.crlf_out())
        if r.trap != 0 or r.exit_code != 0 or r.console != want:
            bad.append("%r: trap=%d code=%d %r != %r"
                       % (buf, r.trap, r.exit_code, r.console, want))
    check("T-E8-09 диффтест C: buf_out/buf_out_rev == якорям BUF (%d)"
          % len(BUF), not bad, "; ".join(bad[:2]))

    # T-E8-10: диффтест ABI — сохраняемые r5..r13/r15 нетронуты, r14 жив
    prog = (
        ".mem %d\n"
        ".data 41 42 43 44 45\n"         # "ABCDE" -> RAM[0..5)
        "const r14, %d\n"
        "const r5, 5005\n"
        "const r6, 5006\n"
        "const r7, 5007\n"
        "const r8, 5008\n"
        "const r9, 5009\n"
        "const r10, 5010\n"
        "const r11, 5011\n"
        "const r12, 5012\n"
        "const r13, 5013\n"
        "const r15, 5015\n"
        "const r1, 321\n"                # 0x141 -> 'A'
        "call lib_chr_out\n"
        "call lib_crlf_out\n"
        "const r1, 0\n"                  # r1/r2 затёрты вызовом — перезагружаем
        "const r2, 5\n"                  # (ABI: r1..r4 — временные)
        "call lib_buf_out\n"
        "const r1, 0\n"
        "const r2, 5\n"
        "call lib_buf_out_rev\n"
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
    ) % (_MEM, _MEM)
    r = _run_c(kfile, prog)
    want = (L.chr_out(321) + L.crlf_out() + L.buf_out(b"ABCDE")
            + L.buf_out_rev(b"ABCDE"))
    saved = [r.regs[i] for i in range(5, 14)] + [r.regs[15]]
    want_saved = list(range(5005, 5014)) + [5015]
    ok = (r.trap == 0 and r.exit_code == 0 and r.console == want
          and saved == want_saved and r.regs[14] == _MEM)
    check("T-E8-10 диффтест C: ABI — r5..r13/r15 сохранены, r14 = memsize",
          ok, "trap=%d code=%d console=%r saved=%r r14=%d"
          % (r.trap, r.exit_code, r.console, saved, r.regs[14]))

    # T-E8-11: сквозной круг инструментами (эмуляция) — композиция
    # SPEC/14 п. 2 реальным splice.exe, сборка реальным uva.exe
    # (байты .UP == ассемблеру оракула), исполнение реальным kernel.exe
    # (консоль == оракулу библиотеки). Ядро не пересобирается —
    # библиотека внешние исходники (правило R7).
    prog = (
        ".mem %d\n"
        ".data 41 42 43 44 45\n"          # "ABCDE" -> RAM[0..5)
        "const r14, %d\n"
        "const r1, 321\n"                 # 0x141 -> 'A' (AND 255)
        "call lib_chr_out\n"
        "call lib_crlf_out\n"
        "const r1, 0\n"
        "const r2, 5\n"
        "call lib_buf_out\n"
        "const r1, 0\n"
        "const r2, 5\n"
        "call lib_buf_out_rev\n"
        "call lib_crlf_out\n"
        "halt 0\n"
        "!include ../../KERNEL/L4-LIB/lib_c.uva\n"
    ) % (_MEM, _MEM)
    want = (L.chr_out(321) + L.crlf_out() + L.buf_out(b"ABCDE")
            + L.buf_out_rev(b"ABCDE") + L.crlf_out())
    try:
        rs = lab_run.run_kv(kpath("L1-SPLICE/splice.exe"),
                            ["projects/demo/demo.uva", "demo.flat.uva"],
                            {_ROOT: prog.encode("utf-8"),
                             _LIB_C: kfile("L4-LIB/lib_c.uva")})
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
                     len(up), rk.stdout))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("T-E8-11 круг инструментами: splice->uva->kernel == оракулу",
          ok, detail)
