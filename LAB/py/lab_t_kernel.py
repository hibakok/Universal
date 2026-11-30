"""lab_t_kernel.py — секция 14 батареи: ядро kernel.exe (M3-UNIVM, E7.2).

Вход:  функции kpath/kfile/kernel_host от lab_verify (путь/чтение файлов
       KERNEL/), счётчик check.
Выход: проверки T-E7-09..18 + T-E7-32/33/34/37 (срезы E7.2-1..4 ядра
       на WALL + E7.4-2a контейнер v2 + E7.4-2b ALU v1 + E7.4-2c
       call/ret + E10.2-2 клавиатура/stdin): сборка ядра конвейером
       инструментов под эмуляцией (фикс-пункт воспроизводимости
       артефактов), контракт CLI/контейнера .UP, диффтест ядра
       с оракулом lab_vm на корпусе срезов.
Функция: доказать, что ядро kernel.exe (KERNEL/L3-UNIVM) собирается из
         kernel.wall самими инструментами репозитория (wall/enc/brick/
         pegen) байт-в-байт и исполняет программы .UP в точном
         соответствии с оракулом UNIVM (консоль/код возврата/ловушки/
         счётчик шагов в диагностике).
Срез E7.2-1: halt-программы и перво-инструкция-ловушка; срез
E7.2-2: регистры + ALU (опкоды 01..0B) — декодирование (поля-
заполнители -> ловушка 1), границы выборки (обрезки -> 2), точные
счётчики шагов и отсутствие ложных ловушек. Срез E7.2-3: память и
устройства — опкоды 0C..0F (RAM, sext8, невыровненные слова, окно
устройств: окно+0 = консоль; чтение окна = 0, резерв игнорируется),
границы SPEC/12 п. 3.3 (ловушки 3/4), memsize = 0. Срез E7.2-4
(ФИНАЛ этапа): переходы jmp/jnz (10..11 — петли вперёд/назад, не
взят, границы кода; полный корпус программ T-E7-04..08 — demo/ops/
dev) и ПРЕДЕЛ ШАГОВ: trap 6, лимит — необязательный 2-й аргумент
CLI (0..2147483647, умолчание 200 млн), проверка ДО выборки
инструкции — как параметр max_steps оракула run().
Срез E7.4-2a: контейнер .UP v2 — ядро принимает версии {1, 2} и
секцию данных (dataoff = 24+codesize): данные -> RAM[0:datalen]
при загрузке; отказы LEN/RES/DATA — в порядке оракула parse_up;
диффтест v0-программ с .data (данные наблюдаемы ldb + консоль).
Срез E7.4-2b: ALU v1 — опкоды 13..16 (mul/div/mod/sra, F1) +
ловушка 7 (div/mod при rb = 0, после проверки полей); беззнаковое
div/mod и арифметический sra собираются в ядре из простых операций
WALL (K3-V112 udivmod — фундамент; границы путей b = 2^63 / b > 2^63).
Срез E7.4-2c: call/ret — опкоды 17..18 (F3/F0) + аппаратный стек
вызовов глубины 1024 (K3-V117/K3-V118, глобали cstack[1024]/csp;
ловушка 5: call при полном / ret при пустом); порядок проверок
SPEC/12 п. 7 (поля — ловушка 1 — ПЕРЕД стеком — ловушка 5).
Срез E10.2-2: КЛАВИАТУРА — порт stdin (SPEC/12 п. 6): окно+1 —
данные (ldb потребляет байт stdin: ReadFile(hstdin, 1), sext8),
окно+2 — состояние (1/0 БЕЗ потребления; пробное чтение не теряет
байт), запись в +1/+2 — игнор, конец потока — данные 0 и состояние
0, НЕ ловушка, NUL — обычный байт. Диффтест T-E7-37: _diff подаёт
inp оракулу и stdin ядру (эмулятор LAB: как kernel.exe < input.txt);
программы — корпус оракула T-E7-36 (KEY_*: эхо на 3 входах с
якорными шагами, запись-игнор, состояние без потребления, конец
потока) + граница окна при вводе (резерв/ловушка 3 — регресс
среза E7.2-3). Пустой вход = v0-резерв (обратная совместимость).
Корпуса программ — lab_t_kernel_corpus.py (данные; лимит 500 строк)
и lab_t_kernel_corpus_v1.py (ISA v1: ALU + call/ret; выделен по
тому же лимиту; FACT_VM — переиспользование корпуса оракула).
"""
import os
import tempfile

import lab_l2
import lab_splice
import lab_run
import lab_vm
import lab_t_kernel_corpus as corpus
import lab_t_kernel_corpus_v1 as corpus_v1
import lab_t_vm_corpus as vm_corpus   # KEY_* — клавиатура (T-E7-37)

S_USE = b"U-L3-UNIVM CMDS: KERNEL <FILE.UP> [STEPS]\r\n"
S_LONG = b"U-L3-UNIVM ERR=LONG NAME\r\n"
S_OUP = b"U-L3-UNIVM ERR=OPEN UP\r\n"

# резерв окна и граница при активном вводе (T-E7-37): чтение окна+3 —
# 0 (резерв), запись окна+3 — игнор, ldb за окном (memsize+4096) —
# ловушка 3; перед этим байт из stdin потреблён (эхо в консоль —
# ввод активен, границы среза E7.2-3 не задеты портом E10.2-2)
_KEYB_VM = """\
; UNIVERSAL / UNIVM v0 / клавиатура: резерв окна + граница при вводе.
.mem 4096
const r1, 4096
ldb r2, r1+1         ; 'A' = 65 — ввод активен (потребление)
stb r1+0, r2         ; эхо
ldb r3, r1+3         ; резерв: 0
stb r1+3, r3         ; запись резерва — игнор
const r4, 8192
ldb r5, r4+0         ; memsize+4096 — за окном: ловушка 3
halt 0
"""


def _up(mem, code, ver=1, res=0, tail=b"", sig=b"UP01", sig_pad=b""):
    """Контейнер .UP ручной сборки (байты заголовка — полями)."""
    return (sig + ver.to_bytes(4, "little") + mem.to_bytes(8, "little")
            + len(code).to_bytes(4, "little") + res.to_bytes(4, "little")
            + sig_pad + code + tail)


def _v2(mem, code, data):
    """Контейнер v2 с секцией данных (dataoff = 24+codesize)."""
    return (b"UP01" + (2).to_bytes(4, "little") + mem.to_bytes(8, "little")
            + len(code).to_bytes(4, "little")
            + (24 + len(code)).to_bytes(4, "little") + code + data)


def _v2n(mem, code):
    """Контейнер v2 без данных (dataoff = 0 — v1-эквивалент)."""
    return (b"UP01" + (2).to_bytes(4, "little") + mem.to_bytes(8, "little")
            + len(code).to_bytes(4, "little")
            + (0).to_bytes(4, "little") + code)


def build(kpath, kfile, kernel_host):
    """Сборка ядра из kernel.wall конвейером (эмуляция инструментов).

    Возврат: (ok, artefacts dict, note) — b2/brick/bin/exe или причина.
    """
    try:
        src = lab_splice.splice("L3-UNIVM/kernel.wall", kernel_host())
        h = {"s.wall": src}
        r1 = lab_run.run_kv(kpath("L2-WALL/wall.exe"),
                            ["s.wall", "s.b2"], h)
        if r1.exit_code != 0:
            return False, None, "wall: код %s" % r1.exit_code
        h["s.b2"] = r1.files.get("s.b2", b"")
        r2 = lab_run.run_kv(kpath("L1-ENC/enc.exe"),
                            ["s.b2", "s.brick"], h)
        if r2.exit_code != 0:
            return False, None, "enc: код %s" % r2.exit_code
        h["s.brick"] = r2.files.get("s.brick", b"")
        r3 = lab_run.run_kv(kpath("L1-BRICK/brick.exe"),
                            ["s.brick", "s.bin"], h)
        if r3.exit_code != 0:
            return False, None, "brick: код %s" % r3.exit_code
        h["s.bin"] = r3.files.get("s.bin", b"")
        h["s.peg"] = kfile("L3-UNIVM/kernel.peg")
        r4 = lab_run.run_kv(kpath("L0-PEGEN/pegen.exe"),
                            ["s.bin", "s.peg", "s.exe"], h)
        if r4.exit_code != 0 or "s.exe" not in r4.files:
            return False, None, "pegen: код %s" % r4.exit_code
        a = {"b2": h["s.b2"], "brick": h["s.brick"],
             "bin": h["s.bin"], "exe": r4.files["s.exe"],
             "steps": (r1.steps, r2.steps, r3.steps, r4.steps)}
        return True, a, "шаги %d+%d+%d+%d" % a["steps"]
    except Exception as e:                      # noqa: BLE001 — любая = провал
        return False, None, "EXC:" + repr(e)


def _krun(exe_path, up_bytes, name="t.up", args=None, stdin=b""):
    """Прогон ядра на .UP-файле (виртуальная ФС; args — CLI-аргументы;
    stdin — входной поток программы, E10.2-2: как перенаправление
    kernel.exe < input.txt — окно+1/+2 читают ReadFile(hstdin))."""
    return lab_run.run_kv(exe_path, args if args is not None else [name],
                          {name: up_bytes}, stdin=stdin)


def _want_line(err):
    return b"U-L3-UNIVM ERR=" + err + b"\r\n"


def _trap_line(trap, steps):
    return b"U-L3-UNIVM TRAP=%d STEPS=%d\r\n" % (trap, steps)


def _diff(bad, kexe, name, data, lim=None, inp=b""):
    """Диффтест ядра с оракулом на одной программе (консоль/код/шаги).

    Ожидание ядра строится из RunResult оракула: нормальный останов —
    консоль + код возврата; ловушка — консоль + TRAP/STEPS + код 1
    (контракт SPEC/13 п. 4). lim — предел шагов (E7.2-4): оракулу —
    параметр run(max_steps), ядру — второй аргумент CLI; None —
    умолчание 200 млн у обоих. inp — входной поток (E10.2-2):
    оракулу — параметр run_up(inp), ядру — stdin (ReadFile(hstdin)
    из окна+1/+2, как kernel.exe < input.txt).
    """
    if lim is None:
        o = lab_vm.run_up(data, inp=inp)
        r = _krun(kexe, data, stdin=inp)
    else:
        o = lab_vm.run_up(data, max_steps=lim, inp=inp)
        r = _krun(kexe, data, args=["t.up", str(lim)], stdin=inp)
    if o.trap:
        want, code = o.console + _trap_line(o.trap, o.steps), 1
    else:
        want, code = o.console, o.exit_code
    if r.stdout != want or r.exit_code != code:
        bad.append("%s: %r код=%s (trap=%d steps=%d)"
                   % (name, r.stdout[:30], r.exit_code, o.trap, o.steps))


def _ovf_field():
    """Программа порядка проверок call: полный стек И мусорное поле.

    Сборка: lab_vm.assemble собирает рекурсию до глубины 1024
    (единственный jnz r2, 0 — с нулевой целью), затем цель jnz
    патчится на длину собранного кода и добавляется хвост — call
    с rd=1 (сырые байты, мнемоникой не выражается). Ожидание —
    ловушка 1 (поля ПЕРЕД исполнением, SPEC/12 п. 7), НЕ 5.
    """
    code = lab_vm.assemble(corpus_v1.CALL_OVF_FIELD)
    pat = bytes([0x11, 0x02, 0, 0, 0, 0])      # jnz r2, 0
    assert code.count(pat) == 1                 # единственный jnz
    at = code.find(pat)
    return (code[:at + 2] + len(code).to_bytes(4, "little")
            + code[at + 6:] + bytes([0x17, 0x01, 6, 0, 0, 0]))


def run(check, kpath, kfile, kernel_host):
    """Секция 14: T-E7-09..18 + T-E7-32/33/34 (ядро kernel.exe)."""
    # T-E7-09: сборка ядра — фикс-пункт: kernel.wall -> (wall/enc/brick/
    # pegen, эмуляция) -> артефакты байт-в-байт; kernel.b2 == оракулу WALL
    ok, a, note = build(kpath, kfile, kernel_host)
    if ok:
        oracle = lab_l2.compile_wall(
            lab_splice.splice("L3-UNIVM/kernel.wall", kernel_host())
            .decode("latin1")).encode()
        ok = (a["b2"] == oracle == kfile("L3-UNIVM/kernel.b2")
              and a["brick"] == kfile("L3-UNIVM/kernel.brick")
              and a["exe"] == kfile("L3-UNIVM/kernel.exe"))
    check("T-E7-09 фикс-пункт: kernel.wall -> артефакты (байт-в-байт)",
          ok, note)
    if not ok:
        return                                    # дальше без ядра нет смысла

    fd, kexe = tempfile.mkstemp(suffix=".exe")
    os.close(fd)
    try:
        with open(kexe, "wb") as f:
            f.write(a["exe"])

        # T-E7-10: CLI — справка (нет аргументов), лишний аргумент,
        # длинное имя, отсутствие файла; срез 4: необязательный предел
        # шагов — приятие (100 / максимум 2147483647 / 0), отвержение
        # (не-цифры, переполнение, знак, третий аргумент)
        halt0 = _up(0, b"\x12\x00\x00\x00\x00\x00")
        cases = [(b"no args", [], {}, S_USE, 2),
                 (b"extra", ["t.up", "x"], {"t.up": _up(0, b"\x12" * 6)},
                  S_USE, 2),
                 (b"long", ["a" * 128], {}, S_LONG, 3),
                 (b"open", ["x.up"], {}, S_OUP, 4),
                 (b"limit ok", ["t.up", "100"], {"t.up": halt0}, b"", 0),
                 (b"limit max", ["t.up", "2147483647"],
                  {"t.up": halt0}, b"", 0),
                 (b"limit 0", ["t.up", "0"], {"t.up": halt0},
                  _trap_line(6, 0), 1),
                 (b"limit text", ["t.up", "12x"], {}, S_USE, 2),
                 (b"limit big", ["t.up", "99999999999"], {}, S_USE, 2),
                 (b"limit 2^31", ["t.up", "2147483648"], {}, S_USE, 2),
                 (b"limit neg", ["t.up", "-5"], {}, S_USE, 2),
                 (b"limit 3rd", ["t.up", "5", "x"], {}, S_USE, 2)]
        bad = []
        for name, args, host, want, code in cases:
            r = lab_run.run_kv(kexe, args, host)
            if r.stdout != want or r.exit_code != code:
                bad.append("%s: %r код=%s" % (name.decode(),
                                              r.stdout[:32], r.exit_code))
        check("T-E7-10 CLI ядра: справка/лишний/длина/открытие/предел (%d)"
              % len(cases), not bad, "; ".join(bad[:2]))

        # T-E7-11: контейнер .UP — отказы SPEC/13 п. 4 (порядок как оракул);
        # E7.4-2a: v2 — отказы LEN (код обрезан/лишний байт при dataoff=0),
        # RES (dataoff-мусор, данные заявлены и отсутствуют), DATA
        # (длиннее RAM; memsize = 0)
        goodsig = b"\x12\x00\x00\x00\x00\x00"
        conts = [
            ("короткий", b"UP0"),
            ("подпись", _up(0, goodsig, sig=b"XP01")),
            ("версия", _up(0, goodsig, ver=3)),   # v2 валидна с E7.4-2a
            ("mem+1", _up(67108865, goodsig)),
            ("mem hi", _up(4294967296, goodsig)),
            ("codesize 0", _up(0, b"")),
            ("LEN короткий", _up(0, goodsig)[:-1]),
            ("LEN длинный", _up(0, goodsig, tail=b"\x00")),
            ("res", _up(0, goodsig, res=1)),
            ("v2 LEN: код обрезан", _up(0, goodsig, ver=2, res=30)[:-1]),
            ("v2 LEN: лишний байт при dataoff=0",
             _up(0, goodsig, ver=2, tail=b"\x00")),
            ("v2 RES: dataoff мусор", _up(0, goodsig, ver=2, res=999)),
            ("v2 RES: dataoff мусор + данные",
             _up(8, goodsig, ver=2, res=999, tail=b"\x41")),
            ("v2 RES: данные заявлены, нет байтов",
             _up(0, goodsig, ver=2, res=30)),
            ("v2 DATA: 9 Б > memsize 8",
             _up(8, goodsig, ver=2, res=30, tail=b"\x01" * 9)),
            ("v2 DATA: 1 Б > memsize 0",
             _up(0, goodsig, ver=2, res=30, tail=b"\x41")),
        ]
        bad = []
        for name, data in conts:
            try:
                lab_vm.parse_up(data)
                bad.append("%s: оракул принял" % name)
                continue
            except lab_vm.UpError as e:
                want = _want_line(e.reason.encode())
            r = _krun(kexe, data)
            if r.stdout != want or r.exit_code != 6:
                bad.append("%s: %r код=%s" % (name, r.stdout[:26],
                                             r.exit_code))
        check("T-E7-11 контейнер: отказы SIG/VER/MEM/CODE0/LEN/RES/DATA (%d)"
              % len(conts), not bad, "; ".join(bad[:2]))

        # T-E7-12: halt-программы — диффтест с оракулом (консоль/код)
        halts = [
            ("halt 0", _up(0, goodsig)),
            ("halt 37", _up(0, b"\x12\x00\x25\x00\x00\x00")),
            ("halt max", _up(0, b"\x12\x00\xff\xff\xff\xff")),
            ("mem 4096", _up(4096, b"\x12\x00\x07\x00\x00\x00")),
        ]
        bad = []
        for name, data in halts:
            o = lab_vm.run_up(data)
            r = _krun(kexe, data)
            if r.stdout != o.console or r.exit_code != o.exit_code \
                    or o.trap != 0 or o.steps != 1:
                bad.append("%s: %r код=%s" % (name, r.stdout[:26],
                                              r.exit_code))
        check("T-E7-12 halt-программы: ядро == оракулу (%d)" % len(halts),
              not bad, "; ".join(bad[:2]))

        # T-E7-13: ловушки 1/2 — диффтест диагностики (trap/шаги/код 1)
        traps = [
            ("опкод 0", _up(0, b"\x00\x00\x00")),
            ("опкод 25", _up(0, b"\x19\x00\x00")),  # 13..18 — v1 (E7.4-1)
            ("halt rd", _up(0, b"\x12\x01\x05\x00\x00\x00")),
            ("halt усечён", _up(0, b"\x12\x00")),
            ("halt 1 байт", _up(0, b"\x12")),
        ]
        bad = []
        for name, data in traps:
            o = lab_vm.run_up(data)
            want = o.console + _trap_line(o.trap, o.steps)
            r = _krun(kexe, data)
            if r.stdout != want or r.exit_code != 1 or o.trap == 0:
                bad.append("%s: %r код=%s (trap=%d steps=%d)"
                           % (name, r.stdout[:30], r.exit_code,
                              o.trap, o.steps))
        check("T-E7-13 ловушки 1/2: диагностика == оракулу (%d)"
              % len(traps), not bad, "; ".join(bad[:2]))

        # T-E7-14: детерминизм — два прогона идентичны
        data = _up(0, b"\x12\x00\x25\x00\x00\x00")
        r1 = _krun(kexe, data)
        r2 = _krun(kexe, data)
        check("T-E7-14 детерминизм ядра (2 прогона halt 37)",
              r1.stdout == r2.stdout and r1.exit_code == r2.exit_code,
              "%r код=%s" % (r1.stdout[:24], r1.exit_code))

        # T-E7-15: ALU среза 2 — диффтест (поля/обрезки/шаги/halt).
        # Обрезки 0C..11 — длина валидного опкода до исполнителя
        # (ловушка 2); программы без halt — точные счётчики шагов в
        # TRAP=2 STEPS=n; ALU с halt — отсутствие ложных ловушек.
        bad = []
        for name, code in corpus.ALU_TRAPS:
            _diff(bad, kexe, name, lab_vm.make_up(0, code))
        for name, src in corpus.ALU_STEPS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus.ALU_HALT:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        check("T-E7-15 ALU среза 2: декод/ловушки/шаги == оракулу (%d)"
              % (len(corpus.ALU_TRAPS) + len(corpus.ALU_STEPS)
                 + len(corpus.ALU_HALT)),
              not bad, "; ".join(bad[:2]))

        # T-E7-16: память и устройства среза 3 — диффтест (консоль/код/
        # ловушки 3-4/шаги). Консоль (окно+0) делает значения регистров
        # и RAM наблюдаемыми: программы печатают результат eq-проверок
        # (расхождение с оракулом — в любом наблюдаемом байте).
        bad = []
        for name, src in corpus.MEM_RUNS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus.MEM_TRAPS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        check("T-E7-16 память/устройства: RAM+окно+границы == оракулу (%d)"
              % (len(corpus.MEM_RUNS) + len(corpus.MEM_TRAPS)),
              not bad, "; ".join(bad[:2]))

        # T-E7-17: переходы среза 4 — диффтест (jmp/jnz: петли вперёд/
        # назад, не взят, граница кода; цели за кодом — trap 2 после
        # выполненного перехода). Полный корпус программ оракула
        # T-E7-04..08: demo («U-VM-OK 37», 142 шага), ops (jmp через
        # мёртвый код), dev (окно); консоль делает значения наблюдаемыми.
        bad = []
        for name, src in corpus.JMP_RUNS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus.JMP_TRAPS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        check("T-E7-17 переходы jmp/jnz: корпус == оракулу (%d)"
              % (len(corpus.JMP_RUNS) + len(corpus.JMP_TRAPS)),
              not bad, "; ".join(bad[:2]))

        # T-E7-18: предел шагов — trap 6 (диагностика хозяина
        # исполнения, SPEC/12 п. 7; лимит — 2-й аргумент CLI, как
        # max_steps оракула): вечные циклы (jmp/jnz), halt ровно на
        # пределе — нормальный останов, сток кода на пределе — trap 6
        # (НЕ trap 2: предел проверяется до выборки pc), предел 0/1.
        bad = []
        for name, src, lim in corpus.LIM_RUNS:
            _diff(bad, kexe, name, lab_vm.assemble(src), lim)
        check("T-E7-18 предел шагов: trap 6 == оракулу (%d)"
              % len(corpus.LIM_RUNS), not bad, "; ".join(bad[:2]))

        # T-E7-32: контейнер v2 — секция данных -> RAM[0:datalen]
        # (E7.4-2a): диффтест с оракулом на v0-программах (.data —
        # сборка ассемблера оракула, контейнер v2); данные 4196 Б —
        # длиннее куска чтения ядра (4096: граница цикла read_data);
        # v2 dataoff=0 — v1-эквивалент (вывод == v1-контейнеру).
        bad = []
        for name, src in corpus.DATA_RUNS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        _mem, _code, _d = lab_vm.parse_up(
            lab_vm.assemble(corpus.DATA_CHUNK_SRC))
        _diff(bad, kexe, "data 4196 Б (куски чтения 4096)",
              _v2(_mem, _code, corpus.DATA_CHUNK))
        _mem, _code, _d = lab_vm.parse_up(
            lab_vm.assemble(corpus.DATA_NODATA_SRC))
        _diff(bad, kexe, "v1-контейнер (регрессия)",
              lab_vm.make_up(_mem, _code))
        _diff(bad, kexe, "v2 dataoff=0 (v1-эквивалент)", _v2n(_mem, _code))
        check("T-E7-32 контейнер v2: данные -> RAM == оракулу (%d)"
              % (len(corpus.DATA_RUNS) + 3), not bad, "; ".join(bad[:2]))

        # T-E7-33: ALU v1 среза E7.4-2b — опкоды 13..16 (mul/div/mod/sra,
        # формат F1) + ловушка 7 (div/mod при rb = 0 — ПОСЛЕ проверки
        # полей, порядок SPEC/12 п. 7; команда с ловушкой в счётчик шагов
        # не входит). Диффтест с оракулом: декодирование (поля -> 1,
        # обрезки -> 2), точные счётчики шагов (без halt), результаты
        # наблюдаемы консолью (eq-проверки полных 64-битных значений
        # печатают '1'/'0'); беззнаковая семантика div/mod (2^63 div 2 =
        # 2^62), границы путей udivmod (b = 2^63 — цикл; b > 2^63 —
        # частное 0/1), инвариант (a div b)*b + a mod b == a; sra —
        # размножение знака, n = 0/63/70 (маска 63). Корпуса —
        # lab_t_kernel_corpus_v1.py (выделен по лимиту 500 строк).
        bad = []
        for name, code in corpus_v1.TRAPS:
            _diff(bad, kexe, name, lab_vm.make_up(0, code))
        for name, src in corpus_v1.DIV0:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus_v1.RUNS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus_v1.STEPS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        check("T-E7-33 ALU v1: mul/div/mod/sra + ловушка 7 == оракулу (%d)"
              % (len(corpus_v1.TRAPS) + len(corpus_v1.DIV0)
                 + len(corpus_v1.RUNS) + len(corpus_v1.STEPS)),
              not bad, "; ".join(bad[:2]))

        # T-E7-34: стек вызовов среза E7.4-2c — опкоды 17..18 (call — F3,
        # ret — новый формат F0, 1 байт) + аппаратный стек вызовов
        # глубины 1024 (ловушка 5: call при полном / ret при пустом;
        # команда с ловушкой в счётчик шагов не входит). Диффтест с
        # оракулом: декодирование (поля call -> 1, обрезки -> 2, ret
        # на пустом стеке -> 5), переполнение 1025-м call (STEPS = 1024),
        # ret-в-себя, нормальные программы (порядок вывода ACB — переход
        # и возврат; вложенность 3 уровней + LIFO раскрутки; глубина
        # РОВНО 1024 — верхняя граница без ловушки; рекурсия 5!
        # с программным стеком sp = r13 — FACT_VM корпуса оракула),
        # точные счётчики шагов (без halt), предел шагов в бесконечной
        # рекурсии (trap 6) и ПОРЯДОК ПРОВЕРОК: полный стек + call с
        # мусорным полем rd=1 -> ловушка 1, НЕ 5 (SPEC/12 п. 7 (4)->(5)).
        bad = []
        for name, code in corpus_v1.CALL_TRAPS:
            _diff(bad, kexe, name, lab_vm.make_up(0, code))
        for name, src in corpus_v1.CALL_T5:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus_v1.CALL_RUNS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src in corpus_v1.CALL_STEPS:
            _diff(bad, kexe, name, lab_vm.assemble(src))
        for name, src, lim in corpus_v1.CALL_LIM:
            _diff(bad, kexe, name, lab_vm.assemble(src), lim)
        _diff(bad, kexe, "стек полон + call rd=1: ловушка 1 (не 5)",
              lab_vm.make_up(0, _ovf_field()))
        check("T-E7-34 стек вызовов: call/ret + ловушка 5 == оракулу (%d)"
              % (len(corpus_v1.CALL_TRAPS) + len(corpus_v1.CALL_T5)
                 + len(corpus_v1.CALL_RUNS) + len(corpus_v1.CALL_STEPS)
                 + len(corpus_v1.CALL_LIM) + 1),
              not bad, "; ".join(bad[:2]))

        # T-E7-37: КЛАВИАТУРА (E10.2-2 — порт stdin в ядре): окно+1
        # данные (ldb потребляет байт stdin, ReadFile(hstdin, 1)),
        # окно+2 состояние (1/0, БЕЗ потребления; пробное чтение не
        # теряет байт), запись в +1/+2 игнорируется, конец потока —
        # данные 0 и состояние 0, НЕ ловушка, NUL — обычный байт.
        # Эхо KEY_VM (корпус оракула T-E7-36, единый свидетель) на
        # 3 входах с якорными шагами 16/26/6; мини-программы KEYW/
        # KEYS/KEYE; пустой вход = v0-резерв (обратная совместимость);
        # ловушка 3 на границе окна остаётся. Программы — корпус
        # lab_t_vm_corpus.py (KEY_*); _diff подаёт inp оракулу и
        # stdin ядру (как kernel.exe < input.txt).
        bad = []
        for inp, tag in ((b"AB", "AB"), (b"A\x00\x80B", "NUL+0x80"),
                         (b"", "пусто")):
            _diff(bad, kexe, "эхо KEY_VM [%s]" % tag,
                  lab_vm.assemble(vm_corpus.KEY_VM), inp=inp)
        _diff(bad, kexe, "запись игнор (KEYW)", 
              lab_vm.assemble(vm_corpus.KEYW_VM))
        _diff(bad, kexe, "состояние без потребления (KEYS)",
              lab_vm.assemble(vm_corpus.KEYS_VM), inp=b"XY")
        _diff(bad, kexe, "конец: данные 0 (KEYE)",
              lab_vm.assemble(vm_corpus.KEYE_VM), inp=b"A")
        # граница окна при вводе: резерв (окно+3..4095) — чтение 0 и
        # запись игнор, ldb ЗА окном — ловушка 3 (регресс границ
        # среза E7.2-3 при активном вводе; inp = b"A")
        _diff(bad, kexe, "резерв окна + граница при вводе",
              lab_vm.assemble(_KEYB_VM), inp=b"A")
        check("T-E7-37 клавиатура: окно+1/+2 stdin == оракулу (%d)"
              % 7, not bad, "; ".join(bad[:2]))
    finally:
        os.unlink(kexe)
