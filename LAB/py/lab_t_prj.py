"""lab_t_prj.py — секция 17 батареи: проекты PROJECTS/ (E8.3 + E10.1 +
E10.3-1 + E10.3-2).

Вход:  колбэк check из lab_verify (kpath/kfile — единая сигнатура
         секций); исходники проектов читаются ИЗ РЕПОЗИТОРИЯ напрямую
         (PROJECTS/<имя>/<имя>.uva — реальные байты, как kfile для
         KERNEL: правка программы без обновления якоря = красный тест).
Выход:  проверки T-P-01..06 — полный круг ИНСТРУМЕНТАМИ для каждого
         проекта: splice.exe (склейка !include, SPEC/10/14) ->
         uva.exe (байты .UP == ассемблеру оракула lab_vm.assemble) ->
         kernel.exe (stdout == якорю И оракулу lab_l4; код 0);
         с E10.3-1 кругу передаётся stdin (E10.2-2) — входной поток
         интерактивных проектов (окно+1/+2 читают ReadFile(hstdin)).
Функция: DoD этапа 8 — библиотека L4 используется минимум ДВУМЯ
         разными программами (DOCS/03-ROADMAP, E8.3); этап 10 —
         каркас hex-дампа (JOURNAL сессии 97), ПЕРВЫЙ ИНТЕРАКТИВНЫЙ
         проект (E10.3-1) и ЗАКРЫТИЕ формулы этапа E10.3 «ввод ->
         дамп» (E10.3-2: подъём hexdb_byte в L4 — кирпич K4-N006
         lib_hex_byte, теперь ДВА потребителя: hexdump и console):
         (1) T-P-01 banner — ВСЕ ЧЕТЫРЕ ветви C+N+S+M: строки .data,
             разделитель mem_fill+buf_out, print_u64/print_i64 (край
             -2^63 из .data через ldq), str_len; контейнер .UP v2;
         (2) T-P-02 fib — ветви C+N (зависимость N->C: обе части),
             собственное вычисление ряда на ALU, состояние цикла
             в сохраняемых r5..r10 (ABI), стек ветви N; контейнер v1;
         (3) T-P-03 hexdump — ветви C+N: hex-пара E8.4a (print_hex
             адресов) + БИБЛИОТЕЧНЫЙ кирпич K4-N006 lib_hex_byte
             (E10.3-2 — подъём ПРОЕКТНОГО hexdb_byte E10.1: вывод
             НЕ изменился, якорь T-P-03 прежний); нормализация sext8
             (ldb) — внутри кирпича; контейнер .UP v2 (.data 16 Б).
         (4) T-P-04..06 console — ветви C+S+N (третья — с E10.3-2:
             lib_hex_byte/lib_print_hex), интерактивный проект:
             ввод окном устройств (клавиатура E10.2, stdin круга),
             разбор str_find/str_eq, аргумент str_cpy в рабочий
             буфер (ABUF) + str_out; проектный кирпич read_line
             ('\\n'-строки, ёмкость 95, усечение; EOF-хвост — строка;
             EOF на пустой — конец сессии); с E10.3-2 — команда dump:
             БЕЗ ' ' — hex-дамп региона 0..32 (как hexdump), С
             аргументом — дамп байтов аргумента (ABUF; формат
             hexdump: адрес + 16 байт через пробел, «%02X» через
             lib_hex_byte); сценарии: богатый (echo/dump с
             аргументом/без, неизвестная и пустая строки, NUL+байт
             0x80, усечение 97->90, мультистрока дампа 20 Б,
             пустой аргумент дампа, exit с непотреблённым хвостом),
             EOF-хвост, пустой stdin (v0-резерв).
         Свидетели: инструменты (круг) == оракул lab_l4 (композиция
         по контракту программы; console — модель контракта
         _want_console) == якорь (ручной литерал вывода,
         TESTS/T-PROJECTS.md). Число проверок: 6.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lab_l4 as L                      # noqa: E402
import lab_run                          # noqa: E402
import lab_vm                           # noqa: E402

_PROJECTS = os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "PROJECTS")
_ROOT_BANNER = "projects/banner/banner.uva"   # виртуальный путь (эмуляция)
_ROOT_FIB = "projects/fib/fib.uva"
_ROOT_HEXDUMP = "projects/hexdump/hexdump.uva"
_ROOT_CONSOLE = "projects/console/console.uva"


def _pfile(root):
    """Реальные байты исходника проекта из PROJECTS/ (свидетель №0:
    тест держит файл, а не копию текста)."""
    return open(os.path.join(_PROJECTS, root.split("/", 1)[1]),
                "rb").read()


def _host(kfile, root):
    """Виртуальная ФС круга: исходник проекта + все части L4 по путям
    !include (от каталога включающего — SPEC/10; ключи — как в
    лаб_t_l4: полный путь без лексической нормализации ../, нижний
    регистр делает run_kv). Лишние части в хосте безвредны — splice
    читает только то, что включено программой."""
    files = {root: _pfile(root)}
    for b in "cnsm":
        files["%s/../../KERNEL/L4-LIB/lib_%s.uva"
              % (root.rsplit("/", 1)[0], b)] = kfile("L4-LIB/lib_%s.uva" % b)
    return files


def _circle(check, kpath, kfile, root, name, want, anchor, tid, title,
            stdin=b""):
    """Полный круг инструментами (прецедент T-E8-11/16/21/26):
    splice.exe -> uva.exe -> kernel.exe (эмуляция LAB); тройной
    свидетель: консоль kernel == want (оракул) == anchor (литерал),
    байты .UP == ассемблеру оракула, коды возврата всех шагов 0.
    stdin (E10.2-2) — входной поток ПРОГРАММЫ: как kernel.exe < file —
    окно+1/+2 читают ReadFile(hstdin); интерактивные проекты
    (E10.3-1) подают сценарии ввода сюда."""
    try:
        rs = lab_run.run_kv(kpath("L1-SPLICE/splice.exe"),
                            [root, name + ".flat.uva"], _host(kfile, root))
        flat = rs.files.get(name + ".flat.uva", b"")
        ru = lab_run.run_kv(kpath("L3-UVA/uva.exe"),
                            [name + ".flat.uva", name + ".up"],
                            {name + ".flat.uva": flat})
        up = ru.files.get(name + ".up", b"")
        rk = lab_run.run_kv(kpath("L3-UNIVM/kernel.exe"), [name + ".up"],
                            {name + ".up": up}, stdin=stdin)
        ok = (rs.exit_code == 0 and ru.exit_code == 0
              and rk.exit_code == 0 and rk.stdout == want
              and rk.stdout == anchor
              and up == lab_vm.assemble(flat.decode("utf-8")))
        detail = ("splice=%d uva=%d kernel=%d up=%dБ out=%r"
                  % (rs.exit_code, ru.exit_code, rk.exit_code, len(up),
                     rk.stdout[:24]))
    except Exception as e:                     # noqa: BLE001 — любая = провал
        ok, detail = False, "EXC:" + repr(e)
    check("%s %s: круг инструментами == оракулу == якорю" % (tid, title),
          ok, detail)


def _want_banner():
    """Оракул вывода banner: композиция lab_l4 по контракту программы
    (как модель T-E8-24, но из .data banner.uva: строки/2^63/буферы)."""
    m = bytearray(4096)
    m[0:10] = b"UNIVERSAL\x00"
    m[10:15] = b"OPS \x00"
    m[15:21] = b" RAM \x00"
    m[21:26] = b"I64 \x00"
    m[26:31] = b"LEN \x00"
    m[31:39] = (1 << 63).to_bytes(8, "little")
    L.mem_fill(m, 100, 61, 24)
    return (L.str_out(bytes(m[0:10])) + L.crlf_out()
            + L.buf_out(bytes(m[100:124])) + L.crlf_out()
            + L.str_out(bytes(m[10:15])) + L.print_u64(24)
            + L.str_out(bytes(m[15:21])) + L.print_u64(4096) + L.crlf_out()
            + L.str_out(bytes(m[21:26])) + L.print_i64(1 << 63) + L.crlf_out()
            + L.str_out(bytes(m[26:31])) + L.print_u64(9) + L.crlf_out())


def _want_fib():
    """Оракул вывода fib: ряд Фибоначчи на Python (независимый счёт)."""
    a, b, out = 1, 1, b""
    for i in range(1, 14):
        out += (L.print_u64(i) + L.chr_out(58) + L.chr_out(32)
                + L.print_u64(a) + L.crlf_out())
        a, b = b, a + b
    return out


def _want_hexdump():
    """Оракул вывода hexdump (E10.1; с E10.3-2 байты — библиотечный
    кирпич K4-N006 lib_hex_byte — вывод НЕ изменился): дамп 0..32 по
    контракту программы. Адрес строки — print_hex (N005, старшая слева)
    + ':'; затем перед КАЖДЫМ байтом ' ' (разделитель — в цикле,
    хвостового нет); байт — РОВНО ДВЕ hex-цифры (hex_byte, «%02X»);
    CRLF в конце. RAM: 0..16 — .data образца ("UNIVERSAL\\x00\\r\\nDUMP");
    16..32 — нули (выводятся как 00 — демонстрация паддинга)."""
    data = b"UNIVERSAL\x00\r\nDUMP"          # как .data hexdump.uva
    assert len(data) == 16
    out = b""
    for base in (0, 16):
        out += L.print_hex(base) + L.chr_out(58)
        for j in range(16):
            b = data[j] if base == 0 else 0
            out += L.chr_out(32) + L.hex_byte(b)
        out += L.crlf_out()
    return out


def _want_dump(base, region):
    """Оракул вывода команды dump (E10.3-2 + E10.4): цикл строк по 16 байт
    по контракту программы console.uva — адрес строки hex-записью
    (print_hex, без ведущих нулей, ЗАГЛАВНЫЙ — регистр ввода не важен)
    + ':' + ' ' ПЕРЕД каждым байтом (хвостового нет) + ровно две
    hex-цифры байта (hex_byte, «%02X») + CRLF; последняя строка короче
    16 (конец области — клэмп memsize с E10.4); пустая область —
    НЕТ строк. region — байты области, начинающейся с адреса base."""
    out = b""
    cur, end = 0, len(region)
    while cur < end:
        out += L.print_hex(base + cur) + L.chr_out(58)
        j = 0
        while j < 16 and cur + j < end:
            out += L.chr_out(32) + L.hex_byte(region[cur + j])
            j += 1
        out += L.crlf_out()
        cur += 16
    return out


# .data программы console.uva («exit\\0echo\\0dump\\0» — 15 Б; модель
# дефолтного региона dump: байты 15..31 — нулевая RAM)
_CONSOLE_DATA = b"exit\x00echo\x00dump\x00"


def _want_console(inp):
    """Оракул вывода console (E10.3-1 + E10.3-2 + E10.4): модель КОНТРАКТА
    программы с RAM-СОСТОЯНИЕМ сессии (E10.4 — дамп по адресу читает
    РАБОЧЕЕ состояние: сценарии видят .data/LBUF/ABUF сессии). Цикл
    «read_line -> разбор -> команда»: read_line потребляет байты до
    '\n' (разделитель потребляется; ёмкость 95 байтов, длиннее — усечение
    с потреблением остатка) или до EOF (непустой хвост — строка; EOF
    на пустой — конец сессии) и ПИШЕТ строку + NUL в LBUF @512 (хвост
    за NUL от ДЛИННЕЙШЕЙ прошлой строки — липкий); разбор: str_find(s,
    ' ') — смещение первого ' ' или NUL; слово = s[:off] (токенизатор —
    граница слова в LBUF ЗАМЕНЯЕТСЯ NUL: ' ' -> 0); команды: exit ->
    halt (ввод далее не потребляется), echo — аргумент s[off+1:] до
    первого NUL (str_cpy в ABUF @608 + str_out; границы нет — пустая
    строка), dump — ДАМП ПО АДРЕСУ (E10.4): БЕЗ ' ' — регион .data 0..32
    (_want_dump(0, .data + нули)); С ' ' — аргумент разбирается
    hex_to_u64: валидно (n > 0 и n == len — всё число, адрес v >> 12
    == 0 — БЕЗЗНАКОВО < 4096) — регион [v, min(v+32, 4096)) из
    RAM-модели (рабочее состояние сессии), иначе — '?', прочее — '?'.
    NUL — обычный байт строки; видимость str_*/hex_to_u64 кончается на
    первом NUL. Буфер цифр @200 (печатающие кирпичи пишут туда цифры)
    сценариями НЕ дампится — внутренний эффект print_hex вне контракта
    якоря."""
    ram = bytearray(4096)
    ram[0:len(_CONSOLE_DATA)] = _CONSOLE_DATA
    out = b""
    pos = 0
    while True:
        buf = bytearray()
        line = None
        while True:                     # read_line по контракту
            if pos >= len(inp):         # поток исчерпан
                if buf:
                    line = bytes(buf)   # непустой хвост без '\n'
                break
            c = inp[pos]
            pos += 1
            if c == 10:
                line = bytes(buf)       # '\n' — конец строки
                break
            if len(buf) < 95:           # CAP: усечение длинных строк
                buf.append(c)
        if line is None:                # EOF на пустой строке — конец
            break
        s = line + b"\x00"              # NUL-терминатор read_line
        ram[512:512 + len(line) + 1] = s   # LBUF := строка + NUL (липко)
        off = len(s) - 1                # s оканчивается NUL — найдётся
        for i, b in enumerate(s):
            if b == 32 or b == 0:       # str_find(s, ' ')
                off = i
                break
        ram[512 + off] = 0              # токенизатор: граница слова -> NUL
        word, bnd = s[:off], s[off]
        if word == b"exit":
            break                       # halt: ввод далее не читается
        if word == b"echo":
            if bnd == 32:
                vis = s[off + 1:].split(b"\x00", 1)[0]   # str_cpy+str_out
                ram[608:608 + len(vis) + 1] = vis + b"\x00"   # ABUF := vis
                out += vis
            out += b"\r\n"
        elif word == b"dump":
            if bnd == 32:               # дамп по адресу (E10.4)
                vis = s[off + 1:].split(b"\x00", 1)[0]
                v, n = L.hex_to_u64(vis)
                if n > 0 and n == len(vis) and v >> 12 == 0:
                    end = min(v + 32, 4096)          # клэмп memsize
                    out += _want_dump(v, bytes(ram[v:end]))
                else:
                    out += b"?\r\n"                   # не число / вне RAM
            else:                       # дефолтный регион 0..32 (.data)
                out += _want_dump(0, bytes(ram[0:32]))
        else:
            out += b"?"                 # неизвестная/пустая команда
            out += b"\r\n"
    return out

# Якоря (свидетель №3): полные литералы вывода — TESTS/T-PROJECTS.md
_ANCHOR_BANNER = (b"UNIVERSAL\r\n"
                  b"========================\r\n"
                  b"OPS 24 RAM 4096\r\n"
                  b"I64 -9223372036854775808\r\n"
                  b"LEN 9\r\n")
_ANCHOR_FIB = (b"1: 1\r\n2: 1\r\n3: 2\r\n4: 3\r\n5: 5\r\n6: 8\r\n7: 13\r\n"
               b"8: 21\r\n9: 34\r\n10: 55\r\n11: 89\r\n12: 144\r\n"
               b"13: 233\r\n")
_ANCHOR_HEXDUMP = (b"0: 55 4E 49 56 45 52 53 41 4C 00 0D 0A 44 55 4D 50\r\n"
                   b"10: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
                   b"\r\n")

# CONSOLE (E10.3-1 + E10.3-2 + E10.4): входы-сценарии и якоря
# (T-P-04/05/06) — литералы выписаны вручную из контракта программы
# (TESTS/T-PROJECTS.md).
_CONSOLE_IN_RICH = (b"echo UNIVERSAL\n"
                    b"dump\n"
                    b"dump A\n"
                    b"dump 200\n"
                    b"dump 260\n"
                    b"dump 300\n"
                    b"dump ff0\n"
                    b"dump FFFFFFFFFFFFFFFF\n"
                    b"dump 12G\n"
                    b"dump G\n"
                    b"dump HELLO\n"
                    b"dump \n"
                    b"hi\n"
                    b"echo\n"
                    b"exit\n"
                    b"echo IGNORED\n")
_ANCHOR_CONSOLE_RICH = (
    b"UNIVERSAL\r\n"
    b"0: 65 78 69 74 00 65 63 68 6F 00 64 75 6D 70 00 00\r\n"
    b"10: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"A: 64 75 6D 70 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"1A: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"200: 64 75 6D 70 00 32 30 30 00 45 52 53 41 4C 00 00\r\n"
    b"210: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"260: 55 4E 49 56 45 52 53 41 4C 00 00 00 00 00 00 00\r\n"
    b"270: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"300: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"310: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"FF0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n"
    b"?\r\n"          # dump FFFFFFFFFFFFFFFF: вне RAM (беззнаковый гвард)
    b"?\r\n"          # dump 12G: не всё число
    b"?\r\n"          # dump G: нет цифр
    b"?\r\n"          # dump HELLO: не hex-строка (семантика E10.3-2 снята)
    b"?\r\n"          # dump с пустым аргументом: n = 0
    b"?\r\n"          # hi: неизвестная команда
    b"\r\n"           # echo без ' ': пустая строка
)
_CONSOLE_IN_TAIL = b"echo TAIL"           # без '\n': EOF-хвост — строка
_ANCHOR_CONSOLE_TAIL = b"TAIL\r\n"
_CONSOLE_IN_EMPTY = b""                   # пустой stdin = v0-резерв
_ANCHOR_CONSOLE_EMPTY = b""


def run(check, kpath, kfile, kernel_host):
    """Секция 17: T-P-01..06 — проекты PROJECTS (E8.3 + E10.1 + E10.3-1)."""

    # T-P-01: banner — все 4 ветви C+N+S+M; .UP v2 (.data 39 Б)
    _circle(check, kpath, kfile, _ROOT_BANNER, "banner", _want_banner(),
            _ANCHOR_BANNER, "T-P-01", "banner (C+N+S+M)")

    # T-P-02: fib — C+N (зависимость N->C), вычисление ряда, .UP v1
    _circle(check, kpath, kfile, _ROOT_FIB, "fib", _want_fib(),
            _ANCHOR_FIB, "T-P-02", "fib (C+N, вычисление)")

    # T-P-03: hexdump — C+N (hex-пара E8.4a + БИБЛИОТЕЧНЫЙ кирпич
    # K4-N006 lib_hex_byte — подъём hexdb_byte E10.3-2: вывод прежний),
    # .UP v2 (.data 16 Б); первый проект E10
    _circle(check, kpath, kfile, _ROOT_HEXDUMP, "hexdump",
            _want_hexdump(), _ANCHOR_HEXDUMP, "T-P-03",
            "hexdump (C+N, hex-дамп)")

    # T-P-04: console — C+S+N (третья ветвь — E10.3-2: lib_hex_byte/
    # lib_print_hex), интерактивный проект: ввод окном+1/+2 (stdin
    # круга), разбор str_find/str_eq, аргумент str_cpy -> ABUF;
    # богатый сценарий: echo с аргументом / без, dump БЕЗ ' '
    # (дефолтный регион 0..32, как hexdump) / С аргументом (частичная
    # строка «260:», NUL-усечение + байт >= 0x80, мультистрока 20 Б:
    # адрес строки +16), неизвестная и пустая строки, усечение
    # 97 -> 90 X, пустой аргумент dump (нет строк), exit с
    # НЕпотреблённым хвостом ввода
    _circle(check, kpath, kfile, _ROOT_CONSOLE, "console",
            _want_console(_CONSOLE_IN_RICH), _ANCHOR_CONSOLE_RICH,
            "T-P-04", "console (C+S+N, интерактив)", stdin=_CONSOLE_IN_RICH)

    # T-P-05: console — EOF-хвост без '\n': строка обрабатывается,
    # затем EOF на пустой строке — тихий halt
    _circle(check, kpath, kfile, _ROOT_CONSOLE, "console",
            _want_console(_CONSOLE_IN_TAIL), _ANCHOR_CONSOLE_TAIL,
            "T-P-05", "console (EOF-хвост)", stdin=_CONSOLE_IN_TAIL)

    # T-P-06: console — пустой stdin (v0-резерв): ни одной команды,
    # пустой вывод, код 0 (обратная совместимость с до-клавиатурными
    # программами не зависит от проекта — но контракт закреплён)
    _circle(check, kpath, kfile, _ROOT_CONSOLE, "console",
            _want_console(_CONSOLE_IN_EMPTY), _ANCHOR_CONSOLE_EMPTY,
            "T-P-06", "console (пустой stdin)", stdin=_CONSOLE_IN_EMPTY)
