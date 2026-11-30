"""lab_t_kernel_in.py — секция 14-K батареи: клавиатура в ядре kernel.exe
(T-E7-37, E10.2-2 — порт stdin; ВЫНЕСЕНА из lab_t_kernel.py по лимиту
500 строк, сессия 108 — прецедент делегирования 16-H; помощник _diff —
родителя lab_t_kernel, импорт ПОСЛЕ его инициализации: run() вызывается
из lab_t_kernel.run() в рантайме, модуль-родитель к тому моменту загружен
целиком).

Вход:  колбэк check из lab_verify + путь собранного ядра kexe
       (внутри try/finally секции 14 lab_t_kernel.py).
Выход: проверка T-E7-37 — клавиатура: окно+1/+2 stdin == оракулу
       (E10.2-2): окно+1 — данные (ldb потребляет байт stdin:
       ReadFile(hstdin, 1), sext8), окно+2 — состояние (1/0 БЕЗ
       потребления; пробное чтение не теряет байт), запись в +1/+2 —
       игнор, конец потока — данные 0 и состояние 0, НЕ ловушка,
       NUL — обычный байт.
Функция: диффтест ядра с оракулом — _diff подаёт inp оракулу и
         stdin ядру (эмулятор LAB: как kernel.exe < input.txt).
         Программы — корпус оракула T-E7-36 (KEY_*:
         lab_t_vm_corpus.py; единый свидетель) + граница окна при
         вводе (_KEYB_VM): после потреблённого байта stdin (эхо «A»)
         — чтение окна+3 (резерв) = 0, запись резерва — игнор, ldb
         за окном (memsize+4096) — ловушка 3 (регресс границ среза
         E7.2-3 при активном вводе; inp = b"A").
"""
import lab_vm
import lab_t_kernel
import lab_t_vm_corpus as vm_corpus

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


def run(check, kexe):
    """Секция 14-K: T-E7-37 клавиатура (stdin) — ядро == оракулу."""
    # T-E7-37: (1-3) эхо KEY_VM на входах b"AB" (якорные шаги 16),
    # b"A\x00\x80B" (26 — NUL — обычный байт входа, 0x80 — эхо
    # sext8→stb точно) и b"" (6 — пустой вход = v0-резерв: только
    # маркер «.»); (4) KEYW — запись stb в окно+1/+2 игнорируется;
    # (5) KEYS — состояние НЕ потребляет (inp = b"XY"); (6) KEYE —
    # данные за концом потока 0 и состояние 0, НЕ ловушка; (7)
    # граница окна при активном вводе (_KEYB_VM, inp = b"A").
    bad = []
    for inp, tag in ((b"AB", "AB"), (b"A\x00\x80B", "NUL+0x80"),
                     (b"", "пусто")):
        lab_t_kernel._diff(bad, kexe, "эхо KEY_VM [%s]" % tag,
                           lab_vm.assemble(vm_corpus.KEY_VM), inp=inp)
    lab_t_kernel._diff(bad, kexe, "запись игнор (KEYW)",
                       lab_vm.assemble(vm_corpus.KEYW_VM))
    lab_t_kernel._diff(bad, kexe, "состояние без потребления (KEYS)",
                       lab_vm.assemble(vm_corpus.KEYS_VM), inp=b"XY")
    lab_t_kernel._diff(bad, kexe, "конец: данные 0 (KEYE)",
                       lab_vm.assemble(vm_corpus.KEYE_VM), inp=b"A")
    lab_t_kernel._diff(bad, kexe, "резерв окна + граница при вводе",
                       lab_vm.assemble(_KEYB_VM), inp=b"A")
    check("T-E7-37 клавиатура: окно+1/+2 stdin == оракулу (%d)"
          % 7, not bad, "; ".join(bad[:2]))
