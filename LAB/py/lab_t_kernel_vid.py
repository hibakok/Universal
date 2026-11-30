"""lab_t_kernel_vid.py — секция 14-V батареи: ВИДЕО-ПОРТ В ЯДРЕ kernel.exe
(T-E7-39, E10.5-2 — порт кадров хозяину; НОВЫЙ модуль сессии 108 —
прецедент делегирования 16-H из lab_t_kernel.py по лимиту 500 строк;
трап-строки/справка — как _want_line/_trap_line родителя; консоль/код —
как _diff, кадры — свой канал ниже).

Вход:  колбэк check из lab_verify + путь собранного ядра kexe
       (внутри try/finally секции 14 lab_t_kernel.py).
Выход: проверка T-E7-39 — видео: дескриптор/PRESENT/кадры-файл ==
       оракулу (SPEC/12 п. 6, истина семантики — оракул E10.5-1
       lab_vm/lab_dev; порт — ветвь D ядра K3-D001 vid_open +
       K3-D002 present).
Функция: диффтест ядра с оракулом по ТРЁМ каналам: (1) вывод —
         консоль/код возврата/ловушка TRAP/STEPS (как _diff);
         (2) КАДРЫ — файл t.up.frames: парсинг по формату
         «кадр = W u32 LE + H u32 LE + W*H*3 байт RGB» ->
         список (W, H, байты) == RunResult.frames оракула;
         захваченного кадра не было (только дескриптор / ловушка 3
         до первого PRESENT) — файла НЕТ (ленивое открытие);
         мусор/обрезка файла = провал; (3) детерминизм — два
         прогона VID_VM идентичны ЦЕЛИКОМ (stdout/код/файл — R8).
         Программы — корпус T-E7-38 VID_* (lab_t_vid.py — ЕДИНЫЙ
         свидетель с оракул-секцией 13-V) + VIDF_VM (кадр 64x24 =
         4608 Б > 4096 — крупный одиночный WriteFile из RAM;
         ожидание — сам оракул, якорные байты не выписываются).
"""
import lab_run
import lab_vm
import lab_t_kernel
import lab_t_vid

# VIDF_VM: кадр 64x24 (4608 Б — больше куска чтения 4096; одиночный
# WriteFile пикселей из RAM), ADDR = 0 (дескриптор из нулей кроме W/H),
# пиксели (0,0) = R 255 и (63,23) = G 7; 13 шагов.
VIDF_VM = """\
; UNIVERSAL / UNIVM / видео: крупный кадр 64x24 (4608 Б > 4096).
.mem 8192
const r1, 8192
const r2, 64
stb r1+16, r2        ; W = 64 (ADDR = 0 — дескриптор из нулей)
const r2, 24
stb r1+20, r2        ; H = 24
const r3, 255
stb r3+0, r3         ; R(0, 0) = 255 (байт 0)
const r3, 4606
const r4, 7
stb r3+0, r4         ; G(63, 23) = 7 (байт (23*64+63)*3+1 = 4606)
stb r1+32, r2        ; PRESENT -> кадр 64x24
halt 0
"""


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


def _vdiff(bad, kexe, name, data):
    """Один видео-диффтест: ядро против оракула — вывод (консоль/код/
    ловушка TRAP+STEPS) И кадры (файл t.up.frames парсится и равен
    RunResult.frames; кадров нет — файла нет)."""
    o = lab_vm.run_up(data)
    r = lab_run.run_kv(kexe, ["t.up"], {"t.up": data})
    if o.trap:
        want, code = (o.console
                      + b"U-L3-UNIVM TRAP=%d STEPS=%d\r\n" % (o.trap,
                                                              o.steps), 1)
    else:
        want, code = o.console, o.exit_code
    ok_out = r.stdout == want and r.exit_code == code
    fdata = r.files.get("t.up.frames")
    if o.frames:
        got = _parse_frames(fdata) if fdata is not None else None
        ok_fr = got == o.frames
    else:
        ok_fr = fdata is None
    if not (ok_out and ok_fr):
        bad.append("%s: вых=%r код=%s кадры=%s"
                   % (name, r.stdout[:24], r.exit_code,
                      "нет" if fdata is None else "%d Б" % len(fdata)))


def run(check, kexe):
    """Секция 14-V: T-E7-39 видео-порт ядра — кадры == оракулу."""
    # (1-7) корпус VID_* (единый свидетель с T-E7-38): VID_VM — 2
    # снимка (кадр 1 не меняется от позднейших записей RAM), VIDR_VM
    # — чтения видео-регистров/резерва = 0 (файла НЕТ — только запись
    # дескриптора), VIDE_VM — 3 пустых кадра (файл 24 Б — только
    # заголовки), VIDB_VM — кадр у края RAM (ADDR 4093), VIDT/VIDT2 —
    # ловушка 3 (кадр вне RAM / граница u64; шаги-якори 9/6; файла
    # нет), VIDW_VM — stq окно+32 — ловушка 4 (шаги 2); (8) VIDF_VM —
    # крупный кадр 64x24 (4608 Б > 4096 — одиночный WriteFile из RAM);
    # (9) детерминизм: VID_VM два прогона идентичны ЦЕЛИКОМ.
    bad = []
    for name, src in (("VID_VM (2 снимка)", lab_t_vid.VID_VM),
                      ("VIDR_VM (чтения 0)", lab_t_vid.VIDR_VM),
                      ("VIDE_VM (пустые)", lab_t_vid.VIDE_VM),
                      ("VIDB_VM (край RAM)", lab_t_vid.VIDB_VM),
                      ("VIDT_VM (trap 3)", lab_t_vid.VIDT_VM),
                      ("VIDT2_VM (trap 3 u64)", lab_t_vid.VIDT2_VM),
                      ("VIDW_VM (stq — trap 4)", lab_t_vid.VIDW_VM),
                      ("VIDF_VM (кадр 4608 Б)", VIDF_VM)):
        _vdiff(bad, kexe, name, lab_vm.assemble(src))
    data = lab_vm.assemble(lab_t_vid.VID_VM)
    r1 = lab_run.run_kv(kexe, ["t.up"], {"t.up": data})
    r2 = lab_run.run_kv(kexe, ["t.up"], {"t.up": data})
    if not (r1.stdout == r2.stdout and r1.exit_code == r2.exit_code
            and r1.files.get("t.up.frames")
            == r2.files.get("t.up.frames")):
        bad.append("детерминизм VID_VM")
    check("T-E7-39 видео: дескриптор+PRESENT+файл кадров == оракулу (%d)"
          % 9, not bad, "; ".join(bad[:2]))
