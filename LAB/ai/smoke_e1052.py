"""smoke_e1052.py — ДЫМ среза E10.5-2 (порт видео в ядро kernel.exe)
ДО батареи (прецедент smoke_e1022b.py — корпус на пересобранном ядре).

Вход:  уже пересобранный KERNEL/L3-UNIVM/kernel.exe (сборка —
       scripts/../LAB конвейером wall->enc->brick->pegen; артефакты
       записаны срезом). Запуск из корня репозитория.
Выход: сводка PASS/FAIL по кругу видео-диффтеста:
       (1) корпус T-E7-38 VID_* (lab_t_vid.py — единый свидетель с
       оракул-секцией 13-V): ядро против оракула lab_vm — консоль/
       код возврата/ловушка (TRAP/STEPS) И ФАЙЛ КАДРОВ t.up.frames:
       парсинг [W u32 LE][H u32 LE][W*H*3 Б] -> список (W, H, байты)
       == RunResult.frames оракула; кадров нет (запись только
       дескриптора / ловушка 3) — файла НЕТ;
       (2) регресс среза E7.2-3: 3 программы MEM_RUNS (консоль/окно/
       RAM) — ядро == оракулу (обратная совместимость порта);
       (3) детерминизм: VID_VM два прогона — stdout/код/файл кадров
       идентичны (R8).
Функция: перехват дефектов среза ДО батареи (правило LAB/README —
         красный дым = правка до фиксации артефактов).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_run             # noqa: E402
import lab_vm              # noqa: E402
import lab_t_vid           # noqa: E402
import lab_t_kernel_corpus as corpus   # noqa: E402

KEXE = os.path.join(HERE, "..", "..", "KERNEL", "L3-UNIVM",
                    "kernel.exe")

VID_CASES = [
    ("VID_VM (2 снимка)", lab_t_vid.VID_VM),
    ("VIDR_VM (чтения 0)", lab_t_vid.VIDR_VM),
    ("VIDE_VM (пустые кадры)", lab_t_vid.VIDE_VM),
    ("VIDB_VM (граница RAM)", lab_t_vid.VIDB_VM),
    ("VIDT_VM (ловушка 3)", lab_t_vid.VIDT_VM),
    ("VIDT2_VM (ловушка 3 u64)", lab_t_vid.VIDT2_VM),
    ("VIDW_VM (stq — ловушка 4)", lab_t_vid.VIDW_VM),
]


def parse_frames(data):
    """Файл кадров -> [(W, H, байты)] по формату SPEC/12 п. 6; мусор/обрезка
    -> None."""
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


def vdiff(name, src):
    """Один видео-диффтест: ядро против оракула (вывод + кадры)."""
    data = lab_vm.assemble(src)
    o = lab_vm.run_up(data)
    r = lab_run.run_kv(KEXE, ["t.up"], {"t.up": data})
    if o.trap:
        want, code = (o.console
                      + b"U-L3-UNIVM TRAP=%d STEPS=%d\r\n" % (o.trap,
                                                             o.steps), 1)
    else:
        want, code = o.console, o.exit_code
    ok = r.stdout == want and r.exit_code == code
    fdata = r.files.get("t.up.frames")
    if o.frames:
        got = parse_frames(fdata) if fdata is not None else None
        okfr = got == o.frames
    else:
        okfr = fdata is None
    return ok and okfr, ("вых=%r код=%s кадры=%s"
                         % (r.stdout[:32], r.exit_code,
                            ("нет" if fdata is None else "%d Б"
                             % len(fdata))))


def main():
    bad = []
    for name, src in VID_CASES:
        ok, note = vdiff(name, src)
        print("[%s] %-28s %s" % ("OK" if ok else "FAIL", name, note))
        if not ok:
            bad.append(name)
    # регресс среза E7.2-3 (память/окно/консоль) — 3 программы корпуса
    for name, src in corpus.MEM_RUNS[:3]:
        data = lab_vm.assemble(src)
        o = lab_vm.run_up(data)
        r = lab_run.run_kv(KEXE, ["t.up"], {"t.up": data})
        want = o.console if not o.trap else (
            o.console + b"U-L3-UNIVM TRAP=%d STEPS=%d\r\n" % (o.trap,
                                                               o.steps))
        code = o.exit_code if not o.trap else 1
        ok = r.stdout == want and r.exit_code == code
        print("[%s] %-28s (регресс MEM)" % ("OK" if ok else "FAIL", name))
        if not ok:
            bad.append("MEM " + name)
    # детерминизм VID_VM: 2 прогона идентичны (stdout/код/файл кадров)
    data = lab_vm.assemble(lab_t_vid.VID_VM)
    r1 = lab_run.run_kv(KEXE, ["t.up"], {"t.up": data})
    r2 = lab_run.run_kv(KEXE, ["t.up"], {"t.up": data})
    ok = (r1.stdout == r2.stdout and r1.exit_code == r2.exit_code
          and r1.files.get("t.up.frames") == r2.files.get("t.up.frames"))
    print("[%s] %-28s" % ("OK" if ok else "FAIL", "детерминизм VID_VM"))
    if not ok:
        bad.append("детерминизм")
    print("ИТОГ:", "ЗЕЛЁНЫЙ" if not bad else "КРАСНЫЙ: " + "; ".join(bad))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
