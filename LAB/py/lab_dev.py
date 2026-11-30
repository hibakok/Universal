"""lab_dev.py — окно устройств UNIVM (SPEC/12 п. 6): консоль, клавиатура, видео.

Вход:  машина-хозяин m (контракт lab_vm.Machine: атрибуты console,
         input, inpos, memsize, mem, vid, frames; метод _trap(n)) и
         смещение в окне 0..4095 (адрес минус memsize).
Выход: win_read(m, off) -> значение ldb (-128..127 — форма sext8,
         как у всякого чтения байта, SPEC/12 п. 5); win_write(m, off,
         val) -> эффект устройства (консоль/дескриптор/кадр) или игнор.
Функция: семантика ВСЕХ устройств окна одним модулем-кирпичом —
         устройство = свой диапазон смещений, новых инструкций не
         нужно (урок E10.2-1). Выделен из lab_vm.py по лимиту 500
         строк (E10.5-1; прецедент lab_up.py): ядро kernel.exe
         повторяет эту семантику по SPEC/12 п. 10 (порт видео —
         очередь E10.5; клавиатура — E10.2-2).

Устройства (смещения — SPEC/12 п. 6):
  +0      консоль, данные: stb -> байт в выходной поток; ldb -> 0;
  +1/+2   клавиатура E10.2-1: данные (потребление, sext8; конец — 0)
          и состояние (1/0 без потребления); запись игнорируется;
  +16..31 видео E10.5-1, ДЕСКРИПТОР кадра (старт — нули; байты
          побайтно stb): +16..19 W (u32 LE), +20..23 H (u32 LE),
          +24..31 ADDR (u64 LE); чтение — 0 (регистры записи);
  +32     видео, PRESENT: любая запись — захват СНИМКА кадра
          (W*H*3 байт RAM с ADDR -> m.frames);
  прочее  резерв: запись игнорируется, чтение 0.
Кадр: W*H пикселей по 3 байта (R, G, B); пиксель (x, y) — байты
[ADDR + (y*W + x)*3, +3). W*H*3 = 0 — пустой кадр без чтения RAM;
буфер вне RAM ([ADDR, ADDR+size) не внутри [0, memsize)) — ловушка 3
(чтение вне памяти), кадр НЕ захватывается.
"""

DEVWIN = 4096                 # окно устройств (SPEC/12 п. 6)
OFF_CONSOLE = 0               # консоль: данные
OFF_KBD_DATA = 1              # клавиатура: данные (E10.2-1)
OFF_KBD_STATE = 2             # клавиатура: состояние (E10.2-1)
VID_W = 16                    # видео: ширина кадра W, u32 LE (E10.5-1)
VID_H = 20                    # видео: высота кадра H, u32 LE
VID_ADDR = 24                 # видео: адрес кадра ADDR, u64 LE
VID_PRESENT = 32              # видео: захват кадра (любая запись)
VID_REGS = 16                 # размер дескриптора: байты +16..+31


def win_read(m, off):
    """ldb окна: клавиатура — данные/состояние; прочее — 0 (резерв)."""
    if off == OFF_KBD_DATA:                 # данные: байт потребляется
        if m.inpos < len(m.input):
            v = m.input[m.inpos]
            m.inpos += 1
            return v - 256 if v >= 128 else v
        return 0                            # конец входного потока
    if off == OFF_KBD_STATE:                # состояние: без потребления
        return 1 if m.inpos < len(m.input) else 0
    return 0                                # консоль/видео/резерв


def win_write(m, off, val):
    """stb окна: консоль — поток; видео — дескриптор/PRESENT; игнор —
    клавиатура и резерв (как v0)."""
    if off == OFF_CONSOLE:
        m.console.append(val)
    elif VID_W <= off < VID_W + VID_REGS:   # байт дескриптора W/H/ADDR
        m.vid[off - VID_W] = val
    elif off == VID_PRESENT:                # захват кадра (снимок)
        _present(m)


def _present(m):
    """Захват кадра (SPEC/12 п. 6): копия W*H*3 байт RAM с ADDR ->
    m.frames. Пустой кадр (W*H*3 = 0) — без чтения RAM; буфер вне
    RAM — ловушка 3 (кадр не захвачен; stb-инициатор шагом не
    считается — SPEC/12 п. 7)."""
    w = int.from_bytes(m.vid[0:4], "little")
    h = int.from_bytes(m.vid[4:8], "little")
    addr = int.from_bytes(m.vid[8:16], "little")
    size = w * h * 3
    if size == 0:
        m.frames.append((w, h, b""))
        return
    if addr + size > m.memsize:             # чтение кадра вне RAM
        m._trap(3)
        return
    m.frames.append((w, h, bytes(m.mem[addr:addr + size])))
