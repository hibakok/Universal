"""lab_t_vid.py — секция 13-V батареи: видео-устройство UNIVM в оракуле
(SPEC/12 п. 6, E10.5-1 — срез 1 каркаса графики «сначала истина
семантики», прецедент E10.2-1/E7.4-1: оракул — раньше ядра).

Вход:  колбэк check из lab_verify (kpath/kfile/kernel_host — единая
         сигнатура секций; здесь не используются: срез — чистый оракул,
         ядро kernel.exe не менялось, R7; порт видео — очередь E10.5).
         Вызывается из lab_t_vm.run (конец секции 13; прецедент
         делегирования 16-H — лимит 500 строк).
Выход: проверка T-E7-38 — семантика видео-устройства: дескриптор
         кадра (окно+16..+31, байты), PRESENT (окно+32 — снимок),
         кадры в RunResult.frames.
Функция: сверка оракула lab_vm/lab_dev с SPEC/12 п. 6:
         (1) VID_VM — демо «2 кадра»: дескриптор 4×2 при ADDR 100
             (побайтно stb), пиксели (0,0) R=255 и (3,1) G=7, PRESENT;
             смена R(0,0)=1 и G(1,0)=9, PRESENT — СНИМКИ: кадр 1
             после правок не меняется, кадр 2 отличается ровно
             двумя байтами (якорные байты выписаны вручную по
             SPEC: пиксель (x, y) — байты [ADDR + (y*W + x)*3, +3),
             порядок R, G, B); 19 шагов (закреплены);
         (2) чтение видео-регистров и резерва — 0 (регистры записи;
             VIDR_VM: r3..r6 = 0);
         (3) пустые кадры (W*H = 0) — без чтения RAM и без ловушки:
             (0, 0), (4, 0), (0, 3) — дескриптор живёт побайтно
             (VIDE_VM; 12 шагов);
         (4) граница RAM: кадр 1×1 при ADDR = 4093 — двумя байтами
             (0xFD, 0x0F; stb пишет МОЛАДШИЙ байт регистра —
             многобайтные поля дескриптора собираются побайтно;
             4093 + 3 = 4096 — ровно конец RAM) захвачен без
             ловушки, байты (77, 0, 0) — VIDB_VM;
         (5) ловушка 3 — кадр вне RAM: ADDR = 4073 (двумя байтами;
             4073 + 24 > 4096) и ADDR у верхней границы u64 (старший
             байт 0xFF); кадр НЕ захвачен, stb-инициатор шагом не
             считается (шаги 9/6 закреплены — SPEC/12 п. 7);
         (6) словный доступ к PRESENT — ловушка 4 (регистры
             устройств байтовые; stq окно+32; шаги 2);
         (7) run_up(байты .UP) == run_asm(текст); детерминизм — два
             прогона идентичны ЦЕЛИКОМ (включая кадры — R8).
"""
import lab_vm

# --- VID_VM: дескриптор + 2 снимка (якорные байты — вручную по SPEC) --
# Кадр 4x2 при ADDR 100: пиксель (x, y) — байты [100 + (y*4 + x)*3, +3).
# Кадр 1: (0, 0) = R 255 (байт 0); (3, 1) = G 7 (100 + 7*3 + 1 = 122).
# Кадр 2: R(0, 0) = 1 (байт 0), G(1, 0) = 9 (100 + 3 + 1 = 104) —
# кадр 1 остался прежним (снимок), кадр 2 — ровно 3 изменённых байта.
VID_F0 = bytes.fromhex("ff0000000000000000000000000000000000000000000700")
VID_F1 = bytes.fromhex("010000000900000000000000000000000000000000000700")
VID_VM = """\
; UNIVERSAL / UNIVM / видео (E10.5-1): дескриптор 4x2 при ADDR 100,
; пиксели (0,0)=R255 и (3,1)=G7, PRESENT; правки RAM; PRESENT —
; второй снимок. 19 шагов; 2 кадра.
.mem 4096
const r1, 4096       ; r1 = база окна (memsize)
const r2, 4
stb r1+16, r2        ; W = 4 (байт 0 поля W; старшие — нули)
const r2, 2
stb r1+20, r2        ; H = 2
const r2, 100
stb r1+24, r2        ; ADDR = 100 (байт 0 поля ADDR)
const r3, 100        ; база кадра
const r4, 255
stb r3+0, r4         ; R(0, 0) = 255
const r4, 7
stb r3+22, r4        ; G(3, 1) = 7 (байт 122 = 100 + 7*3 + 1)
stb r1+32, r2        ; PRESENT -> кадр 1 (снимок RAM[100..124))
const r4, 9
stb r3+4, r4         ; G(1, 0) = 9 (байт 104)
const r4, 1
stb r3+0, r4         ; R(0, 0) = 1
stb r1+32, r2        ; PRESENT -> кадр 2
halt 0
"""

# --- VIDR_VM: чтение видео-регистров и резерва — 0 ----------------------
# r3 = r4 = r5 = r6 = 0 (регистры записи и резерв читаются нулём); 8 шагов.
VIDR_VM = """\
; UNIVERSAL / UNIVM / видео: ldb видео-регистров и резерва = 0.
.mem 4096
const r1, 4096
const r2, 5
stb r1+16, r2        ; W[0] = 5 (запись)
ldb r3, r1+16        ; чтение видео-регистра: 0
ldb r4, r1+20        ; чтение: 0
ldb r5, r1+32        ; чтение PRESENT: 0
ldb r6, r1+3         ; резерв: 0
halt 4
"""

# --- VIDE_VM: пустые кадры (W*H = 0) — без чтения RAM, без ловушки ------
# Дескриптор живёт побайтно: (0, 0) из нулей -> (4, 0) -> (0, 3); 12 шагов.
VIDE_VM = """\
; UNIVERSAL / UNIVM / видео: пустые кадры W*H = 0.
.mem 4096
const r1, 4096
const r2, 1
stb r1+32, r2        ; PRESENT (дескриптор из нулей) -> (0, 0)
const r2, 4
stb r1+16, r2        ; W = 4 (H = 0)
stb r1+32, r2        ; -> (4, 0)
const r2, 3
stb r1+20, r2        ; H = 3 (W = 4)
const r2, 0
stb r1+16, r2        ; W = 0
stb r1+32, r2        ; -> (0, 3)
halt 0
"""

# --- VIDB_VM: граница RAM — кадр ровно до конца -------------------------
# 1x1 при ADDR = 4093 (двумя байтами — 4093 = 0x0FFD): 4093 + 3 =
# 4096 == memsize — захвачен (77, 0, 0); 13 шагов. Урок: stb пишет
# МОЛАДШИЙ байт регистра — многобайтные поля собираются побайтно
# (рутину скроет кирпич LIB-2).
VIDB_VM = """\
; UNIVERSAL / UNIVM / видео: кадр 1x1 у края RAM (ADDR + 3 = memsize).
.mem 4096
const r1, 4096
const r2, 1
stb r1+16, r2        ; W = 1
stb r1+20, r2        ; H = 1
const r3, 253
stb r1+24, r3        ; ADDR[0] = 0xFD
const r3, 15
stb r1+25, r3        ; ADDR[1] = 0x0F -> ADDR = 4093
const r2, 77
const r3, 4093
stb r3+0, r2         ; R(0, 0) = 77 — последний байт RAM
stb r1+32, r2        ; PRESENT -> (1, 1, 77 00 00)
halt 0
"""

# --- VIDT_VM / VIDT2_VM: ловушка 3 — кадр вне RAM -----------------------
# ADDR = 4073 (двумя байтами — 4073 = 0x0FE9): 4073 + 24 > 4096 —
# ловушка 3, 9 шагов (stb-инициатор не считается); кадр НЕ захвачен.
VIDT_VM = """\
; UNIVERSAL / UNIVM / видео: PRESENT при кадре вне RAM — ловушка 3.
.mem 4096
const r1, 4096
const r2, 4
stb r1+16, r2        ; W = 4
const r2, 2
stb r1+20, r2        ; H = 2 (24 байта)
const r3, 233
stb r1+24, r3        ; ADDR[0] = 0xE9
const r3, 15
stb r1+25, r3        ; ADDR[1] = 0x0F -> ADDR = 4073
stb r1+32, r3        ; PRESENT -> ловушка 3 (4073 + 24 > 4096)
"""
# Старший байт ADDR = 0xFF (верхняя граница u64) — ловушка 3; 6 шагов.
VIDT2_VM = """\
; UNIVERSAL / UNIVM / видео: PRESENT при ADDR у границы u64 — ловушка 3.
.mem 4096
const r1, 4096
const r2, 1
stb r1+16, r2        ; W = 1
stb r1+20, r2        ; H = 1
const r2, -1
stb r1+31, r2        ; ADDR[7] = 0xFF (sext8: stb пишет r2 AND 255)
stb r1+32, r2        ; PRESENT -> ловушка 3
"""

# --- VIDW_VM: словный доступ к регистру устройства ----------------------
# stq окно+32 — ловушка 4 (регистры устройств байтовые); 2 шага.
VIDW_VM = """\
; UNIVERSAL / UNIVM / видео: stq в окно запрещён — ловушка 4.
.mem 4096
const r1, 4096
const r2, 1
stq r1+32, r2        ; словный доступ к окну — ловушка 4
"""


def run(check, kpath, kfile, kernel_host):
    """Секция 13-V: T-E7-38 видео-устройство (E10.5-1, оракул)."""
    # T-E7-38: дескриптор + PRESENT + снимки + границы + ловушки
    r = lab_vm.run_asm(VID_VM)                     # 2 снимка, 19 шагов
    u = lab_vm.run_up(lab_vm.assemble(VID_VM))     # контейнер == текст
    b = lab_vm.run_asm(VID_VM)                     # второй прогон (R8)
    q = lab_vm.run_asm(VIDR_VM)                    # чтения = 0
    e = lab_vm.run_asm(VIDE_VM)                    # пустые кадры
    bd = lab_vm.run_asm(VIDB_VM)                   # граница RAM снизу
    t1 = lab_vm.run_asm(VIDT_VM)                   # ловушка 3 (4073)
    t2 = lab_vm.run_asm(VIDT2_VM)                  # ловушка 3 (граница u64)
    w = lab_vm.run_asm(VIDW_VM)                    # ловушка 4 (stq)
    ok = (r.trap == 0 and r.exit_code == 0 and r.steps == 19
          and r.console == b""
          and r.frames == [(4, 2, VID_F0), (4, 2, VID_F1)]
          and u.frames == r.frames and u.steps == 19
          and (b.console, b.exit_code, b.steps, b.trap, b.regs, b.mem,
               b.frames)
          == (r.console, r.exit_code, r.steps, r.trap, r.regs, r.mem,
              r.frames)
          and q.trap == 0 and q.steps == 8 and q.exit_code == 4
          and q.regs[3] == 0 and q.regs[4] == 0 and q.regs[5] == 0
          and q.regs[6] == 0
          and e.trap == 0 and e.steps == 12
          and e.frames == [(0, 0, b""), (4, 0, b""), (0, 3, b"")]
          and bd.trap == 0 and bd.steps == 13
          and bd.frames == [(1, 1, b"\x4d\x00\x00")]
          and t1.trap == 3 and t1.steps == 9 and t1.frames == []
          and t2.trap == 3 and t2.steps == 6 and t2.frames == []
          and w.trap == 4 and w.steps == 2 and w.frames == [])
    check("T-E7-38 видео: дескриптор+PRESENT+снимки+пустые+граница+"
          "ловушки 3/4 (E10.5-1)", ok,
          "кадры=%d шаги=%d/%d/%d/%d/%d/%d/%d t1=%d t2=%d w=%d"
          % (len(r.frames), r.steps, q.steps, e.steps, bd.steps,
             t1.steps, t2.steps, w.steps, t1.trap, t2.trap, w.trap))
