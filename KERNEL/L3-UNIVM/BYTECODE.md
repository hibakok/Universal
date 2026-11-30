# BYTECODE. Модуль M3-UNIVM — карта образа

Паспорт файла: KERNEL/L3-UNIVM/BYTECODE.md | слой: L3 | роль: разбор образа kernel.exe.

## 1. Сводка

| Параметр | Значение |
|---|---|
| Файл | KERNEL/L3-UNIVM/kernel.exe, 37376 байт (0x9200) |
| SHA-256 | 1C9D4E3D992160E6A249BD0FFC90DB6D370A805AE23422E7DF650F87A97664CF |
| Происхождение | ГЕНЕРИРУЕМЫЙ артефакт (E10.2-2): сборка из kernel.wall — wall.exe(splice(kernel.wall)) -> kernel.b2 -> enc -> kernel.brick -> brick -> pegen + kernel.peg. Воспроизводимость закреплена в батарее (T-E7-09); kernel.b2 == оракулу LAB/py/lab_l2.py байт-в-байт |
| Исходник | KERNEL/L3-UNIVM/kernel.wall — корень + 7 частей kernel_self_*.wall (WALL v2, разрез SPEC/10); склейка 62937 Б (24% предела входа 256 КиБ; 1663 строки — заголовок kernel.b2) |
| Тело секции | 36766 байта (0x8F9E), RVA 0x1000, SRD 0x9000 |
| VirtualSize | 0x8F9E (одна секция) |
| Точка входа | 0x1200 (:_entry — константа SPEC/11 п. 6: после фиксированной области импортов 0x200) |
| idata / iat / intt | 0x1000 (0x28) / 0x1028 (0x48) / 0x1070 — фиксированная область импортов SPEC/11 п. 6 |
| Импорты | kernel32.dll, 8 функций: GetStdHandle, WriteFile, ExitProcess, GetCommandLineA, CreateFile2, ReadFile, CloseHandle, GlobalAlloc |
| DOS-заглушка | «Universal L0 kernel. No DOS support.» (имя модуля — kernel.peg) |
| M-строк в исходнике | 5901 (kernel.b2 — 6309 строк; плоский, генерируемый) |
| Меток в исходнике | 329 из 2048 (лимит brick; карта — LAB/ai/kernel_labelmap.py) |
| Функций | 42 (карта — §2) + данные (§3) |
| Компилятор сборки | wall.exe (M2-WALL, самосборный) — конвейер под эмуляцией LAB (T-E7-09: 101387833 + 20444286 + 8838883 + 7119 шагов) |

## 2. Карта функций (RVA — LAB/ai/kernel_labelmap.py по kernel.brick)

Группировка — по частям kernel.wall (состав — CARD.md; кирпичи K3-* —
MAP/M3-UNIVM.md + MAP/M3-UNIVM-V.md).

```
сервис (kernel_self_c.wall — реинкарнации K2-C001/C003/C005):
  print_error .......... 120A  печать сообщения + ExitProcess(код)
  skip0 ................ 1285  пропуск argv0 + разделителей
  read_arg ............. 1658  слово-аргумент (>= 128 -> код 3)
  check_end ............ 198F  не более двух аргументов (иначе справка, код 2)
  widen ................ 1AD8  имя -> UTF-16LE для CreateFile2
  read_lim ............. 0C8A  предел шагов: 2-й аргумент CLI -> steplim (E7.2-4)
  get_kbd .............. 103E  хэндл stdin -> hstdin (E10.2-2)

контейнер .UP (kernel_self_up.wall; v2 — срез E7.4-2a):
  rd32 ................. 1077  LE u32 по байтовому смещению
  read_up .............. 119A  чтение + разбор SPEC/13 v1/v2 (отказы п. 4)
  read_data ............ 1AD5  секция данных v2 -> RAM[0:datalen] (E7.4-2a)

память и устройства (kernel_self_mem.wall — срез E7.2-3; клавиатура — E10.2-2):
  get_ram .............. 1E04  RAM: GlobalAlloc(0, memsize) + обнуление
  op_ldb ............... 1FFE  0x0C: rd := sext8(RAM) / окно: +1 данные
                              клавиатуры (stdin, ReadFile), +2 состояние,
                              прочее 0 (E10.2-2; klast/khas/keof)
  op_stb ............... 27D8  0x0D: байт в RAM / окно+0 = консоль
  op_ldq ............... 2B7A  0x0E: слово LE (только RAM, целиком)
  op_stq ............... 30A4  0x0F: слово LE в RAM (только целиком)

переходы (kernel_self_j.wall — срез E7.2-4):
  op_jmp ............... 3643  0x10: pc := imm32 (беззнаковое)
  op_jnz ............... 3731  0x11: pc := imm32 / pc+6 по regs[rd]

ALU v1 (kernel_self_alu.wall — срез E7.4-2b):
  udivmod .............. 3882  беззнаковое деление: uq/ur (фундамент)
  op_mul ............... 3AE6  0x13: rd := (ra × rb) mod 2^64
  op_div ............... 3CA0  0x14: rd := ra div rb; 0 — ловушка 7
  op_mod ............... 3EAA  0x15: rd := a mod b; 0 — ловушка 7
  op_sra ............... 40B4  0x16: rd := sext(ra) >> (rb AND 63)

стек вызовов (kernel_self_call.wall — срез E7.4-2c):
  op_call .............. 433F  0x17: pc+6 -> cstack[csp++], pc := imm32
  op_ret ............... 44D5  0x18: pc := cstack[--csp] (F0 — 1 Б)

интерпретатор (kernel_self_vm.wall):
  copy_str ............. 4592  копия n байтов в буфер (диагностика)
  out_dec .............. 4669  десятичная запись числа в буфер
  fail_trap ............ 4946  диагностика ловушки + выход 1
  op_const ............. 4B1A  0x01: rd := sext(imm32) (сдвиг порога)
  op_mov ............... 4CF5  0x02: rd := ra (rb-заполнитель = 0)
  op_add ............... 4E80  0x03: rd := (ra + rb) mod 2^64
  op_sub ............... 5039  0x04: rd := (ra - rb) mod 2^64
  op_and ............... 51F2  0x05: rd := ra AND rb
  op_or ................ 53AB  0x06: rd := ra OR rb
  op_xor ............... 5564  0x07: rd := ra XOR rb
  op_shl ............... 571D  0x08: rd := ra << (rb AND 63)
  op_shr ............... 58EE  0x09: rd := ra >> (rb AND 63) — логический
  op_lt ................ 5ABF  0x0A: rd := ra < rb (знаково)
  op_eq ................ 5CBE  0x0B: rd := ra = rb
  op_halt .............. 5EBD  0x12: поля + imm32 = код возврата
  interp ............... 5FB2  цикл: предел шагов (trap 6) + порядок
                              проверок SPEC/12 п. 7 (v0 01..12 + v1
                              13..18 — 24 опкода, E7.4-2c)

вход (kernel.wall):
  main ................. 65E6  CLI -> чтение -> разбор -> исполнение
                              (get_kbd при старте — E10.2-2)
```

## 3. Данные образа (RVA)

```
строки (14): s_use 67A9 (43Б) s_long 67D4 s_oup 67EE s_rup 6806
  s_sig 681E s_ver 6832 s_mem 6846 s_code0 685A s_len 6870 s_res 6884
  s_data 6898 (21Б, E7.4-2a) s_trap 68AD s_steps 68BD (8Б) s_crlf 68C4 (2Б)
глобали (24): hstdout 68C6 hstdin 68CE (E10.2-2) cmdline 68D6
  written 68DE wlen 68E6 arg1[64] 68EE (0x200) w1[64] 6AEE (0x200)
  hdrbuf[8] 6CEE (0x40) codebuf 6D2E codesize 6D36 memsize 6D3E
  ram 6D46 pc 6D4E steps 6D56 steplim 6D5E uq 6D66 ur 6D6E
  (E7.4-2b — результат udivmod) csp 6D76 (E7.4-2c — глубина стека
  вызовов) klast 6D7E keof 6D86 khas 6D8E (E10.2-2 — клавиатура:
  пробный байт состояния / конец потока / признак пробного байта)
  regs[16] 6D96 (0x80) got 6E16 trapbuf[48] 6E1E (0x180)
  cstack[1024] 6F9E (0x2000 — стек вызовов, E7.4-2c)
конец тела: 8F9E (vsize 0x8F9E)
```

## 4. Контроль воспроизведения

Сборка из исходника (под эмуляцией LAB; то же делает батарея T-E7-09):

```
splice.exe kernel.wall kernel_s.flat
wall.exe   kernel_s.flat kernel_s.b2      (== оракулу WALL байт-в-байт)
enc.exe    kernel_s.b2   kernel_s.brick
brick.exe  kernel_s.brick kernel_s.bin
pegen.exe  kernel_s.bin  kernel.peg kernel.exe   (== артефакт)
```

SHA-256 артефактов: kernel.b2 — 8476B653…8B36FFB, kernel.brick —
03595EA6…4380632, kernel.exe — 1C9D4E3D…A97664CF (полные — VERIFY.md).
