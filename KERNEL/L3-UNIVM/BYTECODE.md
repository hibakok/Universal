# BYTECODE. Модуль M3-UNIVM — карта образа

Паспорт файла: KERNEL/L3-UNIVM/BYTECODE.md | слой: L3 | роль: разбор образа kernel.exe.

## 1. Сводка

| Параметр | Значение |
|---|---|
| Файл | KERNEL/L3-UNIVM/kernel.exe, 40960 байт (0xA000) |
| SHA-256 | 789379E8B0EDD7B67E6BE2E037F959E95B0C424288B0BF2928256E108613BDD5 |
| Происхождение | ГЕНЕРИРУЕМЫЙ артефакт (E10.5-2): сборка из kernel.wall — wall.exe(splice(kernel.wall)) -> kernel.b2 -> enc -> kernel.brick -> brick -> pegen + kernel.peg. Воспроизводимость закреплена в батарее (T-E7-09); kernel.b2 == оракулу LAB/py/lab_l2.py байт-в-байт |
| Исходник | KERNEL/L3-UNIVM/kernel.wall — корень + 8 частей kernel_self_*.wall (WALL v2, разрез SPEC/10; E10.5-2 — +ветвь D kernel_self_vid.wall); склейка 72661 Б (28% предела входа 256 КиБ; 1832 строки) |
| Тело секции | 40378 байт (0x9DFA), RVA 0x1000, SRD 0x9E00 |
| VirtualSize | 0x9DFA (одна секция) |
| Точка входа | 0x1200 (:_entry — константа SPEC/11 п. 6: после фиксированной области импортов 0x200) |
| idata / iat / intt | 0x1000 (0x28) / 0x1028 (0x48) / 0x1070 — фиксированная область импортов SPEC/11 п. 6 |
| Импорты | kernel32.dll, 8 функций: GetStdHandle, WriteFile, ExitProcess, GetCommandLineA, CreateFile2, ReadFile, CloseHandle, GlobalAlloc |
| DOS-заглушка | «Universal L0 kernel. No DOS support.» (имя модуля — kernel.peg) |
| M-строк в исходнике | 6596 (kernel.b2 — 7033 строки; плоский, генерируемый) |
| Меток в исходнике | 352 из 2048 (лимит brick; карта — LAB/ai/kernel_labelmap.py) |
| Функций | 43 (карта — §2; E10.5-2 — +vid_open/present ветви D) + данные (§3) |
| Компилятор сборки | wall.exe (M2-WALL, самосборный) — конвейер под эмуляцией LAB (T-E7-09: 115289803 + 23213728 + 10305445 + 7119 шагов) |

## 2. Карта функций (смещения в теле секции; RVA = +0x1000)

Смещения — по карте меток LAB/ai/kernel_labelmap.py (kernel.brick);
конвенция единая для ВСЕХ ветвей (срез E10.5-2: прежние записи ветви C
были в RVA-стиле «+0x1000» — унифицированы со значением карты меток,
как у карточек MAP; сам код не менялся).

Группировка — по частям kernel.wall (состав — CARD.md; кирпичи K3-* —
MAP/M3-UNIVM.md + MAP/M3-UNIVM-V.md).

```
сервис (kernel_self_c.wall — реинкарнации K2-C001/C003/C005):
  print_error .......... 020A  печать сообщения + ExitProcess(код)
  skip0 ................ 0285  пропуск argv0 + разделителей
  read_arg ............. 0658  слово-аргумент (>= 128 -> код 3)
  check_end ............ 098F  не более двух аргументов (иначе справка, код 2)
  widen ................ 0AD8  имя -> UTF-16LE для CreateFile2
  read_lim ............. 0C8A  предел шагов: 2-й аргумент CLI -> steplim (E7.2-4)
  get_kbd .............. 103E  хэндл stdin -> hstdin (E10.2-2)

контейнер .UP (kernel_self_up.wall; v2 — срез E7.4-2a):
  rd32 ................. 1077  LE u32 по байтовому смещению
  read_up .............. 119A  чтение + разбор SPEC/13 v1/v2 (отказы п. 4)
  read_data ............ 1AD5  секция данных v2 -> RAM[0:datalen] (E7.4-2a)

память и устройства (kernel_self_mem.wall — срез E7.2-3; клавиатура E10.2-2;
  op_stb: диспетчер видео — E10.5-2):
  get_ram .............. 1E04  RAM: GlobalAlloc(0, memsize) + обнуление
  op_ldb ............... 1FFE  0x0C: rd := sext8(RAM) / окно: +1 данные
                              клавиатуры (stdin, ReadFile), +2 состояние,
                              прочее 0 (E10.2-2; klast/khas/keof)
  op_stb ............... 27D8  0x0D: байт в RAM / окно+0 = консоль;
                              окно+16..+31 — байт дескриптора видео ->
                              viddesc, окно+32 — PRESENT -> present (E10.5-2)
  op_ldq ............... 2CAA  0x0E: слово LE (только RAM, целиком)
  op_stq ............... 31D4  0x0F: слово LE в RAM (только целиком)

видео (kernel_self_vid.wall — ветвь D, срез E10.5-2):
  vid_open ............. 3773  ленивое открытие файла кадров <путь>.frames
  present .............. 3AF3  PRESENT: границы (ловушка 3) + захват кадра
                              (заголовок W/H + пиксели из RAM в hframes)

переходы (kernel_self_j.wall — срез E7.2-4):
  op_jmp ............... 4264  0x10: pc := imm32 (беззнаковое)
  op_jnz ............... 4352  0x11: pc := imm32 / pc+6 по regs[rd]

ALU v1 (kernel_self_alu.wall — срез E7.4-2b):
  udivmod .............. 44A3  беззнаковое деление: uq/ur (фундамент)
  op_mul ............... 4707  0x13: rd := (ra × rb) mod 2^64
  op_div ............... 48C1  0x14: rd := ra div rb; 0 — ловушка 7
  op_mod ............... 4ACB  0x15: rd := a mod b; 0 — ловушка 7
  op_sra ............... 4CD5  0x16: rd := sext(ra) >> (rb AND 63)

стек вызовов (kernel_self_call.wall — срез E7.4-2c):
  op_call .............. 4F60  0x17: pc+6 -> cstack[csp++], pc := imm32
  op_ret ............... 50F6  0x18: pc := cstack[--csp] (F0 — 1 Б)

интерпретатор (kernel_self_vm.wall):
  copy_str ............. 51B3  копия n байтов в буфер (диагностика; fw1 — E10.5-2)
  out_dec .............. 528A  десятичная запись числа в буфер
  fail_trap ............ 5567  диагностика ловушки + выход 1
  op_const ............. 573B  0x01: rd := sext(imm32) (сдвиг порога)
  op_mov ............... 5916  0x02: rd := ra (rb-заполнитель = 0)
  op_add ............... 5AA1  0x03: rd := (ra + rb) mod 2^64
  op_sub ............... 5C5A  0x04: rd := (ra - rb) mod 2^64
  op_and ............... 5E13  0x05: rd := ra AND rb
  op_or ................ 5FCC  0x06: rd := ra OR rb
  op_xor ............... 6185  0x07: rd := ra XOR rb
  op_shl ............... 633E  0x08: rd := ra << (rb AND 63)
  op_shr ............... 650F  0x09: rd := ra >> (rb AND 63) — логический
  op_lt ................ 66E0  0x0A: rd := ra < rb (знаково)
  op_eq ................ 68DF  0x0B: rd := ra = rb
  op_halt .............. 6ADE  0x12: поля + imm32 = код возврата
  interp ............... 6BD3  цикл: предел шагов (trap 6) + порядок
                              проверок SPEC/12 п. 7 (v0 01..12 + v1
                              13..18 — 24 опкода, E7.4-2c)

вход (kernel.wall):
  main ................. 7207  CLI -> чтение -> разбор -> исполнение
                              (get_kbd при старте — E10.2-2)
```

## 3. Данные образа (смещения в теле секции; строки без терминатора)

```
строки (16): s_use 73CA (43Б) s_long 73F5 s_oup 740F s_rup 7427
  s_sig 743F s_ver 7453 s_mem 7467 s_code0 747B s_len 7491 s_res 74A5
  s_data 74B9 s_trap 74CE s_steps 74DE (7Б) s_crlf 74E5 (2Б)
  s_frs 74E7 (7Б, E10.5-2 — суффикс имени файла кадров) s_ofr 74EE
  (28Б, E10.5-2 — ERR=OPEN FRAMES)
глобали (29): hstdout 750A hstdin 7512 (E10.2-2) cmdline 751A
  written 7522 wlen 752A arg1[64] 7532 (0x200) w1[64] 7732 (0x200)
  viddesc[2] 7932 (0x10, E10.5-2 — байты дескриптора видео) fw1[64]
  7942 (0x200, E10.5-2 — UTF-16LE имя файла кадров) hdrbuf[8] 7B42
  (0x40) codebuf 7B82 codesize 7B8A memsize 7B92 ram 7B9A pc 7BA2
  steps 7BAA steplim 7BB2 uq 7BBA ur 7BC2 (E7.4-2b — результат
  udivmod) csp 7BCA (E7.4-2c — глубина стека вызовов) klast 7BD2
  keof 7BDA khas 7BE2 (E10.2-2 — клавиатура) regs[16] 7BEA (0x80)
  got 7C6A trapbuf[48] 7C72 (0x180) cstack[1024] 7DF2 (0x2000 — стек
  вызовов, E7.4-2c) hframes 9DF2 (E10.5-2 — хэндл файла кадров; 0 —
  не открыт)
конец тела: 9DFA (vsize 0x9DFA)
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

SHA-256 артефактов: kernel.b2 — 20F41277…69C4CB96F, kernel.brick —
B4F8199F…17B3C6A5B5, kernel.exe — 789379E8…8613BDD5 (полные — VERIFY.md).
