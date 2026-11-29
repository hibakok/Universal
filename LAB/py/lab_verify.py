"""lab_verify.py — батарея полной верификации репозитория (главный вход).

Вход:  корень репозитория (текущая папка); CLI: без аргументов —
         ПОЛНАЯ батарея; `--fast` — быстрое ядро для ИИ-сессий
         (тяжёлые эмуляционные секции отложены до CI; замеры
         сессии 96: полная ~25+ мин, ядро ~75 c — main()).
Выход: отчёт [OK]/[FAIL] по всем проверкам; код возврата 0/1.
Функция: автоматизировать три уровня SPEC/02 и круги DoD — полный
         каталог секций и проверок см. LAB/README.md (детальный
         реестр с историей) и докстроки файлов секций ниже.
Секции (файл — что проверяет):
  1) t_integrity/t_pe_invariants/t_scenarios — SHA-256 артефактов,
     инварианты PE (SPEC/04), эмуляция всех сценариев TESTS/;
  2) t_oracles/t_cycles — оракулы форматов ATOM/BRICK/PEG и круги
     воспроизведения E4 (hexgen+pegen == EXE), самохостинг E5;
  3) t_enc — оракул ENC (SPEC/09): якоря, отвержение, полный круг;
  4) lab_t_exe — инструменты enc/splice (M5/M6: T-M5-02..06);
  5) lab_t_pegen2 — секция 8d: порт PEG v2 в pegen.exe (T-M5-18,
     E9.4-4b-4 + E9.5-1a: 2 крафта == wrap2, 26 отказов,
     стресс-крафт пределов и инструментальные границы);
  6) lab_t_wall/wall2/wall3/wallself — инструмент wall.exe: якоря
     v1/v2, отвержение, круги до эмуляции, самохостинг E6.4;
  7) lab_t_vm/kernel/uva — оракул UNIVM (ISA v1 + .UP v2), ядро
     kernel.exe (диффтест срезами E7.2), ассемблер uva.exe (E7.3/4);
  8) lab_t_l4/prj — оракул библиотеки L4 + диффтесты ветвей C/N/S/M
     и проекты PROJECTS/ (T-P-01/02, DoD E8.3);
  9) lab_t_bridge + 18b..18i — мост BRIDGE (E9.1..E9.4: круги 12
     артефактов, каркас/спуск/эмиссия/PEG, якоря, FF /4, таблицы,
     PE32+, спуск в чужом теле, PEG v2 сборщик/эмиссия, b2 чужого
     тела) — lab_t_anchor/ff/jt/pe/foreign/peg2/peg2e/b2f;
 10) lab_t_bridge_round — секция 18j: ПЕРВЫЙ ЧУЖОЙ КРУГ (T-E9-33,
     E9.4-4b-5, DoD этапа E9.4): чужой EXE -> мост (t.b2 + t.peg)
     -> enc -> brick -> pegen == образ байт-в-байт (3 крафта, вкл.
     большой 0x30400 Б) + границы пределов инструментов;
  11) lab_t_bridge_real — секция 18k: РЕАЛЬНЫЙ ПАДДИНГ raw > vsize
     (T-E9-34, E9.5-3a: развилка SPEC/15 п. 7 «вилка raw>bss» —
     образы mingw/MSVC с хвостом 0xCC; оракул принимает, круг ==
     образу, нейтральность семьи/крафтов 3a/3b).
  12) lab_t_rva — секция 18l: КАРТОЧКИ MAP RVA == КАРТЕ МЕТОК
     (T-E9-35, E9.6-1: дрейф RVA карточек M5-BRIDGE* против
     bridge.brick — защита документации при пересборках моста;
     чистый Python без эмуляции, группа 4).
"""
import hashlib
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lab_atom
import lab_brick
import lab_enc
import lab_enc_cases
import lab_pe
import lab_pegen
import lab_run
import lab_splice
import lab_t_exe
import lab_t_wall
import lab_t_wall2
import lab_t_wall3
import lab_t_wallself
import lab_t_kernel
import lab_t_uva
import lab_t_vm
import lab_t_l4
import lab_t_prj
import lab_t_bridge
import lab_t_anchor
import lab_t_bridge_ff
import lab_t_bridge_jt
import lab_t_bridge_pe
import lab_t_bridge_foreign
import lab_t_bridge_peg2
import lab_t_bridge_peg2e
import lab_t_bridge_b2f
import lab_t_bridge_round
import lab_t_bridge_real
import lab_t_rva
import lab_t_pegen2
import lab_x86

KERNEL = os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "KERNEL")
REPO = os.path.dirname(KERNEL)   # корень репозитория (MAP/ для секции 18l)

# Эталоны SHA-256 (KERNEL/*/VERIFY.md, актуальны после E5a)
SHA = {
    "L0-SEED/seed": "615D3292CCDD08664F7ACFCF9EF39E55F37443D1BF5A5F3E40"
                    "D1CC796E64DBDF",
    "L0-SEED2/seed2": "190DE94E3F3227D421B6779B34985FD1762E127EC50EF864"
                      "C4ED84814B05EE87",
    "L0-HXDUMP/hxdump": "F0CEE97E45B1399FF13151BF4587BA2A02465E793FB9C92"
                        "F525CDD69A7B4A8E3",
    "L0-HEXGEN/hexgen": "947AD0182A0162CB402CB4D92A7932681CE6B2BF16B5B524"
                        "ACCE07AB3FD241BF",
    "L0-PEGEN/pegen": "CB526F1AD57B602EA2544C86B2AC324FC3E02F6B4987ECF9D6122F4879420D2C",
    "L1-BRICK/brick": "A32C943A907867728DD1CBF578AB7A5692CDFC8AFF4BEC"
                      "5C466D22972C2F8CC2",
    "L1-ENC/enc": "89B405B0FE310182F452A5A26CC62DC49E53726A108C9DC1DBAD1"
                "2F00266A701",
    "L1-SPLICE/splice": "E5C974173A7028A664A44DDC572D182B7855497694217F35"
                       "EB810057AF6CD5C2",
    "L2-WALL/wall": "B2AC45F43CCC6FD66489A0F4327850105CC9B6BDE42FE98495DAFA"
                    "0A46EE1CF7",
    "L3-UNIVM/kernel": "9F5696178E26452D66B3F0FCC3BFDE0704D926AA12B61C9A0B351EFF51BE4799",
    "L3-UVA/uva": "32ABF177E0C01AA019E05244A0E12FEB18E13CE0A28DBFA4F59C3805802145EE",
    "L5-BRIDGE/bridge": "959BE2915B89D4CC11CC4F9D69DFEEBB47FBBB4518C38283212696387D5F31B1",
}
# модули с .hex-листингами ATOM (E4); enc/splice ведут исходники в b2
MODS = [m for m in SHA if m not in ("L1-ENC/enc", "L1-SPLICE/splice",
                        "L2-WALL/wall", "L3-UNIVM/kernel", "L3-UVA/uva",
                        "L5-BRIDGE/bridge")]

PASS, FAIL = [], []


def check(name, ok, note=""):
    (PASS if ok else FAIL).append(name)
    print("[%s] %-52s %s" % ("OK" if ok else "FAIL", name, note))


def kfile(rel):
    return open(os.path.join(KERNEL, rel), "rb").read()


def kpath(rel):
    return os.path.join(KERNEL, rel)


def kernel_host():
    """Все файлы KERNEL как виртуальная ФС (ключи в нижнем регистре)."""
    files = {}
    for root, _dirs, fs in os.walk(KERNEL):
        for f in fs:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, KERNEL).replace(os.sep, "/").lower()
            files[rel] = open(p, "rb").read()
    return files


# ------------------------------------------------------------------ 1
def t_integrity():
    for m in SHA:                       # все образы, вкл. enc и splice
        data = kfile("%s.exe" % m)
        got = hashlib.sha256(data).hexdigest().upper()
        check("SHA-256 %s.exe" % m.split("/")[-1], got == SHA[m],
              got[:16] + "…" if got == SHA[m] else "ожидался " +
              SHA[m][:16] + "…")


# ------------------------------------------------------------------ 2
def t_pe_invariants():
    for m in SHA:                       # включая enc (E6.2)
        pe = lab_pe.load(kpath("%s.exe" % m))
        bad = lab_pe.check_spec04(pe)
        if m in ("L2-WALL/wall", "L3-UNIVM/kernel", "L3-UVA/uva",
                 "L5-BRIDGE/bridge"):
            # wall/kernel/uva/bridge.exe — самосборные WALL-артефакты:
            # вход 0x1200 после импортов 0x200 — отклонение SPEC/11
            # п.6 (проверяется явно — T-E6-22/T-E6-33; фильтр T-E6-30)
            bad = [b for b in bad if b != "точка входа != 0x1000"]
        check("PE инварианты SPEC/04 %s" % m.split("/")[-1], not bad,
              "; ".join(bad) if bad else "vsize=%X" % pe["sec_vsize"])


# ------------------------------------------------------------------ 3
def t_scenarios():
    """Документированные сценарии TESTS/ (уровень 3 SPEC/02)."""
    def out_is(exe, args, want_out, want_code, host=None):
        r = lab_run.run_kv(kpath(exe), args, host or {})
        return (r.stdout == want_out and r.exit_code == want_code,
                "%r код=%s шагов=%d" % (r.stdout[:40], r.exit_code,
                                        r.steps))

    ok, note = out_is("L0-SEED/seed.exe", [],
                      b"U-L0-SEED OK IMAGE=0x00002000\r\n", 0)
    check("T-M0-02 seed: вывод и код", ok, note)

    for cmd, line in [("entry", "ENTRY=0x00001000"),
                      ("image", "IMAGE=0x00002000"),
                      ("align", "ALIGN=0x00001000"),
                      ("sect", "SECT=0x00000001")]:
        ok, note = out_is("L0-SEED2/seed2.exe", [cmd],
                          ("U-L0-SEED2 %s\r\n" % line).encode(), 0)
        check("T-M2 seed2 %s" % cmd, ok, note)
    ok, note = out_is("L0-SEED2/seed2.exe", ["args", "hello", "world"],
                      b"U-L0-SEED2 ARGS: hello world\r\n", 0)
    check("T-M2-06 seed2 args", ok, note)
    ok, note = out_is("L0-SEED2/seed2.exe", [],
                      b"U-L0-SEED2 CMDS: ENTRY IMAGE ALIGN SECT ARGS\r\n",
                      0)
    check("T-M2-08 seed2 справка", ok, note)
    ok, note = out_is("L0-SEED2/seed2.exe", ["bogus"],
                      b"U-L0-SEED2 CMDS: ENTRY IMAGE ALIGN SECT ARGS\r\n",
                      2)
    check("T-M2-09 seed2 bogus -> код 2", ok, note)

    seed_exe = kfile("L0-SEED/seed.exe")
    r = lab_run.run_kv(kpath("L0-HXDUMP/hxdump.exe"), ["s.exe"],
                       {"s.exe": seed_exe})
    # эталон дампа: генерируем сами (формат T-M3-02)
    want = b""
    for off in range(0, len(seed_exe), 16):
        chunk = seed_exe[off:off + 16]
        hexs = " ".join("%02X" % b for b in chunk)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        want += ("%08X: %-47s  %s\r\n" % (off, hexs, asci)).encode()
    check("T-M3-02/03 hxdump дамп seed.exe (64 строки)",
          r.exit_code == 0 and r.stdout == want,
          "строк=%d, шагов=%d" % (r.stdout.count(b"\r\n"), r.steps))
    ok, note = out_is("L0-HXDUMP/hxdump.exe", ["t.bin"],
                      b"00000000: 68 65 6C 6C 6F  hello\r\n", 0,
                      {"t.bin": b"hello"})
    check("T-M3-04 hxdump короткий файл", ok, note)
    ok, note = out_is("L0-HXDUMP/hxdump.exe", ["no.bin"],
                      b"U-L0-HXDUMP ERR=OPEN FILE\r\n", 4)
    check("T-M3-07 hxdump нет файла", ok, note)
    ok, note = out_is("L0-HXDUMP/hxdump.exe", [],
                      b"U-L0-HXDUMP CMDS: HXDUMP <FILE>\r\n", 2)
    check("T-M3-06 hxdump справка", ok, note)

    ok, note = out_is("L0-HEXGEN/hexgen.exe", [],
                      b"U-L0-HEXGEN CMDS: HEXGEN <IN.HEX> <OUT.BIN>\r\n",
                      2)
    check("T-M4 hexgen справка", ok, note)
    ok, note = out_is("L0-HEXGEN/hexgen.exe", ["no.hex", "t.bin"],
                      b"U-L0-HEXGEN ERR=OPEN INPUT\r\n", 4)
    check("T-M4 hexgen нет входа", ok, note)
    ok, note = out_is("L0-HEXGEN/hexgen.exe", ["bad.hex", "t.bin"],
                      b"U-L0-HEXGEN ERR=FORMAT\r\n", 7,
                      {"bad.hex": b"@0000 8d\n"})
    check("T-M4 hexgen строчная цифра", ok, note)

    ok, note = out_is("L0-PEGEN/pegen.exe", [],
                      b"U-L0-PEGEN CMDS: PEGEN <IMAGE.BIN> <CTRL.PEG> "
                      b"<OUT.EXE>\r\n", 2)
    check("T-M5-07 pegen справка", ok, note)
    ok, note = out_is("L0-PEGEN/pegen.exe", ["no.bin", "t.peg", "o.exe"],
                      b"U-L0-PEGEN ERR=OPEN IMAGE\r\n", 4)
    check("T-M5-09 pegen нет образа", ok, note)
    ok, note = out_is("L0-PEGEN/pegen.exe", ["a.bin", "no.peg", "o.exe"],
                      b"U-L0-PEGEN ERR=OPEN PEG\r\n", 7, {"a.bin": b"\x00"})
    check("T-M5-10 pegen нет peg", ok, note)

    ok, note = out_is("L1-BRICK/brick.exe", [],
                      b"U-L1-BRICK CMDS: BRICK <SRC.BRICK> <OUT.BIN>\r\n",
                      2)
    check("T-M6-04 brick справка", ok, note)
    for name, src, want in [
        ("T-M6-12 строчная цифра", b"H 48 8d\n", 1),
        ("T-M6-13 дубликат метки", b":a\n:a\n", 2),
        ("T-M6-14 неопределённая метка", b"H 74 $zz:1\n", 1),
        ("T-M6-15 слот не в конце", b"H 48 $x 90\n", 1)]:
        r = lab_run.run_kv(kpath("L1-BRICK/brick.exe"), ["t.brick",
                                                         "t.bin"],
                           {"t.brick": src})
        want_out = ("U-L1-BRICK ERR=FORMAT AT=%04X\r\n" % want).encode()
        check(name + " (AT=%04X)" % want,
              r.stdout == want_out and r.exit_code == 6,
              "%r код=%s" % (r.stdout, r.exit_code))


# ------------------------------------------------------------------ 4
def t_oracles():
    host = kernel_host()
    for m in MODS:
        rel = m.lower()
        # ATOM: оракул == телу из EXE
        body = lab_atom.assemble(kfile("%s.hex" % m).decode("latin1"))
        pe = lab_pe.load(kpath("%s.exe" % m))
        check("оракул ATOM == тело %s.hex" % rel,
              body == pe["body"][:len(body)], "%d байт" % len(body))
        # ATOM: hexgen.exe (эмуляция) == оракулу
        r = lab_run.run_kv(kpath("L0-HEXGEN/hexgen.exe"),
                           ["%s.hex" % rel, "t.bin"], host)
        check("hexgen.exe == оракул ATOM (%s)" % rel,
              r.exit_code == 0 and r.files.get("t.bin") == body,
              "шагов=%d" % r.steps)
        # PEGEN: оракул == EXE
        exe = lab_pegen.wrap(body, kfile("%s.peg" % m)
                             .decode("latin1"))
        check("оракул PEGEN == %s.exe" % rel, exe == kfile("%s.exe" % m),
              "%d байт" % len(exe))
    # BRICK: оракул == brick.exe на склейке brick.brick (разрез E6.3)
    flat = lab_splice.splice("l1-brick/brick.brick", host)
    body = lab_brick.assemble(flat)
    r = lab_run.run_kv(kpath("L1-BRICK/brick.exe"),
                       ["b.brick", "t.bin"], {"b.brick": flat})
    check("оракул BRICK == brick.exe (splice(brick.brick))",
          r.exit_code == 0 and r.files.get("t.bin") == body,
          "%d байт, шагов=%d" % (len(body), r.steps))
    # BRICK: семантика слотов/директив (мини-оракул SPEC/08)
    for name, src in [
        ("слот rip $base", b":e\nH 48 8D 1D $base\n"),
        ("rel8", b":a\nH 74 $b:1\nH 90\n:b\nH CC\n"),
        ("DD/DQ RVA", b":x\nDB 41\n:y\nDQ $x\nDD $y 20\n"),
        ("DBZ-виртуальность", b"DZ 3\n:far\nDBZ 10\nH 90\n")]:
        try:
            o = lab_brick.assemble(src)
            r = lab_run.run_kv(kpath("L1-BRICK/brick.exe"),
                               ["t.brick", "t.bin"], {"t.brick": src})
            check("оракул BRICK: %s" % name,
                  r.exit_code == 0 and r.files.get("t.bin") == o,
                  "%d байт" % len(o))
        except lab_brick.BrickError as e:
            check("оракул BRICK: %s" % name, False, str(e))


# ------------------------------------------------------------------ 5
def t_cycles():
    host = kernel_host()
    total_steps = 0
    for m in MODS:
        rel = m.lower()
        r1 = lab_run.run_kv(kpath("L0-HEXGEN/hexgen.exe"),
                            ["%s.hex" % rel, "t_body.bin"], host)
        host2 = dict(host)
        host2["t_body.bin"] = r1.files.get("t_body.bin", b"")
        r2 = lab_run.run_kv(kpath("L0-PEGEN/pegen.exe"),
                            ["t_body.bin", "%s.peg" % rel, "t.exe"],
                            host2)
        made = r2.files.get("t.exe", b"")
        total_steps += r1.steps + r2.steps
        check("круг E4: hexgen+pegen -> %s.exe" % rel,
              made == kfile("%s.exe" % m) and r1.exit_code == 0 and
              r2.exit_code == 0, "шагов=%d+%d" % (r1.steps, r2.steps))
    # самосборка pegen (E4): pegen(pegen.hex) + pegen -> pegen.exe
    body = lab_atom.assemble(kfile("L0-PEGEN/pegen.hex")
                             .decode("latin1"))
    r = lab_run.run_kv(kpath("L0-PEGEN/pegen.exe"),
                       ["t.bin", "p.peg", "t2.exe"],
                       {"t.bin": body,
                        "p.peg": kfile("L0-PEGEN/pegen.peg")})
    check("круг E4: самосборка pegen",
          r.files.get("t2.exe") == kfile("L0-PEGEN/pegen.exe"),
          "шагов=%d" % r.steps)
    # E5: самохостинг brick — через разрез (splice -> brick -> hexgen)
    host = kernel_host()
    r0 = lab_run.run_kv(kpath("L1-SPLICE/splice.exe"),
                        ["l1-brick/brick.brick", "t_flat.brick"], host)
    h = {"b.brick": r0.files.get("t_flat.brick", b""),
         "b.hex": kfile("L1-BRICK/brick.hex"),
         "b.peg": kfile("L1-BRICK/brick.peg")}
    r1 = lab_run.run_kv(kpath("L1-BRICK/brick.exe"),
                        ["b.brick", "t_self.bin"], h)
    r2 = lab_run.run_kv(kpath("L0-HEXGEN/hexgen.exe"),
                        ["b.hex", "t_body.bin"], h)
    self_bin = r1.files.get("t_self.bin", b"")
    body_bin = r2.files.get("t_body.bin", b"")
    check("DoD E5: brick(splice(brick.brick)) == hexgen(brick.hex)",
          self_bin == body_bin and r1.exit_code == 0 and r0.exit_code == 0,
          "%d байт, шагов=%d+%d" % (len(self_bin), r0.steps, r1.steps))
    h["t_self.bin"] = self_bin
    r3 = lab_run.run_kv(kpath("L0-PEGEN/pegen.exe"),
                        ["t_self.bin", "b.peg", "t.exe"], h)
    check("DoD E5: pegen-круг brick.exe",
          r3.files.get("t.exe") == kfile("L1-BRICK/brick.exe"),
          "шагов=%d" % r3.steps)


# ------------------------------------------------------------------ 6
def t_enc():
    """Оракул ENC (SPEC/09): якоря, ошибки, декодер, круг v2->EXE."""
    bad = []
    for m, h in lab_enc_cases.CASES:
        try:
            if lab_enc.normalize(m + "\n").strip() != h:
                bad.append(m)
        except lab_enc.EncError:
            bad.append(m + " (ошибка)")
    check("ENC: якорные кодировки SPEC/05 (%d)" % len(lab_enc_cases.CASES),
          not bad, "; ".join(bad[:3]) if bad else "")

    bad = [e for e in lab_enc_cases.ERRORS
           if not _enc_rejects(e)]
    check("ENC: отвержение некорректных M-строк (%d)"
          % len(lab_enc_cases.ERRORS), not bad,
          "; ".join(bad[:3]) if bad else "")

    # структурный контроль: кодировка декодируется lab_x86 той же длины
    # (слоты заменяются нулями)
    bad = []
    for m, _h in lab_enc_cases.CASES:
        toks = lab_enc.encode_m(*_enc_parse(m), 1)
        bs = bytearray()
        for t in toks:
            if isinstance(t, int):
                bs.append(t)
            else:
                bs += b"\x00" * t[2]
        fetch = lambda a, n: int.from_bytes(bs[a:a + n], "little")
        try:
            _name, length, _args = lab_x86.decode(fetch, 0)
            if length != len(bs):
                bad.append(m)
        except Exception:
            bad.append(m)
    check("ENC: декодер lab_x86 подтверждает структуру (%d)"
          % len(lab_enc_cases.CASES), not bad,
          "; ".join(bad[:3]) if bad else "")

    # полный круг: DEMO_B2 -> enc -> brick -> pegen -> эмуляция
    v1 = lab_enc.normalize(lab_enc_cases.DEMO_B2)
    body = lab_brick.assemble(v1.encode("utf-8"))
    exe = lab_pegen.wrap(body, lab_enc_cases.DEMO_PEG)
    fd, path = tempfile.mkstemp(suffix=".exe")
    try:
        os.write(fd, exe)
        os.close(fd)
        r = lab_run.run_kv(path, [], {})
    finally:
        os.unlink(path)
    check("ENC: полный круг v2->EXE->эмуляция (U-ENC-OK)",
          r.stdout == b"U-ENC-OK\r\n" and r.exit_code == 0,
          "%r код=%s шагов=%d" % (r.stdout[:24], r.exit_code, r.steps))


def _enc_parse(m):
    """'M mov rax, 5' -> ('mov', ['rax', '5']) без проверки."""
    body = m[1:].strip()
    parts = body.split(None, 1)
    rest = parts[1].strip() if len(parts) > 1 else ""
    return parts[0], [p.strip() for p in rest.split(",")] if rest else []


def _enc_rejects(m):
    try:
        lab_enc.normalize(m + "\n")
        return False
    except lab_enc.EncError:
        return True


def main():
    """Прогон батареи.

    Режимы (CLI): без аргументов — ПОЛНАЯ батарея (все секции; CI и
    приёмка этапов); `--fast` — БЫСТРОЕ ЯДРО для ИИ-сессий: все
    дешёвые секции (SHA/PE/сценарии/оракулы/круги E4/E5/ENC + все
    секции моста кроме 18j + UNIVM/uva/L4/проекты/якоря/RVA), а
    тяжёлые эмуляционные секции (wall2/wall3/wallself/kernel/bridge/
    round) пропускаются — по замерам сессии 96 на этой песочнице:
    полная ~25+ мин, ядро ~75 с (см. FAST_SECTIONS/HEAVY_SECTIONS).
    Оба режима обязаны быть зелёными: --fast не ослабляет проверки
    внутри секций, а только откладывает тяжёлые до CI (полный прогон).
    """
    fast = "--fast" in sys.argv[1:]
    if fast:
        print("=== UNIVERSAL / LAB: батарея (БЫСТРОЕ ЯДРО, сессия 96) ===")
    else:
        print("=== UNIVERSAL / LAB: батарея верификации ===")
    t_integrity()
    t_pe_invariants()
    t_scenarios()
    t_oracles()
    t_cycles()
    t_enc()
    lab_t_exe.run(check, kpath, kfile, kernel_host)
    lab_t_pegen2.run(check, kpath)      # секция 8d — порт PEG v2 (E9.4-4b-4)
    lab_t_wall.run(check, kpath, kfile, kernel_host)
    if not fast:
        # ТЯЖЁЛЫЕ секции (эмуляция больших корпусов; полный режим):
        lab_t_wall2.run(check, kpath, kfile, kernel_host)
        lab_t_wall3.run(check, kpath, kfile, kernel_host)
        lab_t_wallself.run(check, kpath, kfile, kernel_host)
    lab_t_vm.run(check, kpath, kfile, kernel_host)
    if not fast:
        lab_t_kernel.run(check, kpath, kfile, kernel_host)
    lab_t_uva.run(check, kpath, kfile, kernel_host)
    lab_t_l4.run(check, kpath, kfile, kernel_host)
    lab_t_prj.run(check, kpath, kfile, kernel_host)
    if not fast:
        lab_t_bridge.run(check, kpath, kfile, kernel_host)
    lab_t_anchor.run(check, kfile)      # секция 18b — якоря (E9.3)
    lab_t_bridge_ff.run(check, kpath, kfile)   # 18c — FF /4 (+порт 4-4a)
    lab_t_bridge_jt.run(check, kpath, kfile)   # 18d — таблицы (+порт 4-4a)
    lab_t_bridge_pe.run(check, kfile)   # секция 18e — PE32+ (3a)
    lab_t_bridge_foreign.run(check, kpath, kfile)   # 18f — спуск (3b) + порт (4-4b-1)
    lab_t_bridge_peg2.run(check, kfile)   # 18g — PEG v2 (3c-1)
    lab_t_bridge_peg2e.run(check, kfile)   # 18h — PEG v2 эмиссия (3c-2)
    lab_t_bridge_b2f.run(check, kfile)   # 18i — b2 чужого тела (3c-3)
    if not fast:
        lab_t_bridge_round.run(check, kpath)   # 18j — первый чужой круг (4b-5)
    lab_t_bridge_real.run(check, kfile, kpath)  # 18k — реальный паддинг (E9.5-3a + порт 3b)
    lab_t_rva.run(check, REPO)    # 18l — карточки MAP RVA == карте меток (E9.6-1)
    if fast:
        print("[--fast] тяжёлые секции (wall2/wall3/wallself/kernel/"
              "bridge/round) ОТЛОЖЕНЫ до полного прогона (CI)")
    n, m = len(PASS), len(PASS) + len(FAIL)
    mode = " (БЫСТРОЕ ЯДРО)" if fast else ""
    print("\nИТОГ: %d/%d %s%s" % (n, m, "OK" if n == m else
                               "— ЕСТЬ ПРОВАЛЫ:", mode))
    for f in FAIL:
        print("  FAIL:", f)
    return 0 if n == m else 1


if __name__ == "__main__":
    sys.exit(main())
