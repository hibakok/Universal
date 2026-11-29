"""lab_t_rva.py — секция 18l батареи: КАРТОЧКИ MAP RVA == КАРТЕ МЕТОК
(E9.6-1; хвост задачи «дрейф RVA» из сессии 90 — CLOSED-E9.5.md).

Вход:  колбэк check из lab_verify; карта меток KERNEL/L5-BRIDGE/
         bridge.brick (labels_of — как LAB/ai/bridge_labelmap.py,
         авторитет BYTECODE.md §2).
Выход:  проверка T-E9-35 — для каждой карточки кирпича K5-* в шести
         файлах MAP/M5-BRIDGE*.md имя функции из заголовка «### K5-XNNN
         — <имя>» ищется в карте меток, и RVA в строке «| Файл | …
         (RVA XXXX)» обязан совпадать с картой (шестнадцатеричные,
         без ведущих нулей нечувствительно). Снятый кирпич (статус «x»,
         метки в теле больше нет — прецедент K5-E018 emit_raw) —
         пропуск по флагу «[СНЯТ» в заголовке.
Функция: защита от дрейфа RVA при пересборках моста (урок сессий
         90/94: bridge.exe пересобирался, тело росло 0x18E6A -> 0x19F77,
         а карточки хранили RVA старых сборок — 109/112 не сходились;
         подход «править по старому RVA» отвергнут прототипом сессии 90:
         авторитет — ИМЯ функции, источник — карта меток bridge.brick).
         Чистый Python без эмуляции: секунды, группа 4 + полный CI.
         Ошибки чтения/разбора = провал (не пропуск).
         Число проверок: 1.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "ai"))

from label_map import labels_of               # noqa: E402

FILES = [
    "MAP/M5-BRIDGE.md",
    "MAP/M5-BRIDGE-D.md",
    "MAP/M5-BRIDGE-E.md",
    "MAP/M5-BRIDGE-L.md",
    "MAP/M5-BRIDGE-M.md",
    "MAP/M5-BRIDGE-G.md",
]

HDR = re.compile(r"^### K5-[A-Z]\d+ — (\S+)")
RVA = re.compile(r"\(RVA ([0-9A-Fa-f]+)")


def _load(root):
    labels = labels_of(open(os.path.join(root, "KERNEL", "L5-BRIDGE",
                                         "bridge.brick"), "rb").read())
    return {k: "%04X" % v for k, v in labels.items()}


def run(check, kroot):
    """T-E9-35: RVA карточек M5-BRIDGE* == карте меток bridge.brick."""
    bad = []
    n_ok = 0
    try:
        labels = _load(kroot)
        for rel in FILES:
            cur = None
            retired = False
            for line in open(os.path.join(kroot, rel),
                             encoding="utf-8"):
                m = HDR.match(line)
                if m:
                    cur = m.group(1)
                    retired = "[СНЯТ" in line
                    continue
                if cur and "| Файл |" in line:
                    rm = RVA.search(line)
                    if rm and not retired:
                        want = labels.get(cur)
                        if want is None:
                            bad.append("%s: %s нет метки" % (rel, cur))
                        elif rm.group(1).upper() != want:
                            bad.append("%s: %s %s != %s" % (
                                rel, cur, rm.group(1), want))
                        else:
                            n_ok += 1
                    cur = None
                    retired = False
    except Exception as e:                    # noqa: BLE001
        bad.append("EXC:" + repr(e))
    check("T-E9-35 карточки M5-BRIDGE: RVA == карте меток bridge.brick "
          "(E9.6-1)", not bad,
          "сходится %d RVA; %s" % (n_ok, "все" if not bad
                                   else "; ".join(bad[:5])))
