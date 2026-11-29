"""screen_candidates.py — скрининг реальных PE-образцов песочницы оракулом
parse_foreign (E9.5-3: выбор малого образца для первого инструментального
круга). Для каждого кандидата печатает: размер файла, число секций, DLL,
vsize/raw секции кода, спуск (инструкций), target/bss, размер b2/PEG v2,
долю M-строк. Отказы печатаются без стека.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "py"))

import lab_bridge  # noqa: E402

CANDIDATES = [
    "/home/z/.venv/lib/python3.12/site-packages/setuptools/cli.exe",
    "/home/z/.venv/lib/python3.12/site-packages/setuptools/gui.exe",
    "/home/z/.venv/lib/python3.12/site-packages/setuptools/cli-32.exe",
    "/home/z/.venv/lib/python3.12/site-packages/setuptools/cli-64.exe",
    "/home/z/.venv/lib/python3.12/site-packages/setuptools/gui-32.exe",
    "/home/z/.venv/lib/python3.12/site-packages/setuptools/gui-64.exe",
    "/home/z/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/"
    "lib/python3.12/site-packages/pip/_vendor/distlib/w32.exe",
    "/home/z/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/"
    "lib/python3.12/site-packages/pip/_vendor/distlib/w64.exe",
    "/home/z/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/"
    "lib/python3.12/site-packages/pip/_vendor/distlib/t32.exe",
    "/home/z/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/"
    "lib/python3.12/site-packages/pip/_vendor/distlib/t64.exe",
]


def main():
    for path in CANDIDATES:
        name = os.path.basename(path)
        if not os.path.exists(path):
            print("%-14s НЕТ ФАЙЛА" % name)
            continue
        data = open(path, "rb").read()
        t0 = time.time()
        try:
            f = lab_bridge.parse_foreign(data)
        except Exception as e:
            print("%-14s %6d Б  ОТКАЗ: %s" % (name, len(data), e))
            continue
        try:
            b2, st = lab_bridge.emit_b2_foreign(data)
            peg = lab_bridge.emit_peg_v2(data)
            m_lines = st["m"]
            h_lines = st["h"]
        except Exception as e:
            print("%-14s %6d Б  факты ок (%s ins=%d target=%X bss=%X"
                  " vsize=%X raw=%X secs=%d) но эмиссия ОТКАЗ: %s"
                  % (name, len(data), f["module"], len(f["ins"]),
                     f["target"], f["bss"], f["vsize"], f["raw"],
                     len(f["pe"]["sections"]), e))
            continue
        print("%-14s %6d Б  ins=%d target=%X bss=%X vsize=%X raw=%X"
              " secs=%d dll=%d | b2=%dБ peg=%dБ M=%d H=%d (%.0f%% M)"
              " | %.1f c"
              % (name, len(data), len(f["ins"]), f["target"], f["bss"],
                 f["vsize"], f["raw"], len(f["pe"]["sections"]),
                 len(f["pe"]["imports"]), len(b2), len(peg), m_lines,
                 h_lines, 100.0 * m_lines / max(1, m_lines + h_lines),
                 time.time() - t0))


if __name__ == "__main__":
    main()
