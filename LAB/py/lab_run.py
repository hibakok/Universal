"""lab_run.py — прогон EXE под эмуляцией с командной строкой.

Вход:  run(exe_path, args=[], host_files={}, max_steps, stdin=b'')
Выход: Result: stdout (bytes), exit_code (int), files {имя: bytes},
       steps (int), error (str|None).
Функция: одна точка входа для сценариев батареи — как командная
         строка Windows, но без Windows. stdin (E10.2-2) — байты
         входного потока программы: как перенаправление
         kernel.exe < input.txt (ReadFile на хэндле stdin).
"""
import lab_win


def run(exe_path, args=(), host_files=None, max_steps=200_000_000,
        stdin=b""):
    """Прогнать EXE. host_files: {'l0-seed/seed.hex': bytes, ...} —
    файлы, которые программа может открыть (ключи нормализуются).
    max_steps — предел шагов эмуляции (по умолчанию 200 млн; для
    МБ-масштаба — E9.5-1b: фолд PEG v2 на образе 3 МиБ ~250 млн).
    stdin — входной поток (E10.2-2): читается ReadFile по хэндлу
    GetStdHandle(-10), граница потока — got 0; умолчание — пусто."""
    m = lab_win.Machine(exe_path, list(args), host_files, stdin=stdin)
    return m.run(max_steps)


def run_kv(exe_path, args=(), host_files=None, max_steps=200_000_000,
           stdin=b""):
    """То же, но имена host-файлов можно передавать в стиле Windows."""
    norm = {k.replace("\\", "/").strip("/").lower(): v
            for k, v in (host_files or {}).items()}
    return run(exe_path, list(args), norm, max_steps, stdin)


if __name__ == "__main__":
    import sys
    r = run(sys.argv[1], sys.argv[2:])
    print(r)
    print("steps:", r.steps)
