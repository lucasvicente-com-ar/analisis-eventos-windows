#!/usr/bin/env python3
"""
Extrae del CHANGELOG.md la seccion de una version, para usarla como notas del release.

    python3 .github/scripts/notas_version.py 1.2.0            -> notas en Markdown
    python3 .github/scripts/notas_version.py 1.2.0 --titulo   -> "v1.2.0 — Subtitulo" (si el encabezado lo trae)

Formato esperado del encabezado en CHANGELOG.md:
    ## [1.2.0] - 2026-12-03 — Panel de mitigacion
El subtitulo (despues de la raya) es opcional.
"""
import re
import sys

REPO = "https://github.com/lucasvicente-com-ar/analisis-eventos-windows"


def main():
    if len(sys.argv) < 2 or not re.fullmatch(r"\d+\.\d+\.\d+", sys.argv[1]):
        sys.exit("Uso: notas_version.py X.Y.Z [--titulo]")
    version = sys.argv[1]
    texto = open("CHANGELOG.md", encoding="utf-8").read()
    patron = re.compile(r"^## \[" + re.escape(version) + r"\][^\n]*$", re.M)
    m = patron.search(texto)
    if not m:
        sys.exit(f"CHANGELOG.md no tiene una seccion para la version {version}")
    encabezado = m.group(0)
    subtitulo = ""
    partes = re.split(r"\s+[—–]\s+", encabezado, maxsplit=1)
    if len(partes) == 2:
        subtitulo = partes[1].strip()
    if "--titulo" in sys.argv:
        print(f"v{version}" + (f" — {subtitulo}" if subtitulo else ""))
        return
    resto = texto[m.end():]
    siguiente = re.search(r"^## \[", resto, re.M)
    cuerpo = (resto[: siguiente.start()] if siguiente else resto).strip()
    print(cuerpo)
    print(f"\n**Historial completo:** [CHANGELOG.md]({REPO}/blob/main/CHANGELOG.md)")


if __name__ == "__main__":
    main()
