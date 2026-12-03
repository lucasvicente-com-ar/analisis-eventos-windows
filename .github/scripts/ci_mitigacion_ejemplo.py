#!/usr/bin/env python3
"""
Arma un script de mitigacion de ejemplo con los 15 tipos de accion, igual que lo haria el panel,
para que la verificacion automatica compruebe su sintaxis con el parser real de PowerShell.
Incluye parametros con comillas para comprobar que el escapado funciona.

    python3 .github/scripts/ci_mitigacion_ejemplo.py /tmp/mitigacion_CI-SRV.ps1
"""
import re
import sys

ACCIONES = [
    ("BloquearIP", {"IP": "198.51.100.23"}),
    ("DeshabilitarUsuario", {"Usuario": "soporte1"}),
    ("QuitarDeGrupo", {"Miembro": "S-1-5-21-1-2-3-1010", "Grupo": "Administradores", "GrupoSid": "S-1-5-32-544", "Global": ""}),
    ("DeshabilitarTarea", {"Tarea": "\\Actualizador"}),
    ("DeshabilitarServicio", {"Servicio": "PSEXESVC"}),
    ("QuitarInicioAutomatico", {"Clave": "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Nombre": "upd"}),
    ("CuarentenaArchivo", {"Ruta": "C:\\Users\\Public\\upd.exe"}),
    ("QuitarDebuggerIFEO", {"Exe": "sethc.exe"}),
    ("RepararArchivoSistema", {"Exe": "utilman.exe"}),
    ("RestaurarWinlogon", {"Valor": "Shell"}),
    ("QuitarAutologon", {}),
    ("DesactivarWDigest", {}),
    ("QuitarExclusionDefender", {"Tipo": "Path", "Valor": "C:\\Users\\Public"}),
    ("ActivarDefender", {}),
    ("DeshabilitarReglaFirewall", {"Regla": "Regla de prueba"}),
]


def psq(s):
    # Igual que psq() en panel_plantilla.html
    s = re.sub(r"[\x00-\x1f\x7f]", " ", str(s))
    s = re.sub(r"['\u2018\u2019\u201a\u201b]", "''", s)
    return "'" + s + "'"


def main():
    salida = sys.argv[1]
    base = open("scripts/_partes/mitigacion_base.ps1", encoding="utf-8").read()
    version = open("VERSION", encoding="utf-8").read().strip()
    base = (base.replace("{{VERSION}}", version).replace("{{SERVIDOR}}", "CI-SRV").replace("{{ORIGEN}}", "eventos_CI-SRV.zip")
            .replace("{{BASE}}", "C:\\SecHarden").replace("{{FECHA}}", "2026-01-01 00:00")
            .replace("{{TOTAL}}", str(len(ACCIONES))).replace("{{ARCHIVO}}", "mitigacion_CI-SRV.ps1"))
    lineas = []
    for i, (tipo, p) in enumerate(ACCIONES, 1):
        hashtable = "@{ " + "; ".join(f"{k} = {psq(v)}" for k, v in p.items()) + " }"
        titulo = f"Prueba {tipo} con 'comillas' y ‘curvas’"
        lineas.append(f"Accion -N {i} -Tipo {psq(tipo)} -Titulo {psq(titulo)} -Hallazgo {psq('[ALTA] Hallazgo de prueba')} -P {hashtable}")
    base = base.replace("# {{ACCIONES}}", "\n".join(lineas))
    if "{{" in base:
        sys.exit("Quedaron marcadores sin reemplazar en la plantilla")
    with open(salida, "w", encoding="utf-8-sig", newline="\r\n") as f:
        f.write(base)
    print(f"Script de ejemplo con {len(ACCIONES)} acciones: {salida}")


if __name__ == "__main__":
    main()
