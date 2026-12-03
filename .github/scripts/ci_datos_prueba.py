#!/usr/bin/env python3
"""
Genera una carpeta con el formato del recolector y un ataque simulado, para probar el analizador.
Usa IPs de documentacion (RFC 5737) y nombres ficticios: no contiene datos reales.

    python3 .github/scripts/ci_datos_prueba.py /tmp/eventos_CI-SRV_20260101_0000
"""
import csv
import os
import sys

COLS = ["TimeCreated", "LogName", "Id", "Nivel", "Origen", "Equipo", "Datos", "Message"]


def ev(t, log, i, datos, msg="mensaje", nivel="Information", origen="Microsoft-Windows-Security-Auditing"):
    return [t, log, i, nivel, origen, "CI-SRV", " ; ".join(f"{k}={v}" for k, v in datos.items()), msg]


def escribir(ruta, filas, cols=COLS):
    with open(ruta, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, quoting=csv.QUOTE_ALL)
        w.writerow(cols)
        w.writerows(filas)


def main():
    d = sys.argv[1]
    e = os.path.join(d, "estado")
    os.makedirs(e, exist_ok=True)
    ip = "198.51.100.23"
    escribir(f"{d}/seg_logons_fallidos.csv",
             [ev(f"2026-01-01 02:{m:02d}:00", "Security", 4625, {"TargetUserName": u, "IpAddress": ip, "LogonType": "3"})
              for m, u in enumerate(["administrador", "admin", "backup"] * 15)])
    escribir(f"{d}/seg_logons_remotos.csv",
             [ev("2026-01-01 03:05:00", "Security", 4624, {"TargetUserName": "administrador", "TargetDomainName": "CI-SRV", "IpAddress": ip, "LogonType": "10"})])
    escribir(f"{d}/seg_cuentas_y_grupos.csv", [
        ev("2026-01-01 03:10:00", "Security", 4720, {"TargetUserName": "soporte1", "SubjectUserName": "administrador"}),
        ev("2026-01-01 03:11:00", "Security", 4732, {"TargetUserName": "Administradores", "TargetSid": "S-1-5-32-544",
                                                   "MemberName": "-", "MemberSid": "S-1-5-21-1-2-3-1010", "SubjectUserName": "administrador"}),
    ])
    escribir(f"{d}/seg_cambios_criticos.csv", [
        ev("2026-01-01 03:30:00", "Security", 1102, {"SubjectUserName": "soporte1"}),
        ev("2026-01-01 03:15:00", "Security", 4698, {"TaskName": "\\Actualizador", "SubjectUserName": "soporte1",
                                                   "TaskContent": "<Exec><Command>powershell.exe</Command><Arguments>-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA</Arguments></Exec>"}),
    ])
    escribir(f"{d}/sis_servicios_reinicios.csv", [
        ev("2026-01-01 03:13:00", "System", 7045, {"ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe", "AccountName": "LocalSystem"},
           origen="Service Control Manager")])
    escribir(f"{d}/sis_errores_advertencias.csv", [ev("2026-01-01 01:00:00", "System", 10016, {}, "DCOM", "Advertencia", "Microsoft-Windows-DistributedCOM")])
    escribir(f"{d}/defender.csv", [
        ev("2026-01-01 03:14:00", "Microsoft-Windows-Windows Defender/Operational", 5001, {}, "Real-time Protection was disabled."),
        ev("2026-01-01 03:14:30", "Microsoft-Windows-Windows Defender/Operational", 5007, {},
           "Configuration has changed. New value: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\Public = 0x0"),
    ])
    with open(f"{e}/info_sistema.txt", "w", encoding="utf-8-sig") as f:
        f.write("Servidor:      CI-SRV\nSO:            Microsoft Windows Server 2016 Standard  10.0.14393\n"
                "Script:        WS2016 (equipo detectado como WS2016)\n")
    escribir(f"{e}/configuracion_seguridad.csv",
             [["RDP_Deshabilitado_fDenyTSConnections", "0"], ["RDP_NLA_UserAuthentication", "0"],
              ["WDigest_UseLogonCredential", "1"], ["IFEO_Debugger_sethc.exe", "C:\\Windows\\System32\\cmd.exe"],
              ["Winlogon_Shell", "explorer.exe"]], cols=["Clave", "Valor"])
    escribir(f"{e}/servicios.csv", [["upd", "upd", "Running", "Auto", "LocalSystem", "C:\\Users\\Public\\upd.exe"]],
             cols=["Name", "DisplayName", "State", "StartMode", "StartName", "PathName"])
    print(f"Datos de prueba en {d}")


if __name__ == "__main__":
    main()
