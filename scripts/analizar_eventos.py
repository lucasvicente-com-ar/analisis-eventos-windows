#!/usr/bin/env python3
"""
Analizador de la salida de recolectar_eventos.ps1

Uso:
    python3 analizar_eventos.py <eventos_SERVIDOR_fecha.zip | carpeta> [--out reporte.md]

Lee los CSV/TXT que genera el recolector, aplica reglas de deteccion y escribe
un informe Markdown con hallazgos clasificados en ALTA / MEDIA / INFO.

Las reglas son heuristicas: un hallazgo ALTA significa "revisar ya", no
"servidor comprometido". La IA (o la persona) debe verificar cada hallazgo
contra los CSV originales y el contexto del servidor.

Solo usa la biblioteca estandar de Python 3.8+.
"""
import argparse
import collections
import csv
import io
import ipaddress
import json
import os
import re
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
REPO = "https://github.com/lucasvicente-com-ar/analisis-eventos-windows"


def leer_version():
    try:
        return open(os.path.join(RAIZ, "VERSION"), encoding="utf-8").read().strip()
    except Exception:
        return "dev"


VERSION = leer_version()

# --------------------------------------------------------------------------
# Listas de referencia
# --------------------------------------------------------------------------
GRUPOS_PRIVILEGIADOS = [
    "administrators", "administradores", "domain admins", "admins. del dominio",
    "enterprise admins", "administradores de empresas", "schema admins",
    "administradores de esquema", "remote desktop users",
    "usuarios de escritorio remoto", "backup operators", "operadores de copia de seguridad",
    "account operators", "opers. de cuentas", "server operators", "operadores de servidores",
    "dnsadmins", "group policy creator owners", "propietarios del creador de directivas de grupo",
]

PALABRAS_SOSPECHOSAS = [
    r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}", r"frombase64string", r"\biex\b",
    r"invoke-expression", r"downloadstring", r"downloadfile", r"net\.webclient",
    r"invoke-webrequest", r"\biwr\b", r"start-bitstransfer", r"bitsadmin\s+/transfer",
    r"certutil.*-urlcache", r"certutil.*-decode", r"mimikatz", r"sekurlsa", r"lsadump",
    r"invoke-mimikatz", r"rubeus", r"kerberoast", r"procdump.*lsass", r"comsvcs\.dll.*minidump",
    r"add-mppreference", r"set-mppreference.*disable", r"disablerealtimemonitoring",
    r"vssadmin.*delete\s+shadows", r"wmic.*shadowcopy.*delete", r"wbadmin.*delete",
    r"bcdedit.*recoveryenabled.*no", r"bcdedit.*bootstatuspolicy", r"cipher\s+/w",
    r"wevtutil\s+(cl|clear-log)", r"clear-eventlog", r"netsh\s+advfirewall.*state\s+off",
    r"net\s+user\s+\S+\s+\S+\s+/add", r"net\s+localgroup\s+\S+.*\s+/add", r"nltest\s+/domain_trusts",
    r"adfind", r"bloodhound", r"sharphound", r"psexec", r"paexec", r"cobaltstrike",
    r"\bmshta\b", r"regsvr32.*/i:http", r"rundll32.*javascript", r"-windowstyle\s+hidden",
    r"-w\s+hidden", r"-nop\b.*-w", r"reflection\.assembly.*load", r"amsiutils", r"amsiinitfailed",
    r"\\appdata\\local\\temp\\.*\.(ps1|bat|vbs|js|hta|exe)", r"\bngrok\b", r"plink.*-r\s",
    r"\bchisel\b", r"rclone", r"mega(cmd|sync)",
]
RE_SOSPECHOSO = re.compile("|".join(PALABRAS_SOSPECHOSAS), re.I)

RUTAS_SOSPECHOSAS = re.compile(
    r"(\\temp\\|\\tmp\\|\\appdata\\|\\users\\public\\|\\perflogs\\|\\windows\\tasks\\|"
    r"\\recycle|\\programdata\\[^\\]+\.(exe|dll|bat|ps1|vbs)|^\\\\|\s\\\\[^\\]+\\|"
    r"%temp%|%appdata%|cmd(\.exe)?\s*/c|powershell|mshta|rundll32|regsvr32|wscript|cscript)",
    re.I,
)

HERRAMIENTAS_REMOTAS = [
    "anydesk", "teamviewer", "screenconnect", "connectwise", "atera", "splashtop", "rustdesk",
    "ngrok", "netsupport", "radmin", "vnc", "meshagent", "kaseya", "logmein", "ammyy",
    "supremo", "dameware", "bomgar", "beyondtrust", "action1", "simplehelp", "zoho assist",
    "remote utilities", "getscreen", "level.io", "tactical rmm",
]
HERRAMIENTAS_ATAQUE = [
    "mimikatz", "psexec", "paexec", "nmap", "advanced ip scanner", "angry ip", "netscan",
    "softperfect network scanner", "lazagne", "rclone", "winscp", "filezilla", "7-zip", "winrar",
    "process hacker", "processhacker", "gmer", "pchunter", "powertool", "defender control",
]
# 7-zip, winrar, winscp, filezilla son legitimas pero muy usadas para exfiltrar: se marcan como INFO.
HERRAMIENTAS_DUALES = {"7-zip", "winrar", "winscp", "filezilla"}

PUERTOS_RIESGOSOS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB",
    1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5800: "VNC-HTTP",
    5900: "VNC", 5985: "WinRM HTTP", 5986: "WinRM HTTPS", 6379: "Redis", 27017: "MongoDB",
}

COMPARTIDOS_DEFAULT = {"admin$", "ipc$", "print$", "netlogon", "sysvol"}

# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------
class Hallazgos:
    def __init__(self):
        self.items = []

    def add(self, sev, categoria, titulo, detalle="", evidencia=None, acciones=None, manual=None, hardening=None):
        self.items.append({
            "sev": sev, "cat": categoria, "titulo": titulo,
            "detalle": detalle, "evidencia": evidencia or [],
            "acciones": [a for a in (acciones or []) if a],
            "manual": manual or [],
            "hardening": [hardening] if isinstance(hardening, str) else (hardening or []),
        })


# --------------------------------------------------------------------------
# Acciones de mitigacion (las ejecuta mitigacion_base.ps1)
# Los parametros salen de los logs: se validan aca y otra vez en PowerShell.
# --------------------------------------------------------------------------
VALIDA = {
    "Usuario": r"^[\w .$@-]{1,104}$",
    "Grupo": r"^[\w .()$-]{1,256}$",
    "Miembro": r"^(S-1-[0-9-]+|CN=[^,]{1,128},.*|[\w .$@\\-]{1,256})$",
    "GrupoSid": r"^S-1-[0-9-]+$",
    "Tarea": r"^\\?[\w .(){}\\-]{1,255}$",
    "Servicio": r"^[\w.-]{1,256}$",
    "Regla": r"^[\w .()@,_-]{1,256}$",
    "Clave": r"^HK(LM|CU):\\Software\\(Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(Once)?$",
    "Exe": r"^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$",
    "Valor": r"^.{1,1024}$",
}
TIPOS = {
    # tipo: (reversible, nota de riesgo)
    "BloquearIP": (True, "Si la IP es de un usuario o proveedor legitimo, pierde el acceso."),
    "DeshabilitarUsuario": (True, "La persona no podra iniciar sesion hasta que se reactive la cuenta."),
    "QuitarDeGrupo": (True, "La cuenta pierde los permisos de ese grupo."),
    "DeshabilitarTarea": (True, "Si la tarea era legitima, deja de ejecutarse."),
    "DeshabilitarServicio": (True, "Si el servicio era legitimo, la aplicacion que lo usa deja de funcionar."),
    "CuarentenaArchivo": (True, "Termina los procesos que lo ejecutan y mueve el archivo a C:\\SecHarden\\Cuarentena."),
    "QuitarInicioAutomatico": (True, "El programa deja de iniciarse con Windows."),
    "QuitarDebuggerIFEO": (True, ""),
    "RepararArchivoSistema": (False, "Ejecuta sfc /scanfile; guarda una copia del archivo actual pero no lo restaura solo."),
    "RestaurarWinlogon": (True, "Toma efecto en el proximo inicio de sesion."),
    "QuitarAutologon": (True, "La contrasena guardada se borra y no se respalda (estaba en texto claro)."),
    "DesactivarWDigest": (True, "Aplicaciones muy viejas que usan autenticacion Digest pueden fallar."),
    "QuitarExclusionDefender": (True, "Si la exclusion era necesaria para una aplicacion, Defender puede ralentizarla o bloquearla."),
    "ActivarDefender": (True, "Si hay otro antivirus principal, puede haber conflictos."),
    "DeshabilitarReglaFirewall": (True, "Si la regla era necesaria, se corta ese trafico."),
}


def A(tipo, titulo, **params):
    """Crea una accion si todos los parametros son validos; si no, devuelve None."""
    params = {k: ("" if v is None else str(v).strip()) for k, v in params.items()}
    for k, v in params.items():
        patron = VALIDA.get(k)
        if patron and v and not re.match(patron, v, re.U):
            return None
        if k in ("IP",) and not v:
            return None
    if "IP" in params:
        try:
            ipaddress.ip_address(params["IP"])
        except Exception:
            return None
    rev, riesgo = TIPOS[tipo]
    return {"tipo": tipo, "titulo": titulo, "params": params, "reversible": rev, "riesgo": riesgo}


def exe_de_comando(cmd):
    """Extrae la ruta del ejecutable de una linea de comandos o ImagePath."""
    cmd = (cmd or "").strip()
    m = re.match(r'^"([^"]+)"', cmd)
    if m:
        return m.group(1)
    m = re.match(r"^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|hta|scr|com))\b", cmd, re.I)
    return m.group(1) if m else ""


def accion_cuarentena(ruta, titulo=None):
    r = exe_de_comando(ruta) or ruta
    r = re.sub(r"^\\\?\?\\", "", r)
    if not re.match(r"^([A-Za-z]:\\|%[A-Za-z]+%)", r):
        return None
    if re.search(r"\\windows\\(system32|syswow64)\\", r, re.I) and not re.search(r"\\tasks\\", r, re.I):
        return None
    return A("CuarentenaArchivo", titulo or f"Poner en cuarentena {r}", Ruta=r)


def leer_csv(base, nombre):
    """Devuelve lista de dicts o None si el archivo no existe. [] si SIN_EVENTOS."""
    ruta = os.path.join(base, nombre)
    if not os.path.exists(ruta):
        return None
    with open(ruta, encoding="utf-8-sig", errors="replace", newline="") as f:
        txt = f.read()
    if txt.strip().startswith("SIN_EVENTOS") or not txt.strip():
        return []
    return list(csv.DictReader(io.StringIO(txt)))


def leer_txt(base, nombre):
    ruta = os.path.join(base, nombre)
    if not os.path.exists(ruta):
        return None
    raw = open(ruta, "rb").read()
    for enc in ("utf-8-sig", "utf-16", "cp850", "latin-1"):
        try:
            t = raw.decode(enc)
            if "\x00" not in t:
                return t
        except Exception:
            continue
    return raw.decode("latin-1", errors="replace")


def datos(row):
    """Parsea la columna Datos 'k=v ; k=v' (formato PS2) o JSON (version anterior)."""
    d = row.get("Datos") or ""
    out = {}
    if d.startswith("{"):
        try:
            import json
            return {k: ("" if v is None else str(v)) for k, v in json.loads(d).items()}
        except Exception:
            pass
    for parte in d.split(" ; "):
        k, sep, v = parte.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def ip_limpia(ip):
    ip = (ip or "").strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip


def es_publica(ip):
    try:
        a = ipaddress.ip_address(ip_limpia(ip))
        return a.is_global
    except Exception:
        return False


def fecha(row):
    t = (row.get("TimeCreated") or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(t, fmt)
        except Exception:
            continue
    return None


def corto(s, n=220):
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def grupo_privilegiado(nombre):
    n = (nombre or "").lower()
    return any(g == n or n.endswith("\\" + g) for g in GRUPOS_PRIVILEGIADOS)


# --------------------------------------------------------------------------
# Reglas sobre eventos
# --------------------------------------------------------------------------
def regla_cobertura(base, H, info):
    faltan = []
    vacios = []
    for f in ["seg_logons_remotos.csv", "seg_logons_fallidos.csv", "seg_cuentas_y_grupos.csv",
              "seg_cambios_criticos.csv", "sis_errores_advertencias.csv", "sis_servicios_reinicios.csv"]:
        r = leer_csv(base, f)
        if r is None:
            faltan.append(f)
        elif r == []:
            vacios.append(f)
    info["archivos_faltantes"] = faltan
    info["archivos_vacios"] = vacios
    if "seg_logons_remotos.csv" in vacios and "seg_logons_fallidos.csv" in vacios:
        H.add("MEDIA", "Cobertura", "No hay eventos de inicio de sesion en el registro de Seguridad",
              "Puede que la auditoria de inicio de sesion este desactivada, que el registro sea muy chico "
              "y se haya sobrescrito, o que el servidor no reciba conexiones. Revisar politica_auditoria.txt "
              "y tamano_logs.csv.")


CUENTAS_SISTEMA = {"system", "sistema", "local service", "network service", "servicio local", "servicio de red", "-", "", "?"}


def regla_borrado_logs(base, H):
    ev, quienes = [], set()
    for f in ("seg_cambios_criticos.csv", "sis_servicios_reinicios.csv"):
        for r in leer_csv(base, f) or []:
            if r["Id"] in ("1102", "104"):
                d = datos(r)
                quien = d.get("SubjectUserName") or ""
                if quien.lower() not in CUENTAS_SISTEMA:
                    quienes.add(quien)
                ev.append(f"{r['TimeCreated']} Id {r['Id']} {r['LogName']} usuario={quien or '?'} {corto(r.get('Message'), 120)}")
    if ev:
        H.add("ALTA", "Antiforense", f"Se borraron registros de eventos ({len(ev)} {'vez' if len(ev) == 1 else 'veces'})",
              "Borrar logs es una tecnica tipica para ocultar actividad. Confirmar si fue mantenimiento planificado.",
              ev[:20],
              acciones=[A("DeshabilitarUsuario", f"Deshabilitar la cuenta {q}, que borro los registros", Usuario=q) for q in sorted(quienes)],
              manual=["Preguntar a quien administra el servidor si el borrado fue planificado. Si no lo fue, tratar el servidor como comprometido.",
                      "Antes de tocar nada, preservar evidencia: snapshot de la VM o copia de C:\\Windows\\System32\\winevt\\Logs."],
              hardening="tamano_logs")


def regla_politica_auditoria(base, H):
    ev = [r for r in leer_csv(base, "seg_cambios_criticos.csv") or [] if r["Id"] == "4719"]
    if ev:
        H.add("ALTA", "Antiforense", f"Cambios en la politica de auditoria ({len(ev)})",
              "Alguien modifico que se audita. Puede ser legitimo (GPO) o para cegar el registro.",
              [f"{r['TimeCreated']} {corto(r.get('Message'), 160)}" for r in ev[:15]],
              hardening="auditoria")


def regla_fuerza_bruta(base, H, info):
    rows = leer_csv(base, "seg_logons_fallidos.csv") or []
    por_ip = collections.Counter()
    usuarios_por_ip = collections.defaultdict(set)
    por_usuario = collections.Counter()
    for r in rows:
        d = datos(r)
        ip = ip_limpia(d.get("IpAddress", "-")) or "-"
        u = d.get("TargetUserName", "?")
        por_ip[ip] += 1
        usuarios_por_ip[ip].add(u.lower())
        por_usuario[u] += 1
    info["fallidos_total"] = len(rows)
    info["fallidos_top_ip"] = por_ip.most_common(15)
    info["fallidos_top_usuario"] = por_usuario.most_common(15)

    ev_pub, ev_int, ips_pub = [], [], []
    for ip, n in por_ip.most_common():
        if ip in ("-", "", "127.0.0.1", "::1"):
            continue
        nu = len(usuarios_por_ip[ip])
        linea = f"{ip}: {n} intentos fallidos contra {nu} usuario(s) distintos"
        if es_publica(ip) and n >= 10:
            ev_pub.append(linea)
            ips_pub.append(ip)
        elif n >= 50 or nu >= 10:
            ev_int.append(linea)
    if ev_pub:
        H.add("ALTA", "Fuerza bruta", "Intentos de inicio de sesion fallidos desde IPs de Internet",
              "El servidor esta expuesto a Internet y recibe intentos de adivinar contrasenas. "
              "Si es RDP/SMB expuesto directo, es el vector de entrada mas comun del ransomware.",
              ev_pub[:25],
              acciones=[A("BloquearIP", f"Bloquear la IP {ip} en el firewall del servidor", IP=ip) for ip in ips_pub[:25]],
              manual=["Bloquear IPs una por una es un parche: los atacantes cambian de IP. La solucion es que RDP/SMB no esten publicados a Internet (VPN o RD Gateway con MFA)."],
              hardening=["perimetro", "firewall", "contrasenas"])
    if ev_int:
        H.add("MEDIA", "Fuerza bruta", "Muchos fallos desde IPs internas (posible equipo infectado o password spraying)",
              "Muchos usuarios distintos desde una misma IP indica spraying. Un solo usuario con muchos fallos "
              "suele ser una credencial vieja guardada en un servicio o tarea.", ev_int[:25],
              manual=["Revisar el equipo de origen de cada IP: si es un servidor o PC de la red, puede estar infectado.",
                      "Si es un solo usuario, buscar servicios, tareas o unidades de red con una contrasena vieja guardada."])
    info["_ips_con_fallos"] = {ip for ip, n in por_ip.items() if n >= 10}

    # Usuarios bloqueados
    bloq = [r for r in leer_csv(base, "seg_cuentas_y_grupos.csv") or [] if r["Id"] == "4740"]
    if bloq:
        c = collections.Counter(datos(r).get("TargetUserName", "?") for r in bloq)
        H.add("MEDIA", "Fuerza bruta", f"Cuentas bloqueadas por intentos fallidos ({len(bloq)} eventos)",
              "", [f"{u}: {n} bloqueos" for u, n in c.most_common(15)],
              hardening="contrasenas")


def regla_logons_remotos(base, H, info):
    rows = leer_csv(base, "seg_logons_remotos.csv") or []
    rdp_pub, rdp_all, red_pub = collections.Counter(), collections.Counter(), collections.Counter()
    noche = []
    exito_tras_fallos = collections.Counter()
    for r in rows:
        d = datos(r)
        ip = ip_limpia(d.get("IpAddress", ""))
        u = f"{d.get('TargetDomainName', '')}\\{d.get('TargetUserName', '?')}"
        lt = d.get("LogonType", "")
        if u.endswith("$") or d.get("TargetUserName", "").upper() == "ANONYMOUS LOGON":
            continue
        if lt == "10":
            rdp_all[(u, ip)] += 1
            if es_publica(ip):
                rdp_pub[(u, ip)] += 1
            t = fecha(r)
            if t and (t.hour < 6 or t.hour >= 23):
                noche.append(f"{r['TimeCreated']} {u} desde {ip}")
        elif es_publica(ip):
            red_pub[(u, ip, lt)] += 1
        if ip in info.get("_ips_con_fallos", set()):
            exito_tras_fallos[(u, ip, lt)] += 1

    info["rdp_sesiones"] = rdp_all.most_common(30)
    if rdp_pub:
        H.add("ALTA", "Acceso remoto", "Inicios de sesion por RDP exitosos desde IPs de Internet",
              "Confirmar que cada usuario/IP es esperado (teletrabajo, proveedor). RDP abierto a Internet "
              "es muy riesgoso aunque estas conexiones sean legitimas.",
              [f"{u} desde {ip}: {n} veces" for (u, ip), n in rdp_pub.most_common(25)],
              acciones=[A("BloquearIP", f"Bloquear la IP {ip} (entro por RDP como {u})", IP=ip) for (u, ip) in list(dict.fromkeys(k for k, _ in rdp_pub.most_common(25)))],
              manual=["Confirmar con cada usuario si se conecto desde esa IP. Si no lo reconoce: deshabilitar la cuenta y cambiar su contrasena desde un equipo limpio."],
              hardening=["perimetro", "rdp"])
    if red_pub:
        H.add("ALTA", "Acceso remoto", "Inicios de sesion de red (SMB/WinRM/IIS) exitosos desde IPs de Internet",
              "LogonType 3 = red, 8 = texto plano (IIS basic auth, FTP). Desde Internet suele indicar "
              "exposicion indebida.",
              [f"{u} desde {ip} (tipo {lt}): {n}" for (u, ip, lt), n in red_pub.most_common(25)],
              acciones=[A("BloquearIP", f"Bloquear la IP {ip}", IP=ip) for ip in list(dict.fromkeys(ip for (u, ip, lt) in red_pub))[:25]],
              hardening=["perimetro", "firewall"])
    if exito_tras_fallos:
        H.add("ALTA", "Fuerza bruta", "Inicios de sesion EXITOSOS desde IPs que tambien tuvieron muchos fallos",
              "Patron clasico de contrasena adivinada. Verificar el orden temporal en los CSV: si los "
              "fallos van antes del exito, tratar la cuenta como comprometida.",
              [f"{u} desde {ip} (tipo {lt}): {n} exitos" for (u, ip, lt), n in exito_tras_fallos.most_common(20)],
              acciones=[A("BloquearIP", f"Bloquear la IP {ip}", IP=ip) for ip in list(dict.fromkeys(ip for (u, ip, lt) in exito_tras_fallos)) if es_publica(ip)][:20] +
                       [A("DeshabilitarUsuario", f"Deshabilitar la cuenta {u.split(chr(92))[-1]} (posible contrasena adivinada)", Usuario=u.split(chr(92))[-1])
                        for u in list(dict.fromkeys(u for (u, ip, lt) in exito_tras_fallos))[:20]],
              manual=["Cambiar la contrasena de cada cuenta afectada desde un equipo limpio (si es de dominio, en Active Directory).",
                      "Revisar que hizo esa cuenta despues de entrar: cuentas nuevas, servicios, tareas, programas (ver el resto del informe)."])
    if noche:
        H.add("MEDIA", "Acceso remoto", f"Sesiones RDP fuera de horario (23 a 06 h): {len(noche)}",
              "Confirmar si hay guardias o tareas nocturnas.", noche[:20])

    # RDP 1149 (autenticacion de red RDP)
    pub = collections.Counter()
    for r in leer_csv(base, "rdp_autenticaciones.csv") or []:
        m = re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})", r.get("Message", "") + " " + r.get("Datos", ""))
        d = datos(r)
        usr = d.get("Param1", "?")
        for ip in m:
            if es_publica(ip):
                pub[(usr, ip)] += 1
    if pub:
        H.add("ALTA", "Acceso remoto", "Autenticaciones RDP (evento 1149) desde IPs de Internet",
              "", [f"{u} desde {ip}: {n}" for (u, ip), n in pub.most_common(20)],
              acciones=[A("BloquearIP", f"Bloquear la IP {ip}", IP=ip) for ip in list(dict.fromkeys(ip for (u, ip) in pub))[:20]],
              hardening=["perimetro", "rdp"])

    # Conexiones entrantes RDP (131) desde Internet aunque no autentiquen = escaneo
    c131 = collections.Counter()
    for r in leer_csv(base, "rdp_conexiones_entrantes.csv") or []:
        if r["Id"] != "131":
            continue
        d = datos(r)
        ip = ip_limpia((d.get("ClientIP") or "").rsplit(":", 1)[0].strip("[]"))
        if es_publica(ip):
            c131[ip] += 1
    if c131:
        H.add("ALTA" if sum(c131.values()) > 50 else "MEDIA", "Exposicion",
              f"El puerto RDP recibe conexiones desde Internet ({sum(c131.values())} conexiones, {len(c131)} IPs)",
              "RDP esta publicado a Internet. Recomendado: cerrarlo y usar VPN o RD Gateway con MFA.",
              [f"{ip}: {n}" for ip, n in c131.most_common(15)],
              acciones=[A("BloquearIP", f"Bloquear la IP {ip} ({n} conexiones)", IP=ip) for ip, n in c131.most_common(10)],
              manual=["Cerrar el puerto RDP en el firewall perimetral / router. Bloquear IPs sueltas no alcanza."],
              hardening=["perimetro", "rdp"])


def regla_cuentas(base, H):
    rows = leer_csv(base, "seg_cuentas_y_grupos.csv") or []
    alta, media = [], []
    acc_alta, acc_media = [], []
    for r in rows:
        d = datos(r)
        i = r["Id"]
        actor = d.get("SubjectUserName", "?")
        objetivo = d.get("TargetUserName", "?")
        miembro = d.get("MemberName") or d.get("MemberSid") or "?"
        t = r["TimeCreated"]
        if i == "4720":
            alta.append(f"{t} cuenta CREADA: {objetivo} (por {actor})")
            acc_alta.append(A("DeshabilitarUsuario", f"Deshabilitar la cuenta creada {objetivo}", Usuario=objetivo))
        elif i == "4726":
            media.append(f"{t} cuenta ELIMINADA: {objetivo} (por {actor})")
        elif i in ("4728", "4732", "4756"):
            linea = f"{t} {miembro} AGREGADO al grupo {objetivo} (por {actor})"
            priv = grupo_privilegiado(objetivo)
            (alta if priv else media).append(linea)
            mid = d.get("MemberSid") if (d.get("MemberSid") or "").startswith("S-1-") else d.get("MemberName")
            if mid and mid != "-":
                (acc_alta if priv else acc_media).append(
                    A("QuitarDeGrupo", f"Quitar {miembro} del grupo {objetivo}", Miembro=mid, Grupo=objetivo,
                      GrupoSid=d.get("TargetSid") if (d.get("TargetSid") or "").startswith("S-1-") else "",
                      Global="1" if i in ("4728", "4756") else ""))
        elif i in ("4729", "4733", "4757"):
            media.append(f"{t} {miembro} quitado del grupo {objetivo} (por {actor})")
        elif i == "4724":
            if actor.lower() != objetivo.lower():
                media.append(f"{t} contrasena de {objetivo} RESETEADA por {actor}")
        elif i == "4722":
            media.append(f"{t} cuenta HABILITADA: {objetivo} (por {actor})")
            acc_media.append(A("DeshabilitarUsuario", f"Volver a deshabilitar la cuenta {objetivo}", Usuario=objetivo))
        elif i == "4781":
            media.append(f"{t} cuenta RENOMBRADA: {d.get('OldTargetUserName', '?')} -> {d.get('NewTargetUserName', '?')} (por {actor})")
        elif i == "4794":
            alta.append(f"{t} intento de cambiar la contrasena DSRM (por {actor})")
    if alta:
        H.add("ALTA", "Cuentas", "Cuentas creadas o agregadas a grupos privilegiados",
              "Crear un usuario o meterlo en Administradores / Escritorio remoto es como los atacantes "
              "aseguran su permanencia. Validar cada linea con el responsable.", alta[:40],
              acciones=acc_alta[:40],
              manual=["Si una cuenta no es reconocida: deshabilitarla, revisar desde que IP entro (seg_logons_remotos.csv) y que hizo despues.",
                      "En un controlador de dominio, estos cambios se revierten mejor desde Usuarios y equipos de Active Directory."])
    if media:
        H.add("MEDIA", "Cuentas", "Otros cambios en cuentas y grupos", "", media[:40], acciones=acc_media[:40])


def es_ruta_sospechosa(s):
    return bool(s) and bool(RUTAS_SOSPECHOSAS.search(s) or RE_SOSPECHOSO.search(s))


def regla_servicios_tareas(base, H, info):
    nuevos, sosp, acc = [], [], []
    vistos = set()
    for f, ids in (("sis_servicios_reinicios.csv", ("7045",)), ("seg_cambios_criticos.csv", ("4697",))):
        for r in leer_csv(base, f) or []:
            if r["Id"] not in ids:
                continue
            d = datos(r)
            nombre = d.get("ServiceName", "?")
            ruta = d.get("ImagePath") or d.get("ServiceFileName", "")
            cuenta = d.get("AccountName") or d.get("ServiceAccount", "")
            linea = f"{r['TimeCreated']} {nombre} -> {ruta} ({cuenta})"
            if es_ruta_sospechosa(ruta) or re.search(r"psexe|paexe|remcom|csexec", nombre + ruta, re.I):
                sosp.append(linea)
                if nombre not in vistos:
                    vistos.add(nombre)
                    acc.append(A("DeshabilitarServicio", f"Detener y deshabilitar el servicio {nombre}", Servicio=nombre))
                    acc.append(accion_cuarentena(ruta, f"Poner en cuarentena el ejecutable del servicio {nombre}"))
            else:
                nuevos.append(linea)
    if sosp:
        H.add("ALTA", "Persistencia", "Servicios instalados con rutas o nombres sospechosos",
              "Servicios desde carpetas temporales, con cmd/powershell en la ruta, nombres aleatorios o "
              "PsExec son tipicos de movimiento lateral y malware.", sosp[:25],
              acciones=acc,
              manual=["PsExec (PSEXESVC) puede ser de un administrador legitimo: preguntar quien lo uso y desde que equipo (ver logons de red cercanos en el tiempo).",
                      "Buscar el SHA256 del ejecutable en virustotal.com (lo muestra el script de mitigacion en modo simulacion)."])
    if nuevos:
        H.add("INFO", "Persistencia", f"Servicios instalados en el periodo ({len(nuevos)})",
              "Confirmar que correspondan a software instalado a proposito.", nuevos[:30])

    tareas = []
    acc_t = []
    for r in leer_csv(base, "seg_cambios_criticos.csv") or []:
        if r["Id"] in ("4698", "4702"):
            d = datos(r)
            contenido = d.get("TaskContent", "")
            cmd = " ".join(re.findall(r"<(?:Command|Arguments)>(.*?)</(?:Command|Arguments)>", contenido, re.S))
            linea = f"{r['TimeCreated']} {'CREADA' if r['Id']=='4698' else 'MODIFICADA'} {d.get('TaskName','?')} por {d.get('SubjectUserName','?')}: {corto(cmd, 160)}"
            sosp_t = es_ruta_sospechosa(cmd)
            tareas.append((sosp_t, linea))
            if sosp_t:
                acc_t.append(A("DeshabilitarTarea", f"Deshabilitar la tarea {d.get('TaskName','?')}", Tarea=d.get("TaskName", "")))
                acc_t.append(accion_cuarentena(re.findall(r"<Command>(.*?)</Command>", contenido, re.S)[0] if "<Command>" in contenido else "",
                                               f"Poner en cuarentena el programa de la tarea {d.get('TaskName','?')}"))
    for r in leer_csv(base, "tareas_programadas.csv") or []:
        if r["Id"] == "106":
            d = datos(r)
            tareas.append((False, f"{r['TimeCreated']} REGISTRADA {d.get('TaskName','?')} por {d.get('UserContext','?')}"))
    s = [l for x, l in tareas if x]
    n = [l for x, l in tareas if not x]
    if s:
        H.add("ALTA", "Persistencia", "Tareas programadas creadas con comandos sospechosos", "", s[:20],
              acciones=acc_t[:30],
              manual=["Si la tarea ejecuta PowerShell con -enc, decodificar el base64 para ver que hace (la IA puede hacerlo a partir del CSV)."])
    if n:
        H.add("INFO", "Persistencia", f"Tareas programadas creadas/modificadas en el periodo ({len(n)})", "", n[:25])


def regla_defender(base, H):
    rows = (leer_csv(base, "defender.csv") or []) + (leer_csv(base, "antimalware_legacy.csv") or [])
    det, apag, excl, asr = [], [], [], []
    acc_excl, acc_det = [], []
    for r in rows:
        if r["Id"] in ("1121", "1122", "1125", "1126"):
            d = datos(r)
            asr.append(f"{r['TimeCreated']} Id {r['Id']} {'BLOQUEADO' if r['Id'] in ('1121','1125') else 'auditado'} "
                       f"{d.get('Path') or d.get('Destination') or ''} proceso={d.get('Process Name') or d.get('ProcessName') or '?'}")
            continue
        m = r.get("Message", "")
        i = r["Id"]
        if i in ("1006", "1015", "1116", "1117", "1118", "1119"):
            d = datos(r)
            amenaza = d.get("Threat Name") or d.get("ThreatName") or ""
            ruta = d.get("Path") or ""
            det.append(f"{r['TimeCreated']} Id {i} {amenaza} {ruta} {corto(m, 140) if not amenaza else ''}")
            if i in ("1008", "1118", "1119"):
                for rr in re.findall(r"file:_([A-Za-z]:\\[^;|]+)", ruta):
                    acc_det.append(accion_cuarentena(rr.strip(), f"Poner en cuarentena {rr.strip()} (Defender no pudo remediarlo)"))
        elif i in ("5001", "5010", "5012"):
            apag.append(f"{r['TimeCreated']} Id {i} {corto(m, 140)}")
        elif i == "5007" and re.search(r"exclusion", m, re.I):
            excl.append(f"{r['TimeCreated']} {corto(m, 260)}")
            for tipo_reg, val in re.findall(r"Exclusions\\(Paths|Extensions|Processes)\\(.+?)\s*=\s*0x", m, re.I):
                tipo = {"paths": "Path", "extensions": "Extension", "processes": "Process"}[tipo_reg.lower()]
                acc_excl.append(A("QuitarExclusionDefender", f"Quitar la exclusion de Defender: {val.strip()}", Tipo=tipo, Valor=val.strip()))
    if det:
        H.add("ALTA", "Malware", f"Detecciones de Defender ({len(det)})",
              "Ver si fueron remediadas (1117) o fallo la remediacion (1118/1119). Herramientas como "
              "Mimikatz, Cobalt Strike, PsExec o webshells son indicio fuerte de intrusion.", det[:30],
              acciones=acc_det[:20],
              manual=["Lanzar un analisis completo: Start-MpScan -ScanType FullScan (2016+) o MpCmdRun.exe -Scan -ScanType 2.",
                      "Si la amenaza es una herramienta de ataque (Mimikatz, Cobalt Strike, Rubeus...), cambiar las contrasenas de todas las cuentas que iniciaron sesion en este servidor."])
    if apag:
        H.add("ALTA", "Antiforense", "Defender fue desactivado (proteccion en tiempo real o antispyware)", "", apag[:20],
              acciones=[A("ActivarDefender", "Reactivar las protecciones de Defender")], hardening="defender")
    if excl:
        H.add("ALTA", "Antiforense", "Se agregaron o cambiaron exclusiones de Defender",
              "Los atacantes agregan exclusiones para que su herramienta no sea detectada.", excl[:20],
              acciones=list({(a["params"]["Tipo"], a["params"]["Valor"]): a for a in acc_excl if a}.values()),
              manual=["Revisar que hay en las carpetas excluidas: es el lugar donde un atacante guardaria sus herramientas."])
    if asr:
        H.add("MEDIA", "Malware", f"Reglas ASR / proteccion de red de Defender actuaron ({len(asr)})",
              "Defender bloqueo o audito un comportamiento tipico de malware (macros, scripts ofuscados, robo de "
              "credenciales de LSASS, conexiones a dominios maliciosos). Revisar el proceso de origen.", asr[:25],
              hardening="defender")


DOMINIOS_MS = re.compile(r"(microsoft\.com|windowsupdate\.com|windows\.com|msftconnecttest\.com|office\.com|office\.net|"
                         r"live\.com|msedge\.net|azureedge\.net|digicert\.com|akamaized\.net|gvt1\.com|google\.com|"
                         r"adobe\.com|mozilla\.(org|net)|dell\.com|lenovo\.com|hp\.com|intel\.com|nvidia\.com|vmware\.com)", re.I)
DOMINIOS_RAROS = re.compile(r"(ngrok|pastebin|transfer\.sh|duckdns|no-ip|ddns|hopto|serveo|trycloudflare|mega\.(nz|co\.nz)|"
                            r"anonfiles|file\.io|gofile|temp\.sh|raw\.githubusercontent|discord(app)?\.com/api/webhooks|"
                            r"api\.telegram\.org|\.onion|\.top$|\.xyz$|\.tk$)", re.I)


def regla_eventos_extra(base, H):
    # BITS: descargas en segundo plano (usado por malware para bajar herramientas)
    urls = collections.Counter()
    for r in leer_csv(base, "bits_descargas.csv") or []:
        for u in re.findall(r"https?://[^\s;\"'<>]+", (r.get("Datos") or "") + " " + (r.get("Message") or "")):
            host = re.sub(r"^https?://", "", u).split("/")[0].split(":")[0]
            if not DOMINIOS_MS.search(host):
                urls[u[:160]] += 1
    if urls:
        H.add("MEDIA", "Ejecucion", f"Descargas BITS desde dominios que no son de Microsoft ({len(urls)})",
              "Muchos actualizadores legitimos usan BITS (Chrome, Adobe, antivirus), pero tambien el malware. "
              "Revisar dominios desconocidos.", [f"{u} ({n})" for u, n in urls.most_common(20)],
              manual=["Ver los trabajos BITS actuales: bitsadmin /list /allusers /verbose. Cancelar uno sospechoso: bitsadmin /cancel <GUID>."])

    # Cambios de reglas de firewall
    fw = leer_csv(base, "firewall_cambios.csv") or []
    malas, agregadas, perfil, acc_fw = [], collections.Counter(), [], []
    for r in fw:
        d = datos(r)
        app = d.get("ApplicationPath", "")
        mod = d.get("ModifyingApplication", "")
        if r["Id"] in ("2004", "2097", "2005", "2099"):
            agregadas[f"{d.get('RuleName', '?')} (por {os.path.basename(mod.replace(chr(92), '/')) or '?'})"] += 1
            if es_ruta_sospechosa(app) or es_ruta_sospechosa(mod):
                malas.append(f"{r['TimeCreated']} regla «{d.get('RuleName','?')}» app={app} modificada por {mod}")
                acc_fw.append(A("DeshabilitarReglaFirewall", f"Deshabilitar la regla de firewall {d.get('RuleName','?')}", Regla=d.get("RuleName", "")))
        elif r["Id"] in ("2003",):
            m = r.get("Message", "")
            if re.search(r"(Enable Windows (Defender )?Firewall|Habilitar Firewall).*?(No|False)", m, re.I | re.S):
                perfil.append(f"{r['TimeCreated']} {corto(m, 200)}")
    if malas:
        H.add("ALTA", "Exposicion", "Reglas de firewall creadas por programas o para programas en rutas sospechosas", "", malas[:15],
              acciones=list({a["params"]["Regla"]: a for a in acc_fw if a}.values())[:15])
    if perfil:
        H.add("ALTA", "Exposicion", "Se desactivo un perfil del firewall durante el periodo", "", perfil[:10],
              manual=["Verificar el estado actual: netsh advfirewall show allprofiles state. Reactivar: netsh advfirewall set allprofiles state on (cuidado: puede cortar conexiones si no hay reglas de entrada)."],
              hardening="firewall")
    if agregadas:
        H.add("INFO", "Exposicion", f"Reglas de firewall agregadas/modificadas ({sum(agregadas.values())})",
              "Normal al instalar software. Revisar las que no correspondan a nada conocido.",
              [f"{k}: {n}" for k, n in agregadas.most_common(20)])

    # WMI persistente
    wmi = leer_csv(base, "wmi_persistencia.csv") or []
    if wmi:
        graves = [r for r in wmi if re.search(r"(CommandLineEventConsumer|ActiveScriptEventConsumer)", (r.get("Message") or "") + (r.get("Datos") or ""), re.I)]
        H.add("ALTA" if graves else "MEDIA", "Persistencia", f"Suscripciones WMI permanentes ({len(wmi)})",
              "Tecnica de persistencia sin archivos. Algunos productos legitimos (SCCM, antivirus) las usan; "
              "las de tipo CommandLine o ActiveScript son las mas sospechosas.",
              [f"{r['TimeCreated']} {corto(r.get('Message') or r.get('Datos'), 260)}" for r in (graves or wmi)[:15]],
              manual=["Listar las suscripciones: Get-WmiObject -Namespace root\\subscription -Class __FilterToConsumerBinding",
                      "Ver los consumidores: Get-WmiObject -Namespace root\\subscription -Class CommandLineEventConsumer (y ActiveScriptEventConsumer)",
                      "Para quitar una maliciosa, borrar el binding, el filtro y el consumidor con | Remove-WmiObject. No se automatiza: hay productos legitimos (SCCM, antivirus) que las usan."])

    # AppLocker
    al = leer_csv(base, "applocker.csv") or []
    if al:
        c = collections.Counter()
        sosp = set()
        for r in al:
            d = datos(r)
            ruta = d.get("FilePath") or d.get("FullFilePath") or corto(r.get("Message"), 120)
            tipo = "bloqueado" if r["Id"] in ("8004", "8007") else "se hubiera bloqueado"
            c[(tipo, ruta)] += 1
            if es_ruta_sospechosa(ruta):
                sosp.add(f"{tipo}: {ruta}")
        H.add("MEDIA" if sosp else "INFO", "Ejecucion", f"AppLocker registro ejecuciones fuera de la lista permitida ({len(al)})",
              "En modo auditoria (8003/8006) muestra que se ejecutaria si se activa el bloqueo. Lo que corre desde "
              "carpetas de usuario o temporales es lo mas sospechoso.",
              sorted(sosp)[:15] + [f"{t}: {p} ({n})" for (t, p), n in c.most_common(15)])

    smb1 = leer_csv(base, "smb1_auditoria.csv") or []
    if smb1:
        clientes = collections.Counter(datos(r).get("ClientName") or corto(r.get("Message"), 80) for r in smb1)
        H.add("MEDIA", "Exposicion", f"Hay clientes que todavia usan SMB1 ({len(smb1)} intentos)",
              "Antes de deshabilitar SMB1 hay que migrar estos equipos.", [f"{k}: {n}" for k, n in clientes.most_common(15)],
              hardening="smb1")

    laps = leer_csv(base, "laps.csv") or []
    if laps:
        H.add("INFO", "Cuentas", f"Errores/advertencias de LAPS ({len(laps)})",
              "La contrasena del administrador local puede no estar rotando.",
              [f"{r['TimeCreated']} {r['Id']} {corto(r.get('Message'), 140)}" for r in laps[:8]])


def regla_comandos(base, H):
    sosp = []
    fuentes = [("powershell_operational.csv", None), ("powershell_clasico.csv", None), ("powershell7.csv", None),
               ("powershell_sospechoso.csv", None), ("seg_creacion_procesos.csv", "4688"),
               ("sysmon.csv", "1")]
    for f, solo_id in fuentes:
        for r in leer_csv(base, f) or []:
            if solo_id and r["Id"] != solo_id:
                continue
            d = datos(r)
            texto = " ".join([d.get("CommandLine", ""), d.get("ScriptBlockText", ""),
                              d.get("NewProcessName", ""), d.get("Image", ""),
                              r.get("Message", "") if not d else ""])
            if not texto.strip():
                texto = r.get("Message", "")
            if "cmdletization" in texto.lower():
                continue
            m = RE_SOSPECHOSO.search(texto)
            if m:
                quien = d.get("SubjectUserName") or d.get("User") or ""
                sosp.append(f"{r['TimeCreated']} [{f.replace('.csv','')}] {quien} «{m.group(0)}» {corto(texto, 200)}")
    if sosp:
        H.add("ALTA", "Ejecucion", f"Comandos o scripts con patrones de ataque ({len(sosp)})",
              "Descargas desde Internet, codigo ofuscado, robo de credenciales, borrado de copias de "
              "seguridad o desactivacion de defensas. Revisar el texto completo en el CSV.", sosp[:40],
              manual=["Leer el comando completo en el CSV y decodificar los -enc (base64 UTF-16). La IA puede hacerlo.",
                      "Identificar la cuenta que lo ejecuto y desde donde entro; si no es reconocida, tratarla como comprometida.",
                      "Si aparece borrado de copias (vssadmin/wbadmin), verificar YA que los backups fuera de linea esten intactos."],
              hardening="powershell_log")


def regla_sistema(base, H):
    rows = leer_csv(base, "sis_servicios_reinicios.csv") or []
    inesp = [r for r in rows if r["Id"] in ("6008", "41")]
    if inesp:
        H.add("MEDIA", "Estabilidad", f"Apagados inesperados / reinicios sin aviso ({len(inesp)})",
              "Cortes de luz, cuelgues o pantallazos azules. Si coinciden con otros hallazgos, investigar.",
              [f"{r['TimeCreated']} Id {r['Id']}" for r in inesp[:20]])
    reinicios = [r for r in rows if r["Id"] == "1074"]
    if reinicios:
        H.add("INFO", "Estabilidad", f"Reinicios/apagados iniciados por usuario o proceso ({len(reinicios)})", "",
              [f"{r['TimeCreated']} {datos(r).get('param7') or ''} {datos(r).get('param1') or ''} {corto(r.get('Message'), 120)}" for r in reinicios[:15]])
    cambios_inicio = []
    for r in rows:
        if r["Id"] == "7040":
            m = r.get("Message", "")
            if re.search(r"(defend|windefend|wuauserv|eventlog|mpssvc|sense|wscsvc|vss|wbengine)", m, re.I) and \
                    re.search(r"(disabled|deshabilitado)", m, re.I):
                cambios_inicio.append(f"{r['TimeCreated']} {corto(m, 200)}")
    if cambios_inicio:
        H.add("ALTA", "Antiforense", "Servicios de seguridad o respaldo pasados a Deshabilitado", "", cambios_inicio[:15],
              acciones=[A("ActivarDefender", "Reactivar Defender (servicio y protecciones)")] if any("defend" in c.lower() for c in cambios_inicio) else [],
              manual=["Volver a poner el tipo de inicio original de cada servicio (services.msc) y verificar por que se cambio."])

    hora = []
    for r in leer_csv(base, "seg_cambios_criticos.csv") or []:
        if r["Id"] == "4616":
            d = datos(r)
            proc = d.get("ProcessName", "")
            if not re.search(r"(svchost|vmtoolsd|w32tm|vmicsvc|vboxservice|\\system32\\)", proc, re.I) and proc not in ("", "-"):
                hora.append(f"{r['TimeCreated']} por {d.get('SubjectUserName','?')} con {proc}")
    if hora:
        H.add("MEDIA", "Antiforense", "Cambios manuales de la hora del sistema", "Puede usarse para confundir la linea de tiempo.", hora[:10])

    # resumen de errores frecuentes
    errs = leer_csv(base, "sis_errores_advertencias.csv") or []
    c = collections.Counter((r["LogName"], r["Origen"], r["Id"], r["Nivel"]) for r in errs)
    if c:
        H.add("INFO", "Estabilidad", f"Errores y advertencias mas frecuentes (total {len(errs)})",
              "Ruido normal en su mayoria; sirve para detectar fallas de hardware, disco o servicios.",
              [f"{n} x {lg} / {o} / Id {i} ({nv})" for (lg, o, i, nv), n in c.most_common(15)])
    disco = [r for r in errs if r["Origen"].lower() in ("disk", "ntfs", "volsnap", "storport", "iastor", "iastora")]
    if disco:
        H.add("MEDIA", "Estabilidad", f"Errores de disco / sistema de archivos / instantaneas ({len(disco)})",
              "Revisar salud de discos y backups.", [f"{r['TimeCreated']} {r['Origen']} {r['Id']} {corto(r.get('Message'),120)}" for r in disco[:10]])


def regla_winrm_ssh_smb(base, H):
    w = leer_csv(base, "winrm.csv") or []
    if w:
        c = collections.Counter(corto(r.get("Message"), 100) for r in w if r["Id"] in ("91", "169"))
        if c:
            H.add("INFO", "Acceso remoto", f"Sesiones WinRM / PowerShell remoto ({sum(c.values())})",
                  "Confirmar que se usa WinRM para administracion.", [f"{n} x {m}" for m, n in c.most_common(10)])
    s = leer_csv(base, "openssh.csv") or []
    if s:
        fall, ok = collections.Counter(), collections.Counter()
        for r in s:
            m = r.get("Message", "")
            ip = re.search(r"from (\S+) port", m)
            ip = ip.group(1) if ip else "?"
            if re.search(r"Failed|Invalid user", m):
                fall[ip] += 1
            elif "Accepted" in m:
                u = re.search(r"for (\S+) from", m)
                ok[(u.group(1) if u else "?", ip)] += 1
        if fall:
            pub = [(ip, n) for ip, n in fall.most_common() if es_publica(ip)]
            H.add("ALTA" if pub else "MEDIA", "Fuerza bruta", f"Fallos de autenticacion SSH ({sum(fall.values())})", "",
                  [f"{ip}: {n}" for ip, n in fall.most_common(15)],
                  acciones=[A("BloquearIP", f"Bloquear la IP {ip} ({n} fallos SSH)", IP=ip) for ip, n in pub[:20] if n >= 10],
                  manual=["En sshd_config: PasswordAuthentication no (solo claves) y AllowUsers con los usuarios permitidos."],
                  hardening="perimetro")
        if ok:
            H.add("INFO", "Acceso remoto", "Accesos SSH exitosos", "", [f"{u} desde {ip}: {n}" for (u, ip), n in ok.most_common(15)])
    smb = leer_csv(base, "smb_seguridad.csv") or []
    if len(smb) > 20:
        H.add("MEDIA", "Fuerza bruta", f"Eventos de seguridad SMB ({len(smb)})",
              "Incluye fallos de autenticacion SMB y accesos rechazados.",
              [f"{n} x Id {i}" for i, n in collections.Counter(r['Id'] for r in smb).most_common(8)])


# --------------------------------------------------------------------------
# Reglas sobre el estado del servidor
# --------------------------------------------------------------------------
def regla_estado(base, H, info):
    e = os.path.join(base, "estado")
    if not os.path.isdir(e):
        H.add("INFO", "Cobertura", "El zip no trae la carpeta 'estado'", "Solo se analizaron eventos.")
        return

    t = leer_txt(e, "info_sistema.txt") or ""
    info["sistema"] = t.strip()
    so = re.search(r"SO:\s*(.*)", t)
    so = so.group(1) if so else ""
    if re.search(r"200[38]|2012|Windows 7|Windows 8|XP|Vista", so, re.I):
        H.add("ALTA", "Ciclo de vida", f"Sistema operativo sin soporte de seguridad: {so.strip()}",
              "No recibe parches. Priorizar migracion o aislar en red y limitar accesos (ver carpetas WS20xx del proyecto).",
              hardening=["so_sin_soporte", "perimetro"])

    # Parches
    p = leer_csv(e, "parches.csv") or []
    fechas = []
    for r in p:
        v = (r.get("InstalledOn") or "").strip()
        for fmt in ("%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y", "%d/%m/%Y", "%Y-%m-%d"):
            try:
                fechas.append(datetime.strptime(v.split(" ")[0] if fmt.count("%") == 3 else v, fmt))
                break
            except Exception:
                continue
    if fechas:
        ult = max(fechas)
        info["ultimo_parche"] = ult.strftime("%Y-%m-%d")
        if datetime.now() - ult > timedelta(days=90):
            H.add("MEDIA", "Parches", f"El ultimo parche instalado es del {ult:%Y-%m-%d} (mas de 90 dias)", "",
                  manual=["Instalar la ultima actualizacion acumulativa (Windows Update o WSUS) en una ventana de mantenimiento, con respaldo previo."])

    # Usuarios locales
    for r in leer_csv(e, "usuarios_locales.csv") or []:
        nombre = r.get("Name", "")
        deshab = (r.get("Disabled") or r.get("Enabled") or "").lower()
        habilitada = (deshab == "false") if "Disabled" in r else (deshab == "true")
        if habilitada and nombre.lower() in ("guest", "invitado"):
            H.add("ALTA", "Cuentas", f"La cuenta {nombre} esta habilitada", "",
                  acciones=[A("DeshabilitarUsuario", f"Deshabilitar la cuenta {nombre}", Usuario=nombre)], hardening="guest")
        if habilitada and (r.get("PasswordRequired") or "").lower() == "false" and nombre.lower() not in ("guest", "invitado"):
            H.add("ALTA", "Cuentas", f"La cuenta {nombre} esta habilitada y no requiere contrasena", "",
                  acciones=[A("DeshabilitarUsuario", f"Deshabilitar la cuenta {nombre}", Usuario=nombre)],
                  manual=[f"Si la cuenta se usa: net user \"{nombre}\" /passwordreq:yes y asignarle una contrasena fuerte."])

    adm = leer_txt(e, "admins_locales.txt")
    if adm:
        miembros = [l.strip() for l in adm.splitlines()
                    if l.strip() and not re.match(r"^(alias|nombre de alias|comment|comentario|members|miembros|-+|the command|se ha completado|el comando)", l.strip(), re.I)]
        info["admins_locales"] = miembros
        H.add("INFO", "Cuentas", f"Miembros del grupo Administradores local ({len(miembros)})",
              "Validar que cada uno tenga que estar ahi.", miembros[:40],
              acciones=[A("QuitarDeGrupo", f"Quitar {m} de Administradores", Miembro=m, Grupo="Administrators", GrupoSid="S-1-5-32-544")
                        for m in miembros[:40] if m.split("\\")[-1].lower() not in ("administrator", "administrador", "domain admins", "admins. del dominio")])
    for f in ("domain_admins.txt", "domain_admins_es.txt", "enterprise_admins.txt"):
        tx = leer_txt(e, f)
        if tx and not re.search(r"(no se encuentra|could not be found|error)", tx, re.I):
            H.add("INFO", "Cuentas", f"Contenido de {f}", "", [l for l in tx.splitlines() if l.strip()][:30])

    # Servicios actuales
    sosp = []
    acc_svc = []
    cuentas_usuario = []
    for r in leer_csv(e, "servicios.csv") or []:
        ruta = r.get("PathName") or ""
        if es_ruta_sospechosa(ruta) and not re.search(r"\\windows\\system32\\svchost\.exe", ruta, re.I):
            sosp.append(f"{r.get('Name')} [{r.get('State')}/{r.get('StartMode')}] -> {ruta}")
            acc_svc.append(A("DeshabilitarServicio", f"Detener y deshabilitar el servicio {r.get('Name')}", Servicio=r.get("Name")))
            acc_svc.append(accion_cuarentena(ruta, f"Poner en cuarentena el ejecutable del servicio {r.get('Name')}"))
        sn = (r.get("StartName") or "").lower()
        if sn and not re.search(r"(localsystem|nt authority|nt service|localservice|networkservice|^$)", sn):
            cuentas_usuario.append(f"{r.get('Name')} corre como {r.get('StartName')}")
    if sosp:
        H.add("ALTA", "Persistencia", "Servicios configurados actualmente con rutas sospechosas", "", sosp[:25],
              acciones=acc_svc[:40])
    if cuentas_usuario:
        H.add("INFO", "Cuentas", "Servicios que corren con cuentas de usuario",
              "Sus contrasenas quedan guardadas en el servidor y suelen ser objetivo de robo de credenciales.",
              cuentas_usuario[:20])

    # Procesos en ejecucion
    ps = []
    acc_ps = {}
    for r in leer_csv(e, "procesos.csv") or []:
        ruta = r.get("ExecutablePath") or ""
        cl = r.get("CommandLine") or ""
        if (ruta and RUTAS_SOSPECHOSAS.search(ruta)) or RE_SOSPECHOSO.search(cl):
            ps.append(f"PID {r.get('ProcessId')} {r.get('Name')} {corto(cl or ruta, 200)}")
            if ruta and RUTAS_SOSPECHOSAS.search(ruta):
                acc_ps[ruta.lower()] = accion_cuarentena(ruta, f"Terminar y poner en cuarentena {ruta}")
    if ps:
        H.add("ALTA", "Ejecucion", "Procesos en ejecucion desde rutas sospechosas o con comandos sospechosos",
              "Ojo: algunos instaladores y apps legitimas corren desde AppData. Verificar firma y origen.", ps[:25],
              acciones=list(acc_ps.values())[:25])

    # Inicio automatico
    ini = []
    acc_ini = []
    for r in leer_csv(e, "inicio_automatico.csv") or []:
        c = r.get("Comando") or ""
        if es_ruta_sospechosa(c):
            ini.append(f"{r.get('Origen')} | {r.get('Nombre')} -> {corto(c, 180)}")
            origen = (r.get("Origen") or "").strip()
            if re.match(r"^HK(LM|CU):", origen):
                acc_ini.append(A("QuitarInicioAutomatico", f"Quitar '{r.get('Nombre')}' del inicio automatico", Clave=origen, Nombre=r.get("Nombre")))
            acc_ini.append(accion_cuarentena(c, f"Poner en cuarentena el programa de '{r.get('Nombre')}'"))
    if ini:
        H.add("ALTA", "Persistencia", "Programas de inicio automatico sospechosos", "", ini[:20],
              acciones=list({json.dumps(a, sort_keys=True): a for a in acc_ini if a}.values())[:30])

    # Tareas programadas (texto schtasks)
    st = leer_txt(e, "tareas_programadas_lista.txt") or ""
    bloques = re.split(r"\r?\n\s*\r?\n", st)
    tsos = []
    acc_ts = {}
    for b in bloques:
        nombre = re.search(r"^(TaskName|Nombre de tarea):\s*(.*)$", b, re.M)
        run = re.search(r"^(Task To Run|Tarea que se ejecutar[aá]):\s*(.*)$", b, re.M)
        if not nombre or not run:
            continue
        n, cmd = nombre.group(2).strip(), run.group(2).strip()
        if n.lower().startswith("\\microsoft\\"):
            continue
        if es_ruta_sospechosa(cmd):
            tsos.append(f"{n} -> {corto(cmd, 180)}")
            acc_ts[n] = A("DeshabilitarTarea", f"Deshabilitar la tarea {n}", Tarea=n)
    if tsos:
        H.add("ALTA", "Persistencia", "Tareas programadas (no Microsoft) con comandos sospechosos",
              "", sorted(set(tsos))[:25], acciones=list(acc_ts.values())[:25])

    # Software
    sw = leer_csv(e, "software.csv") or []
    remotas, ataque, duales = set(), set(), set()
    for r in sw:
        n = (r.get("DisplayName") or "").lower()
        for h in HERRAMIENTAS_REMOTAS:
            if h in n:
                remotas.add(r.get("DisplayName"))
        for h in HERRAMIENTAS_ATAQUE:
            if h in n:
                (duales if h in HERRAMIENTAS_DUALES else ataque).add(r.get("DisplayName"))
    if remotas:
        H.add("MEDIA", "Acceso remoto", "Software de acceso remoto instalado",
              "Muy usado por atacantes para mantener acceso. Confirmar que sea de la empresa y este controlado.",
              sorted(remotas),
              manual=["Si no es de la empresa: desinstalarlo desde Programas y caracteristicas y revisar quien lo instalo (InstallDate en software.csv, eventos 7045/MsiInstaller)."])
    if ataque:
        H.add("ALTA", "Ejecucion", "Herramientas de ataque / escaneo / bypass instaladas", "", sorted(ataque),
              manual=["Averiguar quien la instalo y para que. Si nadie la reconoce, tratar el servidor como comprometido."])
    if duales:
        H.add("INFO", "Exfiltracion", "Herramientas legitimas que tambien se usan para exfiltrar datos", "", sorted(duales))

    # Compartidos
    sh = []
    for r in leer_csv(e, "recursos_compartidos.csv") or []:
        n = (r.get("Name") or "")
        if n.lower() in COMPARTIDOS_DEFAULT or re.fullmatch(r"[a-z]\$", n.lower()):
            continue
        sh.append(f"{n} -> {r.get('Path')}")
    if sh:
        H.add("INFO", "Exposicion", f"Carpetas compartidas ({len(sh)})", "Revisar permisos de cada una.", sh[:30],
              manual=["Revisar permisos: net share <nombre>. Evitar 'Todos' con control total."])

    # Firewall
    fw = leer_txt(e, "firewall.txt") or ""
    if re.search(r"(State|Estado)\s+(OFF|DESACTIVAD[OA]|Inactivo)", fw, re.I):
        H.add("ALTA", "Exposicion", "Al menos un perfil del Firewall de Windows esta APAGADO", "",
              [l.strip() for l in fw.splitlines() if re.search(r"(perfil|profile|state|estado)", l, re.I)][:12],
              hardening="firewall")

    # Puertos en escucha y conexiones
    ns = leer_txt(e, "netstat.txt") or ""
    escucha, publicas = collections.OrderedDict(), collections.Counter()
    for l in ns.splitlines():
        p = l.split()
        if len(p) >= 4 and p[0].upper() == "TCP":
            loc, rem, est = p[1], p[2], p[3].upper()
            puerto = loc.rsplit(":", 1)[-1]
            if est in ("LISTENING", "ESCUCHANDO"):
                host = loc.rsplit(":", 1)[0]
                if host not in ("127.0.0.1", "[::1]") and puerto.isdigit() and int(puerto) in PUERTOS_RIESGOSOS:
                    escucha[int(puerto)] = PUERTOS_RIESGOSOS[int(puerto)]
            elif est in ("ESTABLISHED", "ESTABLECIDO"):
                rip = rem.rsplit(":", 1)[0].strip("[]")
                if es_publica(rip):
                    publicas[(rip, rem.rsplit(':', 1)[-1], p[4] if len(p) > 4 else "?")] += 1
    if escucha:
        H.add("INFO", "Exposicion", "Servicios sensibles escuchando en la red",
              "Verificar en el firewall perimetral que ninguno este publicado a Internet salvo que sea necesario.",
              [f"{p} ({n})" for p, n in sorted(escucha.items())],
              hardening=["firewall", "perimetro"])
    if publicas:
        H.add("INFO", "Exposicion", f"Conexiones establecidas con IPs de Internet ({len(publicas)})",
              "Cruzar el PID con tasklist.txt para saber que programa las abre. Buscar destinos o programas raros.",
              [f"{ip}:{port} PID {pid}" for (ip, port, pid), _ in publicas.most_common(30)])

    # Defender estado / exclusiones
    for r in leer_csv(e, "defender_estado.csv") or []:
        if (r.get("RealTimeProtectionEnabled") or "").lower() == "false" or (r.get("AntivirusEnabled") or "").lower() == "false":
            H.add("ALTA", "Antiforense", "Defender: antivirus o proteccion en tiempo real DESACTIVADOS ahora mismo", "", [str(r)],
                  acciones=[A("ActivarDefender", "Reactivar las protecciones de Defender")], hardening="defender")
    for r in leer_csv(e, "defender_exclusiones.csv") or []:
        ex = [f"{k}: {v}" for k, v in r.items() if v and v.strip()]
        acc_ex = []
        for col, tipo in (("Rutas", "Path"), ("Extensiones", "Extension"), ("Procesos", "Process")):
            for v in (r.get(col) or "").split(" | "):
                if v.strip():
                    acc_ex.append(A("QuitarExclusionDefender", f"Quitar la exclusion de Defender ({tipo}): {v.strip()}", Tipo=tipo, Valor=v.strip()))
        if ex:
            H.add("MEDIA", "Antiforense", "Defender tiene exclusiones configuradas",
                  "Confirmar que cada exclusion sea necesaria. Exclusiones amplias (C:\\, C:\\Users, .exe, .ps1) son muy peligrosas.", ex,
                  acciones=acc_ex)

    # Auditoria
    au = leer_txt(e, "politica_auditoria.txt") or ""
    malas = []
    for patron, nombre in ((r"^\s*(Logon|Inicio de sesi[oó]n)\s{2,}(.*)$", "Inicio de sesion"),
                           (r"^\s*(Process Creation|Creaci[oó]n del proceso)\s{2,}(.*)$", "Creacion de procesos"),
                           (r"^\s*(User Account Management|Administraci[oó]n de cuentas de usuario)\s{2,}(.*)$", "Gestion de cuentas"),
                           (r"^\s*(Security Group Management|Administraci[oó]n de grupos de seguridad)\s{2,}(.*)$", "Gestion de grupos")):
        m = re.search(patron, au, re.M | re.I)
        if m and re.search(r"(No Auditing|Sin auditor)", m.group(2), re.I):
            malas.append(nombre)
    if malas:
        H.add("MEDIA", "Cobertura", "Categorias de auditoria importantes desactivadas: " + ", ".join(malas),
              "Sin esto no quedan rastros de esas acciones. Activarlas por GPO o con auditpol.",
              hardening="auditoria")

    # Tamano de logs
    for r in leer_csv(e, "tamano_logs.csv") or []:
        try:
            mb = int(r.get("MaximumSizeInBytes") or 0) / 1048576
        except Exception:
            continue
        if r.get("LogName") == "Security" and 0 < mb < 128:
            H.add("MEDIA", "Cobertura", f"El registro de Seguridad es chico ({mb:.0f} MB)",
                  "Se sobrescribe rapido y se pierde historial. Recomendado: 1 GB o mas, o reenviar a un SIEM.",
                  hardening="tamano_logs")


def regla_configuracion(base, H, info):
    """configuracion_seguridad.csv (Clave/Valor) que generan todas las versiones del recolector."""
    e = os.path.join(base, "estado")
    rows = leer_csv(e, "configuracion_seguridad.csv")
    if not rows:
        return
    c = {r.get("Clave", ""): (r.get("Valor") or "").strip() for r in rows}
    sistema = info.get("sistema", "")
    es_2008 = bool(re.search(r"\b6\.[01]\.\d{4}", sistema))

    def num(k):
        try:
            return int(c.get(k, ""))
        except Exception:
            return None

    rdp_on = num("RDP_Deshabilitado_fDenyTSConnections") == 0
    if rdp_on and num("RDP_NLA_UserAuthentication") != 1:
        H.add("ALTA", "Exposicion", "RDP habilitado SIN autenticacion a nivel de red (NLA)",
              "Sin NLA cualquiera llega a la pantalla de inicio de sesion antes de autenticarse: facilita fuerza bruta "
              "y expone a vulnerabilidades como BlueKeep en 2008/2008 R2.",
              hardening="rdp")
    if rdp_on and c.get("RDP_Puerto") and c.get("RDP_Puerto") != "3389":
        H.add("INFO", "Exposicion", f"RDP escucha en un puerto no estandar ({c.get('RDP_Puerto')})", "Reduce ruido de escaneos pero no es una proteccion real.")

    wd = num("WDigest_UseLogonCredential")
    if wd == 1:
        H.add("ALTA", "Credenciales", "WDigest guarda contrasenas en texto claro en memoria (UseLogonCredential=1)",
              "Los atacantes activan esto para robar contrasenas con Mimikatz. En sistemas modernos viene apagado; si esta en 1 alguien lo cambio.",
              acciones=[A("DesactivarWDigest", "Desactivar WDigest (UseLogonCredential=0)")],
              manual=["Cambiar las contrasenas de las cuentas que iniciaron sesion en este servidor mientras estuvo activo."],
              hardening="credenciales")
    elif wd is None and es_2008:
        H.add("MEDIA", "Credenciales", "WDigest probablemente guarda contrasenas en texto claro (2008/2008 R2 sin configurar)",
              "En 2008 / 2008 R2 viene activado por defecto. Instalar KB2871997 y poner UseLogonCredential=0.",
              acciones=[A("DesactivarWDigest", "Desactivar WDigest (UseLogonCredential=0)")],
              manual=["Verificar que este instalado KB2871997 (parches.csv); sin ese parche el valor no tiene efecto."],
              hardening="credenciales")
    if num("LSA_RunAsPPL") != 1:
        H.add("INFO", "Credenciales", "LSASS no corre como proceso protegido (RunAsPPL)",
              "Activarlo dificulta el robo de credenciales de memoria (2012 R2 en adelante).",
              hardening="credenciales")
    lm = num("LSA_LmCompatibilityLevel")
    if lm is not None and lm < 3:
        H.add("MEDIA", "Credenciales", f"Autenticacion NTLM debil permitida (LmCompatibilityLevel={lm})",
              "Valores menores a 3 permiten LM/NTLMv1, que se rompen facil. Recomendado 5.",
              hardening="ntlm")
    if num("LSA_NoLMHash") == 0:
        H.add("MEDIA", "Credenciales", "Se guardan hashes LM de las contrasenas (NoLMHash=0)", "", hardening="ntlm")
    if num("UAC_EnableLUA") == 0:
        H.add("MEDIA", "Configuracion", "UAC esta desactivado (EnableLUA=0)", "",
              manual=["Reactivar: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System EnableLUA=1 (requiere reinicio). Probar antes: algunas apps viejas lo necesitan apagado."])
    if num("UAC_LocalAccountTokenFilterPolicy") == 1:
        H.add("MEDIA", "Credenciales", "Las cuentas locales tienen privilegios completos por red (LocalAccountTokenFilterPolicy=1)",
              "Facilita movimiento lateral con pass-the-hash usando el administrador local. Usar LAPS.",
              manual=["Si no hay una herramienta que lo requiera: borrar LocalAccountTokenFilterPolicy de HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System."])

    shell = c.get("Winlogon_Shell", "")
    if shell and shell.lower().strip() not in ("explorer.exe", "c:\\windows\\explorer.exe"):
        H.add("ALTA", "Persistencia", f"El shell de Windows fue modificado: {shell}",
              "Winlogon\\Shell deberia ser explorer.exe. Otro valor es una tecnica de persistencia (salvo servidores Core: cmd.exe / sconfig).",
              acciones=[A("RestaurarWinlogon", "Restaurar Winlogon\\Shell a explorer.exe", Valor="Shell"), accion_cuarentena(shell)])
    ui = c.get("Winlogon_Userinit", "")
    if ui and not re.fullmatch(r"(c:\\windows\\system32\\)?userinit\.exe,?", ui.strip().lower()):
        extra = [x.strip() for x in ui.split(",") if x.strip() and not re.search(r"userinit\.exe$", x.strip(), re.I)]
        H.add("ALTA", "Persistencia", f"Userinit fue modificado: {ui}", "Deberia ser solo C:\\Windows\\system32\\userinit.exe,",
              acciones=[A("RestaurarWinlogon", "Restaurar Winlogon\\Userinit al valor de Windows", Valor="Userinit")] + [accion_cuarentena(x) for x in extra])
    if c.get("Winlogon_AutoAdminLogon") == "1" and c.get("Winlogon_DefaultPassword_Existe", "").lower() == "true":
        H.add("ALTA", "Credenciales", "Inicio de sesion automatico con contrasena guardada en el registro en texto claro",
              "Cualquiera con acceso de lectura al registro obtiene esa contrasena. Quitar DefaultPassword.",
              acciones=[A("QuitarAutologon", "Desactivar el inicio automatico y borrar la contrasena del registro")],
              manual=["Cambiar la contrasena de esa cuenta: estuvo en texto claro en el registro."])

    puertas = []
    acc_p = []
    for k, v in c.items():
        if k.startswith("IFEO_Debugger_") and v:
            exe = k.replace("IFEO_Debugger_", "")
            puertas.append(f"{exe} -> Debugger={v}")
            acc_p.append(A("QuitarDebuggerIFEO", f"Quitar el Debugger de {exe}", Exe=exe.lower()))
    tam_cmd = {c.get("Tamano_cmd.exe"), c.get("Tamano_explorer.exe"), c.get("Tamano_powershell.exe")} - {"", None}
    for k, v in c.items():
        if k.startswith("Tamano_") and k not in ("Tamano_cmd.exe", "Tamano_explorer.exe", "Tamano_powershell.exe") and v in tam_cmd:
            puertas.append(f"{k.replace('Tamano_', '')} tiene el mismo tamano que cmd/explorer/powershell (posible reemplazo)")
            acc_p.append(A("RepararArchivoSistema", f"Restaurar {k.replace('Tamano_', '')} original con sfc", Exe=k.replace("Tamano_", "").lower()))
    if puertas:
        H.add("ALTA", "Persistencia", "Puerta trasera en herramientas de accesibilidad (Sticky Keys / Utilman)",
              "Permite abrir una consola como SYSTEM desde la pantalla de inicio de sesion sin contrasena. Indicio fuerte de intrusion.",
              puertas, acciones=acc_p,
              manual=["Tratar el servidor como comprometido: revisar desde cuando existe (fecha del archivo o del valor) y quien inicio sesion en esas fechas."])

    smb1 = c.get("SMB1_Registro", "")
    smb_cfg = leer_csv(e, "smb_config.csv") or []
    smb1_on = (smb_cfg and (smb_cfg[0].get("EnableSMB1Protocol") or "").lower() == "true") or \
              (not smb_cfg and es_2008 and smb1 != "0")
    if smb1_on:
        H.add("MEDIA", "Exposicion", "SMB1 esta habilitado en el servidor",
              "Protocolo obsoleto explotado por WannaCry/NotPetya. Deshabilitarlo si ningun equipo viejo lo necesita.",
              hardening="smb1")


def regla_estado_moderno(base, H):
    """Archivos que solo generan los recolectores de 2012 / 2016 / 2019."""
    e = os.path.join(base, "estado")
    if not os.path.isdir(e):
        return

    # Tareas con acciones (2012+)
    ts = []
    acc_t = {}
    for r in leer_csv(e, "tareas.csv") or []:
        if (r.get("Ruta") or "").lower().startswith("\\microsoft\\"):
            continue
        acc = r.get("Acciones") or ""
        if es_ruta_sospechosa(acc):
            ts.append(f"{r.get('Ruta')}{r.get('Nombre')} [{r.get('Estado')}] como {r.get('Usuario')}: {corto(acc, 180)}")
            nombre_t = f"{r.get('Ruta') or ''}{r.get('Nombre') or ''}"
            acc_t[nombre_t] = A("DeshabilitarTarea", f"Deshabilitar la tarea {nombre_t}", Tarea=nombre_t)
    if ts:
        H.add("ALTA", "Persistencia", "Tareas programadas (no Microsoft) con acciones sospechosas", "", ts[:20],
              acciones=list(acc_t.values())[:25])

    # Conexiones con nombre de proceso (2012+)
    con = collections.Counter()
    for r in leer_csv(e, "conexiones_establecidas.csv") or []:
        ip = ip_limpia(r.get("RemoteAddress"))
        if es_publica(ip):
            con[(r.get("Proceso") or "?", ip, r.get("RemotePort"))] += 1
    if con:
        H.add("INFO", "Exposicion", f"Programas conectados a IPs de Internet ({len(con)})",
              "Buscar programas desconocidos o puertos raros (4444, 8080, 1337, 6667...).",
              [f"{p} -> {ip}:{port}" for (p, ip, port), _ in con.most_common(30)])

    for r in leer_csv(e, "firewall_perfiles.csv") or []:
        if (r.get("Enabled") or "").lower() in ("false", "0"):
            H.add("ALTA", "Exposicion", f"Perfil de firewall {r.get('Name')} DESACTIVADO", "", hardening="firewall")

    abiertas = []
    for r in leer_csv(e, "firewall_reglas_entrada_abiertas.csv") or []:
        for p in re.split(r"[,\s]+", r.get("Puerto") or ""):
            if p.isdigit() and int(p) in PUERTOS_RIESGOSOS:
                abiertas.append(f"{r.get('Nombre')}: {p} ({PUERTOS_RIESGOSOS[int(p)]}) perfil {r.get('Perfil')}")
    if abiertas:
        H.add("INFO", "Exposicion", "Reglas de firewall que permiten servicios sensibles desde cualquier IP",
              "Limitar el origen (RemoteAddress) a las redes que realmente lo necesitan.", sorted(set(abiertas))[:25],
              hardening="firewall")

    perms = []
    for r in leer_csv(e, "recursos_compartidos_permisos.csv") or []:
        cuenta = (r.get("AccountName") or "").lower()
        if re.search(r"(everyone|todos|usuarios autentificados|authenticated users|\\users$|\\usuarios$)", cuenta) and \
                (r.get("AccessControlType") or "").lower() == "allow" and re.search(r"(full|change|total|cambiar)", r.get("AccessRight") or "", re.I):
            perms.append(f"{r.get('Recurso')} ({r.get('Ruta')}): {r.get('AccountName')} = {r.get('AccessRight')}")
    if perms:
        H.add("MEDIA", "Exposicion", "Carpetas compartidas con escritura para todos",
              "Si un equipo se infecta con ransomware, cifra todo lo que pueda escribir en estas carpetas.", perms[:20],
              manual=["Dar permisos solo a los grupos que los necesitan (Grant-SmbShareAccess / Revoke-SmbShareAccess) y controlar el acceso real con NTFS."])

    dns = set()
    for r in leer_csv(e, "dns_cache.csv") or []:
        n = r.get("Entry") or r.get("Name") or ""
        if DOMINIOS_RAROS.search(n):
            dns.add(n)
    if dns:
        H.add("MEDIA", "Exfiltracion", "El servidor resolvio dominios usados para tuneles, descargas o exfiltracion",
              "Ngrok, Cloudflare tunnels, paste/transfer sites, DNS dinamicos, webhooks de Discord/Telegram.", sorted(dns)[:20],
              manual=["Identificar que programa los consulto (conexiones_establecidas.csv, procesos.csv) y bloquear esos dominios en el proxy o DNS perimetral."])

    # Defender (2016+)
    for r in leer_csv(e, "defender_estado.csv") or []:
        if (r.get("IsTamperProtected") or "").lower() == "false":
            H.add("MEDIA", "Antiforense", "Defender sin proteccion contra alteraciones (Tamper Protection)",
                  "Un atacante con permisos de administrador puede apagar Defender facilmente.",
                  manual=["Tamper Protection se activa desde la app Seguridad de Windows o desde Microsoft Defender for Endpoint/Intune."])
        try:
            if int(r.get("AntivirusSignatureAge") or 0) > 7:
                H.add("MEDIA", "Malware", f"Firmas de Defender desactualizadas ({r.get('AntivirusSignatureAge')} dias)", "",
                      manual=["Actualizar: Update-MpSignature (o MpCmdRun.exe -SignatureUpdate) y revisar por que no se actualizan solas."])
        except Exception:
            pass
    am = leer_csv(e, "defender_amenazas.csv") or []
    if am:
        fallidas = [r for r in am if (r.get("ActionSuccess") or "").lower() == "false"]
        H.add("ALTA", "Malware", f"Historial de amenazas detectadas por Defender ({len(am)}; {len(fallidas)} sin remediar)",
              "Incluye detecciones anteriores al periodo de los eventos.",
              [f"{r.get('InitialDetectionTime')} {r.get('Amenaza') or r.get('ThreatID')} remediada={r.get('ActionSuccess')} "
               f"usuario={r.get('DomainUser')} {corto(r.get('Recursos'), 140)}" for r in (fallidas + [x for x in am if x not in fallidas])[:25]],
              acciones=[accion_cuarentena(m_.group(1), f"Poner en cuarentena {m_.group(1)} (amenaza sin remediar)")
                        for r in fallidas for m_ in re.finditer(r"file:_([A-Za-z]:\\[^|]+?)(?:\s*\||$)", r.get("Recursos") or "")][:20],
              manual=["Lanzar un analisis completo: Start-MpScan -ScanType FullScan."])
    for r in leer_csv(e, "defender_preferencias.csv") or []:
        apagado = [k for k in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning")
                   if (r.get(k) or "").lower() == "true"]
        if apagado:
            H.add("ALTA", "Antiforense", "Protecciones de Defender desactivadas en la configuracion: " + ", ".join(apagado), "",
                  acciones=[A("ActivarDefender", "Reactivar las protecciones de Defender")], hardening="defender")
    asr = leer_csv(e, "defender_asr.csv")
    if asr is not None and not any((r.get("Accion") or "") == "1" for r in asr):
        H.add("INFO", "Configuracion", "Ninguna regla ASR de Defender esta en modo bloqueo",
              "Las reglas de reduccion de superficie de ataque bloquean tecnicas comunes de ransomware y robo de credenciales. Probarlas primero en modo auditoria (2).",
              hardening="defender")

    rdpu = leer_txt(e, "usuarios_escritorio_remoto.txt")
    if rdpu:
        m = [l.strip() for l in rdpu.splitlines() if l.strip() and not re.match(
            r"^(alias|nombre de alias|comment|comentario|members|miembros|-+|the command|se ha completado|el comando)", l.strip(), re.I)]
        if m:
            H.add("INFO", "Cuentas", f"Miembros de 'Usuarios de escritorio remoto' ({len(m)})", "Validar que cada uno necesite RDP.", m[:30],
                  acciones=[A("QuitarDeGrupo", f"Quitar {x} de Usuarios de escritorio remoto", Miembro=x, Grupo="Remote Desktop Users", GrupoSid="S-1-5-32-555") for x in m[:30]])

    for r in leer_csv(e, "openssh_estado.csv") or []:
        if "server" in (r.get("Name") or "").lower() and (r.get("State") or "").lower() == "installed":
            H.add("INFO", "Exposicion", "OpenSSH Server esta instalado", "Revisar sshd_config.txt: PasswordAuthentication, PermitRootLogin, AllowUsers.")


# --------------------------------------------------------------------------
# Informe
# --------------------------------------------------------------------------
ORDEN = {"ALTA": 0, "MEDIA": 1, "INFO": 2}


def informe(base, H, info, origen):
    out = []
    w = out.append
    w(f"# Informe de eventos de Windows\n")
    w(f"- Servidor: **{info.get('servidor', '?')}** ({info.get('carpeta', '?')})")
    w(f"- Herramienta: analisis-eventos-windows v{VERSION}")
    w(f"- Origen: `{os.path.basename(origen)}`")
    w(f"- Generado: {datetime.now():%Y-%m-%d %H:%M}")
    if info.get("sistema"):
        w("\n```\n" + info["sistema"] + "\n```")
    c = collections.Counter(h["sev"] for h in H.items)
    w(f"\n**Resumen:** {c.get('ALTA',0)} ALTA · {c.get('MEDIA',0)} MEDIA · {c.get('INFO',0)} INFO\n")
    if info.get("archivos_faltantes"):
        w(f"> Faltan archivos (version vieja del recolector o error): {', '.join(info['archivos_faltantes'])}\n")

    for sev in ("ALTA", "MEDIA", "INFO"):
        hs = [h for h in H.items if h["sev"] == sev]
        if not hs:
            continue
        w(f"\n## {sev}\n")
        for h in hs:
            w(f"### [{h['cat']}] {h['titulo']}")
            if h["detalle"]:
                w(f"{h['detalle']}")
            if h["evidencia"]:
                w("")
                for ev in h["evidencia"]:
                    w(f"- {ev}")
            if h["acciones"]:
                w(f"\n_Correcciones automaticas disponibles en el panel: {len(h['acciones'])}_")
            if h["manual"]:
                w("\n**Pasos manuales:**")
                for m in h["manual"]:
                    w(f"- {m}")
            if h.get("hardening_res"):
                w("\n**Corregir con tus scripts de hardening:**")
                for x in h["hardening_res"]:
                    w(f"- {x['tema']}: `{x['ref']}`")
            w("")

    w("\n## Anexo: estadisticas\n")
    w(f"- Inicios de sesion fallidos: {info.get('fallidos_total', 0)}")
    if info.get("fallidos_top_ip"):
        w("- Top IPs con fallos: " + ", ".join(f"{ip} ({n})" for ip, n in info["fallidos_top_ip"]))
    if info.get("fallidos_top_usuario"):
        w("- Top usuarios con fallos: " + ", ".join(f"{u} ({n})" for u, n in info["fallidos_top_usuario"]))
    if info.get("rdp_sesiones"):
        w("- Sesiones RDP (usuario, IP): " + ", ".join(f"{u}@{ip} ({n})" for (u, ip), n in info["rdp_sesiones"]))
    if info.get("ultimo_parche"):
        w(f"- Ultimo parche instalado: {info['ultimo_parche']}")
    if info.get("archivos_vacios"):
        w(f"- Archivos sin eventos: {', '.join(info['archivos_vacios'])}")
    return "\n".join(out) + "\n"


def detectar_carpeta(info):
    t = info.get("sistema", "")
    m = re.search(r"detectado como (WS\d{4})", t)
    if m:
        return m.group(1)
    v = re.search(r"\b(\d+)\.(\d+)\.(\d{4,5})\b", t)
    if v:
        ma, mi, b = int(v.group(1)), int(v.group(2)), int(v.group(3))
        if ma == 6 and mi <= 1:
            return "WS2008"
        if ma == 6:
            return "WS2012"
        return "WS2016" if b < 17763 else "WS2019"
    return "?"


def resolver_hardening(H, carpeta):
    try:
        mapa = json.load(open(os.path.join(RAIZ, "references", "hardening_map.json"), encoding="utf-8"))
    except Exception:
        mapa = {}
    alias = mapa.get("_versiones", {})
    for h in H.items:
        res = []
        for clave in h["hardening"]:
            e = mapa.get(clave)
            if not e:
                continue
            ref = e.get(carpeta) or e.get(alias.get(carpeta, ""), "") or e.get("todas", "")
            if ref:
                nota = f" (no hay guia {carpeta}; referencia de {alias[carpeta]})" if carpeta in alias and not e.get(carpeta) and e.get(alias[carpeta]) else ""
                res.append({"tema": e.get("tema", clave), "ref": ref + nota})
        h["hardening_res"] = res


def generar_panel(H, info, origen, ruta_html):
    plantilla = open(os.path.join(AQUI, "_partes", "panel_plantilla.html"), encoding="utf-8").read()
    base_ps = open(os.path.join(AQUI, "_partes", "mitigacion_base.ps1"), encoding="utf-8").read()
    servidor = info.get("servidor") or "SERVIDOR"
    origen_limpio = re.sub(r"[^\w.-]", "_", os.path.basename(origen.rstrip("/\\")))[:120]
    base_ps = (base_ps.replace("{{VERSION}}", VERSION).replace("{{SERVIDOR}}", servidor)
               .replace("{{ORIGEN}}", origen_limpio).replace("{{BASE}}", "C:\\SecHarden"))
    hallazgos = []
    for h in H.items:
        hallazgos.append({
            "sev": h["sev"], "cat": h["cat"], "titulo": h["titulo"], "detalle": h["detalle"],
            "evidencia": [str(x) for x in h["evidencia"]],
            "acciones": h["acciones"], "manual": h["manual"], "hardening": h.get("hardening_res", []),
        })
    datos_panel = {
        "servidor": servidor, "carpeta": info.get("carpeta", "?"), "so": info.get("so", ""),
        "origen": origen_limpio, "generado": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "version": VERSION, "repo": REPO, "hallazgos": hallazgos, "plantilla": base_ps,
    }
    js = json.dumps(datos_panel, ensure_ascii=True).replace("</", "<\\/")
    html = plantilla.replace("/*__DATOS__*/", js)
    with open(ruta_html, "w", encoding="utf-8") as f:
        f.write(html)
    return sum(len(h["acciones"]) for h in H.items)


def preparar(origen):
    if os.path.isdir(origen):
        return origen, None
    if zipfile.is_zipfile(origen):
        tmp = tempfile.mkdtemp(prefix="eventos_")
        with zipfile.ZipFile(origen) as z:
            for m in z.infolist():
                destino = os.path.realpath(os.path.join(tmp, m.filename.replace("\\", "/")))
                if not destino.startswith(os.path.realpath(tmp) + os.sep):
                    continue  # proteccion contra rutas maliciosas en el zip
                if m.is_dir():
                    os.makedirs(destino, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(destino), exist_ok=True)
                with z.open(m) as src, open(destino, "wb") as dst:
                    dst.write(src.read())
        # si el zip trae una carpeta raiz unica, entrar
        hijos = [h for h in os.listdir(tmp) if not h.startswith("__MACOSX")]
        if len(hijos) == 1 and os.path.isdir(os.path.join(tmp, hijos[0])) and hijos[0] != "estado":
            return os.path.join(tmp, hijos[0]), tmp
        return tmp, tmp
    sys.exit(f"No es un zip ni una carpeta: {origen}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("origen", help="zip o carpeta generada por recolectar_eventos.ps1")
    ap.add_argument("--out", help="ruta del informe .md (por defecto, al lado del zip)")
    ap.add_argument("--panel", help="ruta del panel HTML de mitigacion (por defecto, al lado del zip)")
    ap.add_argument("--sin-panel", action="store_true", help="no generar el panel de mitigacion")
    ap.add_argument("--version", action="version", version=f"analisis-eventos-windows {VERSION}")
    a = ap.parse_args()

    base, _tmp = preparar(a.origen)
    H, info = Hallazgos(), {}
    regla_cobertura(base, H, info)
    regla_borrado_logs(base, H)
    regla_politica_auditoria(base, H)
    regla_fuerza_bruta(base, H, info)
    regla_logons_remotos(base, H, info)
    regla_cuentas(base, H)
    regla_servicios_tareas(base, H, info)
    regla_defender(base, H)
    regla_comandos(base, H)
    regla_sistema(base, H)
    regla_winrm_ssh_smb(base, H)
    regla_eventos_extra(base, H)
    regla_estado(base, H, info)
    regla_configuracion(base, H, info)
    regla_estado_moderno(base, H)
    H.items.sort(key=lambda h: ORDEN[h["sev"]])

    t = info.get("sistema", "")
    m = re.search(r"Servidor:\s*([\w.-]{1,63})", t)
    info["servidor"] = m.group(1) if m else re.sub(r"^eventos_|_\d{8}_\d{4}.*$", "", os.path.basename(a.origen.rstrip("/\\")))
    if not re.fullmatch(r"[\w.-]{1,63}", info["servidor"] or ""):
        info["servidor"] = "SERVIDOR"
    m = re.search(r"SO:\s*(.*)", t)
    info["so"] = m.group(1).strip() if m else ""
    info["carpeta"] = detectar_carpeta(info)
    resolver_hardening(H, info["carpeta"])

    md = informe(base, H, info, a.origen)
    raiz_salida = os.path.splitext(a.origen.rstrip("/\\"))[0]
    out = a.out or (raiz_salida + "_informe.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    print(f"\n[Informe guardado en {out}]")
    if not a.sin_panel:
        ruta_panel = a.panel or os.path.join(os.path.dirname(os.path.abspath(raiz_salida)), f"panel_{info['servidor']}.html")
        n = generar_panel(H, info, a.origen, ruta_panel)
        print(f"[Panel de mitigacion ({n} correcciones posibles): {ruta_panel}]")
    print(f"[Datos extraidos en {base}]")


if __name__ == "__main__":
    main()
