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
import os
import re
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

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

    def add(self, sev, categoria, titulo, detalle="", evidencia=None):
        self.items.append({
            "sev": sev, "cat": categoria, "titulo": titulo,
            "detalle": detalle, "evidencia": evidencia or [],
        })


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


def regla_borrado_logs(base, H):
    ev = []
    for f in ("seg_cambios_criticos.csv", "sis_servicios_reinicios.csv"):
        for r in leer_csv(base, f) or []:
            if r["Id"] in ("1102", "104"):
                d = datos(r)
                quien = d.get("SubjectUserName") or d.get("SubjectUserName".lower()) or ""
                ev.append(f"{r['TimeCreated']} Id {r['Id']} {r['LogName']} usuario={quien or '?'} {corto(r.get('Message'), 120)}")
    if ev:
        H.add("ALTA", "Antiforense", f"Se borraron registros de eventos ({len(ev)} veces)",
              "Borrar logs es una tecnica tipica para ocultar actividad. Confirmar si fue mantenimiento planificado.",
              ev[:20])


def regla_politica_auditoria(base, H):
    ev = [r for r in leer_csv(base, "seg_cambios_criticos.csv") or [] if r["Id"] == "4719"]
    if ev:
        H.add("ALTA", "Antiforense", f"Cambios en la politica de auditoria ({len(ev)})",
              "Alguien modifico que se audita. Puede ser legitimo (GPO) o para cegar el registro.",
              [f"{r['TimeCreated']} {corto(r.get('Message'), 160)}" for r in ev[:15]])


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

    ev_pub, ev_int = [], []
    for ip, n in por_ip.most_common():
        if ip in ("-", "", "127.0.0.1", "::1"):
            continue
        nu = len(usuarios_por_ip[ip])
        linea = f"{ip}: {n} intentos fallidos contra {nu} usuario(s) distintos"
        if es_publica(ip) and n >= 10:
            ev_pub.append(linea)
        elif n >= 50 or nu >= 10:
            ev_int.append(linea)
    if ev_pub:
        H.add("ALTA", "Fuerza bruta", "Intentos de inicio de sesion fallidos desde IPs de Internet",
              "El servidor esta expuesto a Internet y recibe intentos de adivinar contrasenas. "
              "Si es RDP/SMB expuesto directo, es el vector de entrada mas comun del ransomware.",
              ev_pub[:25])
    if ev_int:
        H.add("MEDIA", "Fuerza bruta", "Muchos fallos desde IPs internas (posible equipo infectado o password spraying)",
              "Muchos usuarios distintos desde una misma IP indica spraying. Un solo usuario con muchos fallos "
              "suele ser una credencial vieja guardada en un servicio o tarea.", ev_int[:25])
    info["_ips_con_fallos"] = {ip for ip, n in por_ip.items() if n >= 10}

    # Usuarios bloqueados
    bloq = [r for r in leer_csv(base, "seg_cuentas_y_grupos.csv") or [] if r["Id"] == "4740"]
    if bloq:
        c = collections.Counter(datos(r).get("TargetUserName", "?") for r in bloq)
        H.add("MEDIA", "Fuerza bruta", f"Cuentas bloqueadas por intentos fallidos ({len(bloq)} eventos)",
              "", [f"{u}: {n} bloqueos" for u, n in c.most_common(15)])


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
              [f"{u} desde {ip}: {n} veces" for (u, ip), n in rdp_pub.most_common(25)])
    if red_pub:
        H.add("ALTA", "Acceso remoto", "Inicios de sesion de red (SMB/WinRM/IIS) exitosos desde IPs de Internet",
              "LogonType 3 = red, 8 = texto plano (IIS basic auth, FTP). Desde Internet suele indicar "
              "exposicion indebida.",
              [f"{u} desde {ip} (tipo {lt}): {n}" for (u, ip, lt), n in red_pub.most_common(25)])
    if exito_tras_fallos:
        H.add("ALTA", "Fuerza bruta", "Inicios de sesion EXITOSOS desde IPs que tambien tuvieron muchos fallos",
              "Patron clasico de contrasena adivinada. Verificar el orden temporal en los CSV: si los "
              "fallos van antes del exito, tratar la cuenta como comprometida.",
              [f"{u} desde {ip} (tipo {lt}): {n} exitos" for (u, ip, lt), n in exito_tras_fallos.most_common(20)])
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
              "", [f"{u} desde {ip}: {n}" for (u, ip), n in pub.most_common(20)])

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
              [f"{ip}: {n}" for ip, n in c131.most_common(15)])


def regla_cuentas(base, H):
    rows = leer_csv(base, "seg_cuentas_y_grupos.csv") or []
    alta, media = [], []
    for r in rows:
        d = datos(r)
        i = r["Id"]
        actor = d.get("SubjectUserName", "?")
        objetivo = d.get("TargetUserName", "?")
        miembro = d.get("MemberName") or d.get("MemberSid") or "?"
        t = r["TimeCreated"]
        if i == "4720":
            alta.append(f"{t} cuenta CREADA: {objetivo} (por {actor})")
        elif i == "4726":
            media.append(f"{t} cuenta ELIMINADA: {objetivo} (por {actor})")
        elif i in ("4728", "4732", "4756"):
            linea = f"{t} {miembro} AGREGADO al grupo {objetivo} (por {actor})"
            (alta if grupo_privilegiado(objetivo) else media).append(linea)
        elif i in ("4729", "4733", "4757"):
            media.append(f"{t} {miembro} quitado del grupo {objetivo} (por {actor})")
        elif i == "4724":
            if actor.lower() != objetivo.lower():
                media.append(f"{t} contrasena de {objetivo} RESETEADA por {actor}")
        elif i == "4722":
            media.append(f"{t} cuenta HABILITADA: {objetivo} (por {actor})")
        elif i == "4781":
            media.append(f"{t} cuenta RENOMBRADA: {d.get('OldTargetUserName', '?')} -> {d.get('NewTargetUserName', '?')} (por {actor})")
        elif i == "4794":
            alta.append(f"{t} intento de cambiar la contrasena DSRM (por {actor})")
    if alta:
        H.add("ALTA", "Cuentas", "Cuentas creadas o agregadas a grupos privilegiados",
              "Crear un usuario o meterlo en Administradores / Escritorio remoto es como los atacantes "
              "aseguran su permanencia. Validar cada linea con el responsable.", alta[:40])
    if media:
        H.add("MEDIA", "Cuentas", "Otros cambios en cuentas y grupos", "", media[:40])


def es_ruta_sospechosa(s):
    return bool(s) and bool(RUTAS_SOSPECHOSAS.search(s) or RE_SOSPECHOSO.search(s))


def regla_servicios_tareas(base, H, info):
    nuevos, sosp = [], []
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
            else:
                nuevos.append(linea)
    if sosp:
        H.add("ALTA", "Persistencia", "Servicios instalados con rutas o nombres sospechosos",
              "Servicios desde carpetas temporales, con cmd/powershell en la ruta, nombres aleatorios o "
              "PsExec son tipicos de movimiento lateral y malware.", sosp[:25])
    if nuevos:
        H.add("INFO", "Persistencia", f"Servicios instalados en el periodo ({len(nuevos)})",
              "Confirmar que correspondan a software instalado a proposito.", nuevos[:30])

    tareas = []
    for r in leer_csv(base, "seg_cambios_criticos.csv") or []:
        if r["Id"] in ("4698", "4702"):
            d = datos(r)
            contenido = d.get("TaskContent", "")
            cmd = " ".join(re.findall(r"<(?:Command|Arguments)>(.*?)</(?:Command|Arguments)>", contenido, re.S))
            linea = f"{r['TimeCreated']} {'CREADA' if r['Id']=='4698' else 'MODIFICADA'} {d.get('TaskName','?')} por {d.get('SubjectUserName','?')}: {corto(cmd, 160)}"
            tareas.append((es_ruta_sospechosa(cmd), linea))
    for r in leer_csv(base, "tareas_programadas.csv") or []:
        if r["Id"] == "106":
            d = datos(r)
            tareas.append((False, f"{r['TimeCreated']} REGISTRADA {d.get('TaskName','?')} por {d.get('UserContext','?')}"))
    s = [l for x, l in tareas if x]
    n = [l for x, l in tareas if not x]
    if s:
        H.add("ALTA", "Persistencia", "Tareas programadas creadas con comandos sospechosos", "", s[:20])
    if n:
        H.add("INFO", "Persistencia", f"Tareas programadas creadas/modificadas en el periodo ({len(n)})", "", n[:25])


def regla_defender(base, H):
    rows = (leer_csv(base, "defender.csv") or []) + (leer_csv(base, "antimalware_legacy.csv") or [])
    det, apag, excl, asr = [], [], [], []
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
        elif i in ("5001", "5010", "5012"):
            apag.append(f"{r['TimeCreated']} Id {i} {corto(m, 140)}")
        elif i == "5007" and re.search(r"exclusion", m, re.I):
            excl.append(f"{r['TimeCreated']} {corto(m, 260)}")
    if det:
        H.add("ALTA", "Malware", f"Detecciones de Defender ({len(det)})",
              "Ver si fueron remediadas (1117) o fallo la remediacion (1118/1119). Herramientas como "
              "Mimikatz, Cobalt Strike, PsExec o webshells son indicio fuerte de intrusion.", det[:30])
    if apag:
        H.add("ALTA", "Antiforense", "Defender fue desactivado (proteccion en tiempo real o antispyware)", "", apag[:20])
    if excl:
        H.add("ALTA", "Antiforense", "Se agregaron o cambiaron exclusiones de Defender",
              "Los atacantes agregan exclusiones para que su herramienta no sea detectada.", excl[:20])
    if asr:
        H.add("MEDIA", "Malware", f"Reglas ASR / proteccion de red de Defender actuaron ({len(asr)})",
              "Defender bloqueo o audito un comportamiento tipico de malware (macros, scripts ofuscados, robo de "
              "credenciales de LSASS, conexiones a dominios maliciosos). Revisar el proceso de origen.", asr[:25])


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
              "Revisar dominios desconocidos.", [f"{u} ({n})" for u, n in urls.most_common(20)])

    # Cambios de reglas de firewall
    fw = leer_csv(base, "firewall_cambios.csv") or []
    malas, agregadas, perfil = [], collections.Counter(), []
    for r in fw:
        d = datos(r)
        app = d.get("ApplicationPath", "")
        mod = d.get("ModifyingApplication", "")
        if r["Id"] in ("2004", "2097", "2005", "2099"):
            agregadas[f"{d.get('RuleName', '?')} (por {os.path.basename(mod.replace(chr(92), '/')) or '?'})"] += 1
            if es_ruta_sospechosa(app) or es_ruta_sospechosa(mod):
                malas.append(f"{r['TimeCreated']} regla «{d.get('RuleName','?')}» app={app} modificada por {mod}")
        elif r["Id"] in ("2003",):
            m = r.get("Message", "")
            if re.search(r"(Enable Windows (Defender )?Firewall|Habilitar Firewall).*?(No|False)", m, re.I | re.S):
                perfil.append(f"{r['TimeCreated']} {corto(m, 200)}")
    if malas:
        H.add("ALTA", "Exposicion", "Reglas de firewall creadas por programas o para programas en rutas sospechosas", "", malas[:15])
    if perfil:
        H.add("ALTA", "Exposicion", "Se desactivo un perfil del firewall durante el periodo", "", perfil[:10])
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
              [f"{r['TimeCreated']} {corto(r.get('Message') or r.get('Datos'), 260)}" for r in (graves or wmi)[:15]])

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
              "Antes de deshabilitar SMB1 hay que migrar estos equipos.", [f"{k}: {n}" for k, n in clientes.most_common(15)])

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
              "seguridad o desactivacion de defensas. Revisar el texto completo en el CSV.", sosp[:40])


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
        H.add("ALTA", "Antiforense", "Servicios de seguridad o respaldo pasados a Deshabilitado", "", cambios_inicio[:15])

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
                  [f"{ip}: {n}" for ip, n in fall.most_common(15)])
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
              "No recibe parches. Priorizar migracion o aislar en red y limitar accesos (ver carpetas WS20xx del proyecto).")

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
            H.add("MEDIA", "Parches", f"El ultimo parche instalado es del {ult:%Y-%m-%d} (mas de 90 dias)", "")

    # Usuarios locales
    for r in leer_csv(e, "usuarios_locales.csv") or []:
        nombre = r.get("Name", "")
        deshab = (r.get("Disabled") or r.get("Enabled") or "").lower()
        habilitada = (deshab == "false") if "Disabled" in r else (deshab == "true")
        if habilitada and nombre.lower() in ("guest", "invitado"):
            H.add("ALTA", "Cuentas", f"La cuenta {nombre} esta habilitada", "")
        if habilitada and (r.get("PasswordRequired") or "").lower() == "false":
            H.add("ALTA", "Cuentas", f"La cuenta {nombre} esta habilitada y no requiere contrasena", "")

    adm = leer_txt(e, "admins_locales.txt")
    if adm:
        miembros = [l.strip() for l in adm.splitlines()
                    if l.strip() and not re.match(r"^(alias|nombre de alias|comment|comentario|members|miembros|-+|the command|se ha completado|el comando)", l.strip(), re.I)]
        info["admins_locales"] = miembros
        H.add("INFO", "Cuentas", f"Miembros del grupo Administradores local ({len(miembros)})",
              "Validar que cada uno tenga que estar ahi.", miembros[:40])
    for f in ("domain_admins.txt", "domain_admins_es.txt", "enterprise_admins.txt"):
        tx = leer_txt(e, f)
        if tx and not re.search(r"(no se encuentra|could not be found|error)", tx, re.I):
            H.add("INFO", "Cuentas", f"Contenido de {f}", "", [l for l in tx.splitlines() if l.strip()][:30])

    # Servicios actuales
    sosp = []
    cuentas_usuario = []
    for r in leer_csv(e, "servicios.csv") or []:
        ruta = r.get("PathName") or ""
        if es_ruta_sospechosa(ruta) and not re.search(r"\\windows\\system32\\svchost\.exe", ruta, re.I):
            sosp.append(f"{r.get('Name')} [{r.get('State')}/{r.get('StartMode')}] -> {ruta}")
        sn = (r.get("StartName") or "").lower()
        if sn and not re.search(r"(localsystem|nt authority|nt service|localservice|networkservice|^$)", sn):
            cuentas_usuario.append(f"{r.get('Name')} corre como {r.get('StartName')}")
    if sosp:
        H.add("ALTA", "Persistencia", "Servicios configurados actualmente con rutas sospechosas", "", sosp[:25])
    if cuentas_usuario:
        H.add("INFO", "Cuentas", "Servicios que corren con cuentas de usuario",
              "Sus contrasenas quedan guardadas en el servidor y suelen ser objetivo de robo de credenciales.",
              cuentas_usuario[:20])

    # Procesos en ejecucion
    ps = []
    for r in leer_csv(e, "procesos.csv") or []:
        ruta = r.get("ExecutablePath") or ""
        cl = r.get("CommandLine") or ""
        if (ruta and RUTAS_SOSPECHOSAS.search(ruta)) or RE_SOSPECHOSO.search(cl):
            ps.append(f"PID {r.get('ProcessId')} {r.get('Name')} {corto(cl or ruta, 200)}")
    if ps:
        H.add("ALTA", "Ejecucion", "Procesos en ejecucion desde rutas sospechosas o con comandos sospechosos",
              "Ojo: algunos instaladores y apps legitimas corren desde AppData. Verificar firma y origen.", ps[:25])

    # Inicio automatico
    ini = []
    for r in leer_csv(e, "inicio_automatico.csv") or []:
        c = r.get("Comando") or ""
        if es_ruta_sospechosa(c):
            ini.append(f"{r.get('Origen')} | {r.get('Nombre')} -> {corto(c, 180)}")
    if ini:
        H.add("ALTA", "Persistencia", "Programas de inicio automatico sospechosos", "", ini[:20])

    # Tareas programadas (texto schtasks)
    st = leer_txt(e, "tareas_programadas_lista.txt") or ""
    bloques = re.split(r"\r?\n\s*\r?\n", st)
    tsos = []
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
    if tsos:
        H.add("ALTA", "Persistencia", "Tareas programadas (no Microsoft) con comandos sospechosos",
              "", sorted(set(tsos))[:25])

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
              sorted(remotas))
    if ataque:
        H.add("ALTA", "Ejecucion", "Herramientas de ataque / escaneo / bypass instaladas", "", sorted(ataque))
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
        H.add("INFO", "Exposicion", f"Carpetas compartidas ({len(sh)})", "Revisar permisos de cada una.", sh[:30])

    # Firewall
    fw = leer_txt(e, "firewall.txt") or ""
    if re.search(r"(State|Estado)\s+(OFF|DESACTIVAD[OA]|Inactivo)", fw, re.I):
        H.add("ALTA", "Exposicion", "Al menos un perfil del Firewall de Windows esta APAGADO", "",
              [l.strip() for l in fw.splitlines() if re.search(r"(perfil|profile|state|estado)", l, re.I)][:12])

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
              [f"{p} ({n})" for p, n in sorted(escucha.items())])
    if publicas:
        H.add("INFO", "Exposicion", f"Conexiones establecidas con IPs de Internet ({len(publicas)})",
              "Cruzar el PID con tasklist.txt para saber que programa las abre. Buscar destinos o programas raros.",
              [f"{ip}:{port} PID {pid}" for (ip, port, pid), _ in publicas.most_common(30)])

    # Defender estado / exclusiones
    for r in leer_csv(e, "defender_estado.csv") or []:
        if (r.get("RealTimeProtectionEnabled") or "").lower() == "false" or (r.get("AntivirusEnabled") or "").lower() == "false":
            H.add("ALTA", "Antiforense", "Defender: antivirus o proteccion en tiempo real DESACTIVADOS ahora mismo", "", [str(r)])
    for r in leer_csv(e, "defender_exclusiones.csv") or []:
        ex = [f"{k}: {v}" for k, v in r.items() if v and v.strip()]
        if ex:
            H.add("MEDIA", "Antiforense", "Defender tiene exclusiones configuradas",
                  "Confirmar que cada exclusion sea necesaria. Exclusiones amplias (C:\\, C:\\Users, .exe, .ps1) son muy peligrosas.", ex)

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
              "Sin esto no quedan rastros de esas acciones. Activarlas por GPO o con auditpol.")

    # Tamano de logs
    for r in leer_csv(e, "tamano_logs.csv") or []:
        try:
            mb = int(r.get("MaximumSizeInBytes") or 0) / 1048576
        except Exception:
            continue
        if r.get("LogName") == "Security" and 0 < mb < 128:
            H.add("MEDIA", "Cobertura", f"El registro de Seguridad es chico ({mb:.0f} MB)",
                  "Se sobrescribe rapido y se pierde historial. Recomendado: 1 GB o mas, o reenviar a un SIEM.")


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
              "y expone a vulnerabilidades como BlueKeep en 2008/2008 R2.")
    if rdp_on and c.get("RDP_Puerto") and c.get("RDP_Puerto") != "3389":
        H.add("INFO", "Exposicion", f"RDP escucha en un puerto no estandar ({c.get('RDP_Puerto')})", "Reduce ruido de escaneos pero no es una proteccion real.")

    wd = num("WDigest_UseLogonCredential")
    if wd == 1:
        H.add("ALTA", "Credenciales", "WDigest guarda contrasenas en texto claro en memoria (UseLogonCredential=1)",
              "Los atacantes activan esto para robar contrasenas con Mimikatz. En sistemas modernos viene apagado; si esta en 1 alguien lo cambio.")
    elif wd is None and es_2008:
        H.add("MEDIA", "Credenciales", "WDigest probablemente guarda contrasenas en texto claro (2008/2008 R2 sin configurar)",
              "En 2008 / 2008 R2 viene activado por defecto. Instalar KB2871997 y poner UseLogonCredential=0.")
    if num("LSA_RunAsPPL") != 1:
        H.add("INFO", "Credenciales", "LSASS no corre como proceso protegido (RunAsPPL)",
              "Activarlo dificulta el robo de credenciales de memoria (2012 R2 en adelante).")
    lm = num("LSA_LmCompatibilityLevel")
    if lm is not None and lm < 3:
        H.add("MEDIA", "Credenciales", f"Autenticacion NTLM debil permitida (LmCompatibilityLevel={lm})",
              "Valores menores a 3 permiten LM/NTLMv1, que se rompen facil. Recomendado 5.")
    if num("LSA_NoLMHash") == 0:
        H.add("MEDIA", "Credenciales", "Se guardan hashes LM de las contrasenas (NoLMHash=0)", "")
    if num("UAC_EnableLUA") == 0:
        H.add("MEDIA", "Configuracion", "UAC esta desactivado (EnableLUA=0)", "")
    if num("UAC_LocalAccountTokenFilterPolicy") == 1:
        H.add("MEDIA", "Credenciales", "Las cuentas locales tienen privilegios completos por red (LocalAccountTokenFilterPolicy=1)",
              "Facilita movimiento lateral con pass-the-hash usando el administrador local. Usar LAPS.")

    shell = c.get("Winlogon_Shell", "")
    if shell and shell.lower().strip() not in ("explorer.exe", "c:\\windows\\explorer.exe"):
        H.add("ALTA", "Persistencia", f"El shell de Windows fue modificado: {shell}",
              "Winlogon\\Shell deberia ser explorer.exe. Otro valor es una tecnica de persistencia (salvo servidores Core: cmd.exe / sconfig).")
    ui = c.get("Winlogon_Userinit", "")
    if ui and not re.fullmatch(r"(c:\\windows\\system32\\)?userinit\.exe,?", ui.strip().lower()):
        H.add("ALTA", "Persistencia", f"Userinit fue modificado: {ui}", "Deberia ser solo C:\\Windows\\system32\\userinit.exe,")
    if c.get("Winlogon_AutoAdminLogon") == "1" and c.get("Winlogon_DefaultPassword_Existe", "").lower() == "true":
        H.add("ALTA", "Credenciales", "Inicio de sesion automatico con contrasena guardada en el registro en texto claro",
              "Cualquiera con acceso de lectura al registro obtiene esa contrasena. Quitar DefaultPassword.")

    puertas = []
    for k, v in c.items():
        if k.startswith("IFEO_Debugger_") and v:
            puertas.append(f"{k.replace('IFEO_Debugger_', '')} -> Debugger={v}")
    tam_cmd = {c.get("Tamano_cmd.exe"), c.get("Tamano_explorer.exe"), c.get("Tamano_powershell.exe")} - {"", None}
    for k, v in c.items():
        if k.startswith("Tamano_") and k not in ("Tamano_cmd.exe", "Tamano_explorer.exe", "Tamano_powershell.exe") and v in tam_cmd:
            puertas.append(f"{k.replace('Tamano_', '')} tiene el mismo tamano que cmd/explorer/powershell (posible reemplazo)")
    if puertas:
        H.add("ALTA", "Persistencia", "Puerta trasera en herramientas de accesibilidad (Sticky Keys / Utilman)",
              "Permite abrir una consola como SYSTEM desde la pantalla de inicio de sesion sin contrasena. Indicio fuerte de intrusion.",
              puertas)

    smb1 = c.get("SMB1_Registro", "")
    smb_cfg = leer_csv(e, "smb_config.csv") or []
    smb1_on = (smb_cfg and (smb_cfg[0].get("EnableSMB1Protocol") or "").lower() == "true") or \
              (not smb_cfg and es_2008 and smb1 != "0")
    if smb1_on:
        H.add("MEDIA", "Exposicion", "SMB1 esta habilitado en el servidor",
              "Protocolo obsoleto explotado por WannaCry/NotPetya. Deshabilitarlo si ningun equipo viejo lo necesita.")


def regla_estado_moderno(base, H):
    """Archivos que solo generan los recolectores de 2012 / 2016 / 2019."""
    e = os.path.join(base, "estado")
    if not os.path.isdir(e):
        return

    # Tareas con acciones (2012+)
    ts = []
    for r in leer_csv(e, "tareas.csv") or []:
        if (r.get("Ruta") or "").lower().startswith("\\microsoft\\"):
            continue
        acc = r.get("Acciones") or ""
        if es_ruta_sospechosa(acc):
            ts.append(f"{r.get('Ruta')}{r.get('Nombre')} [{r.get('Estado')}] como {r.get('Usuario')}: {corto(acc, 180)}")
    if ts:
        H.add("ALTA", "Persistencia", "Tareas programadas (no Microsoft) con acciones sospechosas", "", ts[:20])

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
            H.add("ALTA", "Exposicion", f"Perfil de firewall {r.get('Name')} DESACTIVADO", "")

    abiertas = []
    for r in leer_csv(e, "firewall_reglas_entrada_abiertas.csv") or []:
        for p in re.split(r"[,\s]+", r.get("Puerto") or ""):
            if p.isdigit() and int(p) in PUERTOS_RIESGOSOS:
                abiertas.append(f"{r.get('Nombre')}: {p} ({PUERTOS_RIESGOSOS[int(p)]}) perfil {r.get('Perfil')}")
    if abiertas:
        H.add("INFO", "Exposicion", "Reglas de firewall que permiten servicios sensibles desde cualquier IP",
              "Limitar el origen (RemoteAddress) a las redes que realmente lo necesitan.", sorted(set(abiertas))[:25])

    perms = []
    for r in leer_csv(e, "recursos_compartidos_permisos.csv") or []:
        cuenta = (r.get("AccountName") or "").lower()
        if re.search(r"(everyone|todos|usuarios autentificados|authenticated users|\\users$|\\usuarios$)", cuenta) and \
                (r.get("AccessControlType") or "").lower() == "allow" and re.search(r"(full|change|total|cambiar)", r.get("AccessRight") or "", re.I):
            perms.append(f"{r.get('Recurso')} ({r.get('Ruta')}): {r.get('AccountName')} = {r.get('AccessRight')}")
    if perms:
        H.add("MEDIA", "Exposicion", "Carpetas compartidas con escritura para todos",
              "Si un equipo se infecta con ransomware, cifra todo lo que pueda escribir en estas carpetas.", perms[:20])

    dns = set()
    for r in leer_csv(e, "dns_cache.csv") or []:
        n = r.get("Entry") or r.get("Name") or ""
        if DOMINIOS_RAROS.search(n):
            dns.add(n)
    if dns:
        H.add("MEDIA", "Exfiltracion", "El servidor resolvio dominios usados para tuneles, descargas o exfiltracion",
              "Ngrok, Cloudflare tunnels, paste/transfer sites, DNS dinamicos, webhooks de Discord/Telegram.", sorted(dns)[:20])

    # Defender (2016+)
    for r in leer_csv(e, "defender_estado.csv") or []:
        if (r.get("IsTamperProtected") or "").lower() == "false":
            H.add("MEDIA", "Antiforense", "Defender sin proteccion contra alteraciones (Tamper Protection)",
                  "Un atacante con permisos de administrador puede apagar Defender facilmente.")
        try:
            if int(r.get("AntivirusSignatureAge") or 0) > 7:
                H.add("MEDIA", "Malware", f"Firmas de Defender desactualizadas ({r.get('AntivirusSignatureAge')} dias)", "")
        except Exception:
            pass
    am = leer_csv(e, "defender_amenazas.csv") or []
    if am:
        fallidas = [r for r in am if (r.get("ActionSuccess") or "").lower() == "false"]
        H.add("ALTA", "Malware", f"Historial de amenazas detectadas por Defender ({len(am)}; {len(fallidas)} sin remediar)",
              "Incluye detecciones anteriores al periodo de los eventos.",
              [f"{r.get('InitialDetectionTime')} {r.get('Amenaza') or r.get('ThreatID')} remediada={r.get('ActionSuccess')} "
               f"usuario={r.get('DomainUser')} {corto(r.get('Recursos'), 140)}" for r in (fallidas + [x for x in am if x not in fallidas])[:25]])
    for r in leer_csv(e, "defender_preferencias.csv") or []:
        apagado = [k for k in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning")
                   if (r.get(k) or "").lower() == "true"]
        if apagado:
            H.add("ALTA", "Antiforense", "Protecciones de Defender desactivadas en la configuracion: " + ", ".join(apagado), "")
    asr = leer_csv(e, "defender_asr.csv")
    if asr is not None and not any((r.get("Accion") or "") == "1" for r in asr):
        H.add("INFO", "Configuracion", "Ninguna regla ASR de Defender esta en modo bloqueo",
              "Las reglas de reduccion de superficie de ataque bloquean tecnicas comunes de ransomware y robo de credenciales. Probarlas primero en modo auditoria (2).")

    rdpu = leer_txt(e, "usuarios_escritorio_remoto.txt")
    if rdpu:
        m = [l.strip() for l in rdpu.splitlines() if l.strip() and not re.match(
            r"^(alias|nombre de alias|comment|comentario|members|miembros|-+|the command|se ha completado|el comando)", l.strip(), re.I)]
        if m:
            H.add("INFO", "Cuentas", f"Miembros de 'Usuarios de escritorio remoto' ({len(m)})", "Validar que cada uno necesite RDP.", m[:30])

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

    md = informe(base, H, info, a.origen)
    out = a.out or (os.path.splitext(a.origen.rstrip("/\\"))[0] + "_informe.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    print(f"\n[Informe guardado en {out}]")
    print(f"[Datos extraidos en {base}]")


if __name__ == "__main__":
    main()
