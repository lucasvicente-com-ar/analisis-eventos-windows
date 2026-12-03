"""
Arma scripts/WS20xx/recolectar_eventos.ps1 a partir de las partes de esta carpeta.

    python3 scripts/_partes/armar.py

Partes:
  00_header        comprobaciones, deteccion de version, carpetas de salida
  10_funciones     Exportar/Convertir/Guardar (compatible PowerShell 2.0)
  20_eventos       eventos comunes a todas las versiones
  21_eventos_2012  eventos que existen desde 2012 (WMI, AppLocker)
  23_eventos_2019  eventos que existen desde 2019 (PowerShell 7, SMB1 audit, LAPS)
  30_estado        estado comun (WMI, registro, comandos clasicos)
  31_estado_2012   cmdlets de red, tareas, firewall y SMB (2012+)
  32_estado_2016   usuarios locales y Defender (2016+)
  33_estado_2019   ASR, preferencias de Defender, OpenSSH (2019+)
  90_zip           compresion con tres metodos de respaldo

Todo debe ser ASCII (sin tildes): PowerShell 2.0 lee los .ps1 sin BOM como ANSI.
"""
import os
V = {
 "WS2008": ("Windows Server 2008 / 2008 R2 (y Windows 7)", "PowerShell 2.0 (viene con 2008 R2; en 2008 SP2 instalar WMF 2.0, KB968930)", 2, ["00_header","10_funciones","20_eventos","30_estado","90_zip"]),
 "WS2012": ("Windows Server 2012 / 2012 R2 (y Windows 8 / 8.1)", "PowerShell 3.0 o superior (viene de fabrica)", 3, ["00_header","10_funciones","20_eventos","21_eventos_2012","30_estado","31_estado_2012","90_zip"]),
 "WS2016": ("Windows Server 2016 (y Windows 10 hasta 1803)", "PowerShell 5.1 (viene de fabrica)", 5, ["00_header","10_funciones","20_eventos","21_eventos_2012","30_estado","31_estado_2012","32_estado_2016","90_zip"]),
 "WS2019": ("Windows Server 2019 / 2022 / 2025 (y Windows 10 1809+ / Windows 11)", "PowerShell 5.1 (viene de fabrica)", 5, ["00_header","10_funciones","20_eventos","21_eventos_2012","23_eventos_2019","30_estado","31_estado_2012","32_estado_2016","33_estado_2019","90_zip"]),
}
aqui=os.path.dirname(os.path.abspath(__file__))
base=os.path.dirname(aqui)
VERSION=open(os.path.join(os.path.dirname(base),"VERSION")).read().strip()
for k,(compat,req,minps,parts) in V.items():
    s="".join(open(os.path.join(aqui,p+".ps1")).read() for p in parts)
    s=s.replace("{{VERSION}}",VERSION).replace("{{CARPETA}}",k).replace("{{COMPAT}}",compat).replace("{{REQUIERE}}",req).replace("{{MINPS}}",str(minps))
    assert "{{" not in s
    bad=[(i,c) for i,c in enumerate(s) if ord(c)>127]
    assert not bad, (k,bad[:5])
    os.makedirs(f"{base}/{k}",exist_ok=True)
    open(f"{base}/{k}/recolectar_eventos.ps1","w",newline="\r\n").write(s)
    print(k, s.count("\n"), "lineas")
