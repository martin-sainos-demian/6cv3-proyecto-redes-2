#!/usr/bin/env python3
"""Coordinación central de los módulos: Registro + FTP + SNMP + SMTP + DNS.

El registro NUNCA realiza operaciones de red. El gestor coordina las acciones
reales: solo registra un reporte cuando el servidor FTP confirma la subida y
encola notificaciones reales para el trabajador SMTP.
"""

from datetime import datetime
import hashlib
import os
from pathlib import Path
import queue
import tempfile
import threading

try:
    from ClienteFTP import ClienteFTP
except ImportError:
    ClienteFTP = None


class GestorPrincipal:
    def __init__(self, registro, max_transferencias=3, config_ftp=None,
                 directorio_reportes=None):
        self.registro = registro
        self.semaforo_ftp = threading.BoundedSemaphore(max_transferencias)
        self.cola_notificaciones = queue.Queue()
        self.cierre = threading.Event()
        self.config_ftp = config_ftp
        self.directorio_reportes = Path(directorio_reportes or tempfile.gettempdir())
        self._lock_stats = threading.Lock()
        self._estadisticas_snmp = {}

    def configurar_ftp(self, host, puerto, usuario, contrasena):
        self.config_ftp = {
            "host": host,
            "puerto": int(puerto),
            "usuario": usuario,
            "contrasena": contrasena,
        }

    def registrar_estadisticas_snmp(self, id_dispositivo, estadisticas):
        with self._lock_stats:
            self._estadisticas_snmp[id_dispositivo] = {
                **estadisticas,
                "actualizado": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }

    def obtener_estadisticas_snmp(self, id_dispositivo=None):
        with self._lock_stats:
            if id_dispositivo is not None:
                return self._estadisticas_snmp.get(id_dispositivo)
            return dict(self._estadisticas_snmp)

    def subir_reporte_ftp(self, ruta_local, host, puerto, usuario, contrasena,
                          nombre_remoto=None, id_incidente=None):
        """FTP real (STOR): registra metadatos solo después de respuesta 226."""
        origen = Path(ruta_local)
        if not origen.is_file():
            raise FileNotFoundError(f"No existe el reporte: {origen}")
        remoto = nombre_remoto if nombre_remoto is not None else origen.name
        huella = hashlib.sha256()
        with origen.open("rb") as archivo:
            for bloque in iter(lambda: archivo.read(65536), b""):
                huella.update(bloque)
        with self.semaforo_ftp:
            if self.cierre.is_set():
                raise RuntimeError("La plataforma se está cerrando")
            # Cada transferencia dispone de su propia sesión FTP.
            with ClienteFTP(host, puerto) as ftp:
                ftp.autenticar(usuario, contrasena, exigir_type_i=True)
                cantidad = ftp.subir_archivo(origen, remoto)
            # Solo si STOR terminó sin error queda registrado como disponible.
            return self.registro.registrar_reporte(
                nombre=Path(remoto).name,
                ruta_remota=remoto,
                bytes_transferidos=cantidad,
                sha256=huella.hexdigest(),
                id_incidente=id_incidente,
            )

    def generar_y_subir_reporte_incidente(self, incidente, dispositivo,
                                          estadisticas=None, config_ftp=None):
        """Genera un reporte de incidente, lo sube por FTP y encola aviso SMTP."""
        ftp_cfg = config_ftp or self.config_ftp
        if not ftp_cfg:
            return None

        self.directorio_reportes.mkdir(parents=True, exist_ok=True)
        marca = datetime.now().strftime("%Y%m%d_%H%M%S")
        nombre_archivo = f"incidente_{incidente['id']}_{dispositivo['nombre']}_{marca}.txt"
        nombre_archivo = "".join(c if c.isalnum() or c in "._-" else "_" for c in nombre_archivo)
        ruta_local = self.directorio_reportes / nombre_archivo

        contenido = [
            "REPORTE DE INCIDENTE DE INFRAESTRUCTURA DE RED",
            "================================================",
            f"ID Incidente  : {incidente['id']}",
            f"Fecha y hora  : {incidente['fecha_hora']}",
            f"Tipo          : {incidente['tipo']}",
            f"Dispositivo   : {dispositivo['nombre']} (ID: {dispositivo['id']})",
            f"Dirección IP  : {dispositivo['ip']}",
            f"Tipo equipo   : {dispositivo['tipo']}",
            f"Estado        : {dispositivo['estado']}",
            f"Descripción   : {incidente['descripcion']}",
        ]
        if estadisticas:
            contenido.append(
                f"Tráfico total : IN={estadisticas.get('total_in_octets', 0)} "
                f"OUT={estadisticas.get('total_out_octets', 0)} octetos"
            )
        ruta_local.write_text("\n".join(contenido) + "\n", encoding="utf-8")

        reporte = self.subir_reporte_ftp(
            ruta_local,
            ftp_cfg["host"],
            ftp_cfg["puerto"],
            ftp_cfg["usuario"],
            ftp_cfg["contrasena"],
            nombre_remoto=nombre_archivo,
            id_incidente=incidente["id"],
        )
        self.cola_notificaciones.put({
            "evento": "reporte",
            "dispositivo": dispositivo,
            "incidente": incidente,
            "detalle": f"Reporte '{reporte['nombre']}' almacenado vía FTP ({reporte['bytes_transferidos']} bytes).",
        })
        return reporte

    def resultado_snmp(self, id_dispositivo, disponible, descripcion=""):
        """Registra resultado SNMP, encola aviso SMTP y sube reporte FTP si cae."""
        resultado = self.registro.registrar_resultado_monitoreo(
            id_dispositivo, disponible, descripcion
        )
        if resultado and resultado["evento"]:
            self.cola_notificaciones.put({
                "evento": resultado["evento"],
                "dispositivo": resultado["dispositivo"],
                "incidente": resultado["incidente"],
            })
            if resultado["evento"] == "caido" and resultado["incidente"] and self.config_ftp:
                try:
                    stats = self.obtener_estadisticas_snmp(id_dispositivo)
                    self.generar_y_subir_reporte_incidente(
                        resultado["incidente"], resultado["dispositivo"], estadisticas=stats
                    )
                except Exception:
                    pass
        return resultado

    def notificar_anomalia(self, id_dispositivo, descripcion):
        """Registra una condición anormal de monitoreo y encola aviso SMTP."""
        dispositivo = self.registro.obtener_dispositivo(id_dispositivo)
        if dispositivo is None:
            return None
        incidente = self.registro.registrar_incidente(
            id_dispositivo, "anomalia", descripcion, abierto=True
        )
        self.cola_notificaciones.put({
            "evento": "anomalia",
            "dispositivo": dispositivo,
            "incidente": incidente,
        })
        if self.config_ftp:
            try:
                stats = self.obtener_estadisticas_snmp(id_dispositivo)
                self.generar_y_subir_reporte_incidente(
                    incidente, dispositivo, estadisticas=stats
                )
            except Exception:
                pass
        return incidente

    def consultar_dns(self, cliente_dns, nombre, tipo="A"):
        """Registra la consulta realmente realizada por ClienteDNS."""
        resultado = cliente_dns.consultar(nombre, tipo)
        self.registro.registrar_consulta_dns(nombre, tipo, resultado)
        return resultado

    def detener(self):
        self.cierre.set()
