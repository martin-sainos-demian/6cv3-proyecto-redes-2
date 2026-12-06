#!/usr/bin/env python3
"""Coordinación mínima de los módulos: Registro + FTP + eventos SNMP/SMTP.

El registro NUNCA realiza operaciones de red. El gestor coordina las acciones
reales: solo registra un reporte cuando el servidor FTP confirma la subida.
"""

import hashlib
import queue
import threading
from pathlib import Path
from ClienteFTP import ClienteFTP


class GestorPrincipal:
    def __init__(self, registro, max_transferencias=3):
        self.registro = registro
        self.semaforo_ftp = threading.BoundedSemaphore(max_transferencias)
        self.cola_notificaciones = queue.Queue()
        self.cierre = threading.Event()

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

    def resultado_snmp(self, id_dispositivo, disponible, descripcion=""):
        """Punto de entrada futuro de SNMP; encola aviso, no simula SMTP."""
        resultado = self.registro.registrar_resultado_monitoreo(
            id_dispositivo, disponible, descripcion
        )
        if resultado and resultado["evento"]:
            self.cola_notificaciones.put({
                "evento": resultado["evento"],
                "dispositivo": resultado["dispositivo"],
                "incidente": resultado["incidente"],
            })
        return resultado

    def consultar_dns(self, cliente_dns, nombre, tipo="A"):
        """Registra la consulta realmente realizada por ClienteDNS."""
        resultado = cliente_dns.consultar(nombre, tipo)
        self.registro.registrar_consulta_dns(nombre, tipo, resultado)
        return resultado

    def detener(self):
        self.cierre.set()
