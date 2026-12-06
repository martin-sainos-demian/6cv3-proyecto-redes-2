#!/usr/bin/env python3
"""Módulo 4: Sistema de notificaciones mediante SMTP.

Implementa un cliente SMTP real con smtplib y EmailMessage, un trabajador
asíncrono que consume la cola de notificaciones de GestorPrincipal y registra
los resultados en Registro, además de un servidor SMTP local ligero para
pruebas de laboratorio sin dependencias externas.
"""

from datetime import datetime
from email.message import EmailMessage
import os
import queue
import smtplib
import socket
import threading

ETIQUETAS_EVENTO = {
    "caido": "Dispositivo sin respuesta",
    "recuperado": "Dispositivo recuperado",
    "anomalia": "Condición anormal de monitoreo",
    "reporte": "Reporte de incidentes generado",
}


class ClienteSMTP:
    """Cliente SMTP real para envío de notificaciones de incidentes."""

    def __init__(
        self,
        host=None,
        puerto=None,
        usuario=None,
        contrasena=None,
        remitente=None,
        usar_tls=False,
        usar_ssl=False,
        timeout=10.0,
    ):
        self.host = host or os.getenv("SMTP_HOST", "0.0.0.0")
        self.puerto = int(puerto if puerto is not None else os.getenv("SMTP_PORT", "63212"))
        self.usuario = usuario if usuario is not None else os.getenv("SMTP_USER", "")
        self.contrasena = contrasena if contrasena is not None else os.getenv("SMTP_PASSWORD", "")
        self.remitente = remitente or os.getenv("SMTP_FROM", "monitoreo@laboratorio.local")
        self.usar_tls = usar_tls
        self.usar_ssl = usar_ssl
        self.timeout = timeout

    def construir_mensaje(self, destinatario, evento, dispositivo, incidente=None,
                          detalle_extra=""):
        """Construye el correo con dispositivo, fecha/hora, tipo y descripción."""
        etiqueta = ETIQUETAS_EVENTO.get(evento, f"Evento de red ({evento})")
        nombre_disp = (dispositivo or {}).get("nombre", "Desconocido")
        ip_disp = (dispositivo or {}).get("ip", "N/A")
        tipo_disp = (dispositivo or {}).get("tipo", "N/A")
        estado_disp = (dispositivo or {}).get("estado", "N/A")
        fecha_hora = (incidente or {}).get("fecha_hora") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        tipo_incidente = (incidente or {}).get("tipo") or evento
        descripcion = (
            (incidente or {}).get("descripcion")
            or detalle_extra
            or "Se detectó un evento en el monitoreo de la infraestructura."
        )

        msg = EmailMessage()
        msg["Subject"] = f"[Plataforma Red] {etiqueta}: {nombre_disp} ({ip_disp})"
        msg["From"] = self.remitente
        msg["To"] = destinatario

        cuerpo = (
            f"Notificación automática de monitoreo de infraestructura\n"
            f"======================================================\n\n"
            f"Tipo de incidente : {tipo_incidente} ({etiqueta})\n"
            f"Fecha y hora      : {fecha_hora}\n\n"
            f"Información del dispositivo:\n"
            f"  - Nombre        : {nombre_disp}\n"
            f"  - Dirección IP  : {ip_disp}\n"
            f"  - Tipo          : {tipo_disp}\n"
            f"  - Estado actual : {estado_disp}\n\n"
            f"Descripción de la situación detectada:\n"
            f"  {descripcion}\n"
        )
        if detalle_extra and detalle_extra != descripcion:
            cuerpo += f"\nDetalle adicional:\n  {detalle_extra}\n"

        msg.set_content(cuerpo)
        return msg

    def enviar_notificacion(self, destinatario, evento, dispositivo,
                            incidente=None, detalle_extra=""):
        """Envía el correo por SMTP real (EHLO -> MAIL FROM -> RCPT TO -> DATA -> QUIT)."""
        msg = self.construir_mensaje(
            destinatario, evento, dispositivo, incidente, detalle_extra
        )
        clase_smtp = smtplib.SMTP_SSL if self.usar_ssl else smtplib.SMTP
        with clase_smtp(self.host, self.puerto, timeout=self.timeout) as smtp:
            smtp.ehlo()
            if self.usar_tls and not self.usar_ssl:
                smtp.starttls()
                smtp.ehlo()
            if self.usuario and self.contrasena:
                smtp.login(self.usuario, self.contrasena)
            smtp.send_message(msg)
        return msg["Subject"]


# ---------------------------------------------------------------------------
# Trabajador SMTP conectado a GestorPrincipal.cola_notificaciones
# ---------------------------------------------------------------------------

class TrabajadorSMTP:
    """Consume cola_notificaciones y envía alertas por SMTP real."""

    def __init__(self, gestor, cliente_smtp=None, destinatario=None):
        self.gestor = gestor
        self.registro = gestor.registro
        self.cliente = cliente_smtp or ClienteSMTP()
        self.destinatario = destinatario or os.getenv("SMTP_TO", "admin@laboratorio.local")
        self._hilo = None

    def procesar_uno(self, item):
        evento = item.get("evento", "evento")
        dispositivo = item.get("dispositivo")
        incidente = item.get("incidente")
        detalle_extra = item.get("detalle", "")

        # Si el evento es "recuperado" y no trae incidente, buscar el último incidente del dispositivo
        id_incidente = (incidente or {}).get("id")
        if id_incidente is None and dispositivo is not None:
            for inc in self.registro.listar_incidentes():
                if inc["id_dispositivo"] == dispositivo["id"]:
                    id_incidente = inc["id"]
                    break

        try:
            asunto = self.cliente.enviar_notificacion(
                self.destinatario, evento, dispositivo, incidente, detalle_extra
            )
            if id_incidente is not None:
                self.registro.registrar_notificacion(
                    id_incidente, self.destinatario, "enviado", asunto
                )
            return True
        except Exception as exc:
            if id_incidente is not None:
                self.registro.registrar_notificacion(
                    id_incidente, self.destinatario, "fallido", str(exc)
                )
            return False

    def iniciar(self):
        self._hilo = threading.Thread(target=self._bucle, daemon=True, name="TrabajadorSMTP")
        self._hilo.start()

    def _bucle(self):
        while not self.gestor.cierre.is_set() or not self.gestor.cola_notificaciones.empty():
            try:
                item = self.gestor.cola_notificaciones.get(timeout=0.3)
            except queue.Empty:
                continue
            try:
                self.procesar_uno(item)
            finally:
                self.gestor.cola_notificaciones.task_done()

    def detener(self):
        if self._hilo is not None:
            self._hilo.join(timeout=3.0)


# ---------------------------------------------------------------------------
# Servidor SMTP local ligero para laboratorio y pruebas
# ---------------------------------------------------------------------------

class ServidorSMTPLocal:
    """Servidor SMTP TCP mínimo (RFC 5321) para pruebas locales sin relay externo."""

    def __init__(self, host="0.0.0.0", puerto=63212):
        self.host = host
        self.puerto = puerto
        self._cierre = threading.Event()
        self._sock = None
        self._hilo = None
        self._lock = threading.Lock()
        self.mensajes_recibidos = []

    def iniciar(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.puerto))
        self._sock.listen(16)
        self._sock.settimeout(0.3)
        self.puerto = self._sock.getsockname()[1]
        self._hilo = threading.Thread(target=self._aceptar, daemon=True, name="ServidorSMTPLocal")
        self._hilo.start()
        return self.puerto

    def _aceptar(self):
        while not self._cierre.is_set():
            try:
                cli, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._atender, args=(cli,), daemon=True).start()

    def _atender(self, cli):
        with cli:
            cli.settimeout(5.0)
            cli.sendall(b"220 laboratorio.local ESMTP Listo\r\n")
            archivo = cli.makefile("r", encoding="utf-8", errors="replace", newline="\r\n")
            remitente = ""
            destinatarios = []
            en_datos = False
            lineas_data = []
            try:
                for linea in archivo:
                    linea_limpia = linea.rstrip("\r\n")
                    if en_datos:
                        if linea_limpia == ".":
                            en_datos = False
                            with self._lock:
                                self.mensajes_recibidos.append({
                                    "mail_from": remitente,
                                    "rcpt_to": list(destinatarios),
                                    "data": "\n".join(lineas_data),
                                })
                            lineas_data.clear()
                            cli.sendall(b"250 2.0.0 OK Mensaje aceptado\r\n")
                        else:
                            if linea_limpia.startswith(".."):
                                linea_limpia = linea_limpia[1:]
                            lineas_data.append(linea_limpia)
                        continue

                    cmd = linea_limpia.upper()
                    if cmd.startswith("EHLO"):
                        cli.sendall(b"250-laboratorio.local\r\n250 OK\r\n")
                    elif cmd.startswith("HELO"):
                        cli.sendall(b"250 laboratorio.local\r\n")
                    elif cmd.startswith("MAIL FROM:"):
                        remitente = linea_limpia[10:].strip("<> ")
                        cli.sendall(b"250 2.1.0 OK\r\n")
                    elif cmd.startswith("RCPT TO:"):
                        destinatarios.append(linea_limpia[8:].strip("<> "))
                        cli.sendall(b"250 2.1.5 OK\r\n")
                    elif cmd == "DATA":
                        en_datos = True
                        lineas_data.clear()
                        cli.sendall(b"354 Finalice los datos con <CRLF>.<CRLF>\r\n")
                    elif cmd == "RSET":
                        remitente = ""
                        destinatarios.clear()
                        cli.sendall(b"250 OK\r\n")
                    elif cmd == "NOOP":
                        cli.sendall(b"250 OK\r\n")
                    elif cmd == "QUIT":
                        cli.sendall(b"221 2.0.0 Adios\r\n")
                        break
                    else:
                        cli.sendall(b"502 Comando no implementado\r\n")
            except (OSError, ValueError):
                pass

    def cerrar(self):
        self._cierre.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._hilo is not None:
            self._hilo.join(timeout=2.0)
