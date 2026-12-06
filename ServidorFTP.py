#!/usr/bin/env python3
"""Servidor FTP de laboratorio para el proyecto final de Redes II.

Implementa directamente con sockets TCP: USER, PASS, TYPE I, PWD, CWD,
PASV, LIST, RETR, STOR y QUIT. Sin ftplib ni frameworks.

La sesión de control es bloqueante por hilo y cada transferencia usa una
conexión de datos pasiva independiente. La escritura se realiza en un archivo
provisional y solo se publica al finalizar con éxito. No usar en Internet:
FTP transmite usuario, contraseña y datos SIN cifrar.
"""

import argparse
import hmac
import os
import posixpath
import socket
import tempfile
import threading
from pathlib import Path


BUFFER_SIZE = 4096
MAX_LINEA = 8192
HOST_PREDETERMINADO = "127.0.0.1"  # Usar --host 0.0.0.0 para pruebas entre equipos.
PUERTO_PREDETERMINADO = 2121
PASV_MIN_PREDETERMINADO = 50000
PASV_MAX_PREDETERMINADO = 50020
USUARIO_PREDETERMINADO = "alumno"
CONTRASENA_PREDETERMINADA = "12345"  # SOLO laboratorio; configurable por FTP_PASSWORD.


class ServidorFTP:
    """Servidor multicliente FTP en modo pasivo, con sincronización básica."""

    def __init__(self, host=HOST_PREDETERMINADO, puerto=PUERTO_PREDETERMINADO,
                 raiz="ftp_root", usuario=USUARIO_PREDETERMINADO,
                 contrasena=CONTRASENA_PREDETERMINADA, pasv_min=PASV_MIN_PREDETERMINADO,
                 pasv_max=PASV_MAX_PREDETERMINADO, max_clientes=32,
                 max_transferencias=8, timeout_datos=15, timeout_control=300,
                 ip_pasv=None):
        if not (1 <= int(pasv_min) <= int(pasv_max) <= 65535):
            raise ValueError("Rango de puertos PASV inválido")
        if int(max_clientes) < 1 or int(max_transferencias) < 1:
            raise ValueError("Los límites de concurrencia deben ser positivos")
        if ip_pasv:
            socket.inet_aton(ip_pasv)  # PASV anuncia una dirección IPv4.

        self.host = host
        self.puerto = int(puerto)
        self.raiz = Path(raiz).expanduser().resolve()
        self.raiz.mkdir(parents=True, exist_ok=True)
        self.usuario = usuario
        self.contrasena = contrasena
        self.pasv_min = int(pasv_min)
        self.pasv_max = int(pasv_max)
        self.timeout_datos = float(timeout_datos)
        self.timeout_control = float(timeout_control)
        self.ip_pasv = ip_pasv

        # Mecanismo 1: semáforo que limita transferencias simultáneas.
        self.sem_transferencias = threading.BoundedSemaphore(int(max_transferencias))
        self.sem_clientes = threading.BoundedSemaphore(int(max_clientes))
        # Mecanismo 2: locks que protegen el registro de sesiones y destinos STOR.
        self.lock_estado = threading.Lock()
        self.lock_impresion = threading.Lock()
        self.destinos_en_escritura = set()
        self.sesiones = set()
        self.hilos = set()
        # Mecanismo 3: Event para coordinar el cierre del servidor.
        self.detener = threading.Event()
        self.listener = None

    def registrar(self, texto):
        with self.lock_impresion:
            print(texto, flush=True)

    def responder(self, conn, codigo, mensaje):
        respuesta = f"{codigo} {mensaje}\r\n"
        conn.sendall(respuesta.encode("utf-8"))
        self.registrar(f"Servidor -> {respuesta.strip()}")

    def resolver_ruta(self, cwd, argumento):
        """Ruta FTP virtual -> ruta real dentro de ftp_root (evita ../ y symlinks externos)."""
        if argumento.startswith("/"):
            virtual = posixpath.normpath(argumento)
        else:
            virtual = posixpath.normpath(posixpath.join(cwd, argumento))
        if not virtual.startswith("/"):
            virtual = "/" + virtual
        real = (self.raiz / virtual.lstrip("/")).resolve()
        try:
            real.relative_to(self.raiz)
        except ValueError:
            return None, None
        return virtual, real

    @staticmethod
    def leer_comando(lector):
        linea = lector.readline(MAX_LINEA + 1)
        if not linea:
            return None
        if len(linea) > MAX_LINEA or not linea.endswith(b"\n"):
            raise ValueError("Línea FTP excesiva o incompleta")
        if not linea.endswith(b"\r\n"):
            raise ValueError("Comando FTP debe terminar en CRLF")
        return linea[:-2].decode("utf-8", errors="replace")

    def crear_pasv(self, conn):
        """Reserva puerto pasivo; anuncia IP y puerto con respuesta FTP 227."""
        ip_local = conn.getsockname()[0]
        for puerto in range(self.pasv_min, self.pasv_max + 1):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((ip_local, puerto))
                sock.listen(1)
                sock.settimeout(self.timeout_datos)
                ip = self.ip_pasv or ip_local
                numeros = ip.split(".")
                if len(numeros) != 4:
                    raise ValueError("IP de PASV inválida")
                p1, p2 = divmod(puerto, 256)
                self.responder(
                    conn, 227,
                    f"Entering Passive Mode ({','.join(numeros)},{p1},{p2})."
                )
                return sock
            except (OSError, ValueError):
                sock.close()
        self.responder(conn, 425, "No hay puertos pasivos disponibles")
        return None

    def aceptar_datos(self, pasv_sock, ip_cliente):
        """Acepta una conexión de datos del mismo cliente que abrió el canal control."""
        datos, remoto = pasv_sock.accept()
        datos.settimeout(self.timeout_datos)
        if remoto[0] != ip_cliente:
            datos.close()
            raise ConnectionError("Canal de datos de una IP diferente al cliente FTP")
        self.registrar(f"Canal de datos conectado: {remoto}")
        return datos

    def reservar_destino(self, ruta):
        with self.lock_estado:
            if ruta in self.destinos_en_escritura:
                return False
            self.destinos_en_escritura.add(ruta)
            return True

    def liberar_destino(self, ruta):
        with self.lock_estado:
            self.destinos_en_escritura.discard(ruta)

    def transferencia(self, conn, pasv_sock, ip_cliente, comando, cwd, argumento):
        """Ejecuta LIST/RETR/STOR. Consume una conexión PASV por operación."""
        if pasv_sock is None:
            self.responder(conn, 425, "Use PASV primero")
            return
        if not self.sem_transferencias.acquire(blocking=False):
            self.responder(conn, 450, "Demasiadas transferencias simultaneas")
            return

        destino_reservado = None
        tmp = None
        datos = None
        iniciado = False
        try:
            if comando == "LIST":
                _, ruta = self.resolver_ruta(cwd, ".")
                if ruta is None or not ruta.is_dir():
                    self.responder(conn, 550, "Directorio no disponible")
                    return
            else:
                if not argumento:
                    self.responder(conn, 501, "Falta nombre de archivo")
                    return
                _, ruta = self.resolver_ruta(cwd, argumento)
                if ruta is None or ruta == self.raiz:
                    self.responder(conn, 550, "Ruta no permitida")
                    return
                if comando == "RETR" and not ruta.is_file():
                    self.responder(conn, 550, "Archivo no encontrado")
                    return
                if comando == "STOR":
                    if not ruta.parent.is_dir() or ruta.is_dir():
                        self.responder(conn, 550, "Directorio no existe o ruta invalida")
                        return
                    if not self.reservar_destino(ruta):
                        self.responder(conn, 450, "El archivo ya se esta actualizando")
                        return
                    destino_reservado = ruta

            self.responder(conn, 150, f"Abriendo canal de datos para {comando}")
            iniciado = True
            datos = self.aceptar_datos(pasv_sock, ip_cliente)

            if comando == "LIST":
                lineas = []
                for elemento in sorted(ruta.iterdir(), key=lambda p: p.name):
                    if elemento.name.startswith(".ftp-temporal-"):
                        continue
                    if elemento.is_dir():
                        lineas.append(f"[DIR]  {elemento.name}")
                    elif elemento.is_file():
                        lineas.append(f"[FILE] {elemento.name}  {elemento.stat().st_size} bytes")
                contenido = ("\r\n".join(lineas) + ("\r\n" if lineas else "")).encode("utf-8")
                datos.sendall(contenido)
            elif comando == "RETR":
                self.registrar(f"RETR: {ruta}")
                with ruta.open("rb") as archivo:
                    while not self.detener.is_set():
                        bloque = archivo.read(BUFFER_SIZE)
                        if not bloque:
                            break
                        datos.sendall(bloque)
                if self.detener.is_set():
                    raise ConnectionError("Servidor en proceso de cierre")
            else:  # STOR
                self.registrar(f"STOR: {ruta}")
                # Archivo temporal evita que LIST/RETR observen subidas parciales.
                with tempfile.NamedTemporaryFile(
                    mode="wb", prefix=".ftp-temporal-", suffix=".part",
                    dir=ruta.parent, delete=False
                ) as archivo:
                    tmp = Path(archivo.name)
                    while not self.detener.is_set():
                        bloque = datos.recv(BUFFER_SIZE)
                        if not bloque:
                            break
                        archivo.write(bloque)
                if self.detener.is_set():
                    raise ConnectionError("Servidor en proceso de cierre")
                os.replace(tmp, ruta)  # Publicación atómica al completar el envío.
                tmp = None

            datos.close()
            datos = None
            self.responder(conn, 226, "Transferencia completada")
        except (OSError, ValueError, ConnectionError) as error:
            self.registrar(f"Error {comando}: {error}")
            try:
                self.responder(conn, 426 if iniciado else 451, "Transferencia interrumpida")
            except OSError:
                pass
        finally:
            if datos is not None:
                datos.close()
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            if destino_reservado is not None:
                self.liberar_destino(destino_reservado)
            self.sem_transferencias.release()

    def atender_cliente(self, conn, addr):
        lector = None
        pasv_sock = None
        usuario_pendiente = None
        autenticado = False
        cwd = "/"
        self.registrar(f"Cliente conectado: {addr}")
        try:
            conn.settimeout(self.timeout_control)
            lector = conn.makefile("rb")
            self.responder(conn, 220, "Servidor FTP del Proyecto Final preparado")
            while not self.detener.is_set():
                try:
                    linea = self.leer_comando(lector)
                except ValueError as error:
                    self.responder(conn, 500, str(error))
                    break
                if linea is None:
                    break
                if not linea:
                    continue

                comando, _, argumento = linea.partition(" ")
                comando = comando.upper()
                argumento = argumento.strip()
                # Nunca imprimir contraseñas en terminal/logs.
                visible = "PASS ********" if comando == "PASS" else linea
                self.registrar(f"Cliente -> {visible}")

                if comando == "USER":
                    usuario_pendiente = argumento
                    autenticado = False
                    if hmac.compare_digest(usuario_pendiente, self.usuario):
                        self.responder(conn, 331, "Usuario valido; indique PASS")
                    else:
                        self.responder(conn, 530, "Usuario incorrecto")
                elif comando == "PASS":
                    if (usuario_pendiente is not None
                        and hmac.compare_digest(usuario_pendiente, self.usuario)
                        and hmac.compare_digest(argumento, self.contrasena)):
                        autenticado = True
                        self.responder(conn, 230, "Usuario autenticado")
                    else:
                        autenticado = False
                        self.responder(conn, 530, "Autenticacion incorrecta")
                elif comando == "QUIT":
                    self.responder(conn, 221, "Cerrando conexion")
                    break
                elif not autenticado:
                    self.responder(conn, 530, "Debe autenticarse primero")
                elif comando == "TYPE":
                    if argumento.upper() == "I":
                        self.responder(conn, 200, "Tipo de transferencia binario (IMAGE) establecido")
                    else:
                        self.responder(conn, 504, "Solo se admite TYPE I")
                elif comando == "PWD":
                    self.responder(conn, 257, f'"{cwd}" es el directorio actual')
                elif comando == "CWD":
                    if not argumento:
                        self.responder(conn, 501, "Indique directorio")
                        continue
                    virtual, real = self.resolver_ruta(cwd, argumento)
                    if real is not None and real.is_dir():
                        cwd = virtual
                        self.responder(conn, 250, "Directorio cambiado")
                    else:
                        self.responder(conn, 550, "Directorio no disponible")
                elif comando == "PASV":
                    if pasv_sock is not None:
                        pasv_sock.close()
                    pasv_sock = self.crear_pasv(conn)
                elif comando in ("LIST", "RETR", "STOR"):
                    try:
                        self.transferencia(conn, pasv_sock, addr[0], comando, cwd, argumento)
                    finally:
                        if pasv_sock is not None:
                            pasv_sock.close()
                            pasv_sock = None
                else:
                    self.responder(conn, 502, "Comando no implementado")
        except (OSError, ConnectionError) as error:
            if not self.detener.is_set():
                self.registrar(f"Conexion interrumpida {addr}: {error}")
        finally:
            if pasv_sock is not None:
                pasv_sock.close()
            if lector is not None:
                try:
                    lector.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
            with self.lock_estado:
                self.sesiones.discard(conn)
                self.hilos.discard(threading.current_thread())
            self.sem_clientes.release()
            self.registrar(f"Cliente desconectado: {addr}")

    def servir(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.listener.bind((self.host, self.puerto))
            self.listener.listen(64)
            self.listener.settimeout(0.75)
            puerto_real = self.listener.getsockname()[1]
            self.registrar("\n========== SERVIDOR FTP (PROYECTO FINAL) ==========")
            self.registrar(f"Control: {self.host}:{puerto_real}")
            self.registrar(f"PASV:    {self.pasv_min}-{self.pasv_max}")
            self.registrar(f"Raiz:    {self.raiz}")
            self.registrar(f"Usuario: {self.usuario}")
            self.registrar("Esperando clientes. Ctrl+C para detener.\n")

            while not self.detener.is_set():
                try:
                    conn, addr = self.listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self.detener.is_set():
                        break
                    raise
                if not self.sem_clientes.acquire(blocking=False):
                    try:
                        self.responder(conn, 421, "Limite de clientes alcanzado")
                    finally:
                        conn.close()
                    continue
                hilo = threading.Thread(
                    target=self.atender_cliente, args=(conn, addr),
                    name=f"FTP-{addr[0]}-{addr[1]}", daemon=True
                )
                with self.lock_estado:
                    self.sesiones.add(conn)
                    self.hilos.add(hilo)
                try:
                    hilo.start()
                except RuntimeError:
                    with self.lock_estado:
                        self.sesiones.discard(conn)
                        self.hilos.discard(hilo)
                    conn.close()
                    self.sem_clientes.release()
                    raise
        finally:
            self.cerrar()

    def cerrar(self):
        self.detener.set()
        if self.listener is not None:
            try:
                self.listener.close()
            except OSError:
                pass
            self.listener = None
        with self.lock_estado:
            sesiones = list(self.sesiones)
            hilos = list(self.hilos)
        for conn in sesiones:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        for hilo in hilos:
            if hilo is not threading.current_thread():
                hilo.join(timeout=1)
        self.registrar("Servidor FTP detenido")


def main():
    parser = argparse.ArgumentParser(description="Servidor FTP PASV con sockets de Python")
    parser.add_argument("--host", default=HOST_PREDETERMINADO,
                        help="127.0.0.1 para local; 0.0.0.0 para red de laboratorio")
    parser.add_argument("--puerto", type=int, default=PUERTO_PREDETERMINADO)
    parser.add_argument("--raiz", default="ftp_root", help="Directorio de archivos FTP")
    parser.add_argument("--usuario", default=os.getenv("FTP_USER", USUARIO_PREDETERMINADO))
    parser.add_argument("--pasv-min", type=int, default=PASV_MIN_PREDETERMINADO)
    parser.add_argument("--pasv-max", type=int, default=PASV_MAX_PREDETERMINADO)
    parser.add_argument("--max-clientes", type=int, default=32)
    parser.add_argument("--max-transferencias", type=int, default=8)
    parser.add_argument("--timeout-datos", type=float, default=15)
    parser.add_argument("--timeout-control", type=float, default=300)
    parser.add_argument("--ip-pasv", default=None, help="IPv4 pública/LAN anunciada en PASV")
    args = parser.parse_args()
    servidor = ServidorFTP(
        host=args.host, puerto=args.puerto, raiz=args.raiz,
        usuario=args.usuario,
        contrasena=os.getenv("FTP_PASSWORD", CONTRASENA_PREDETERMINADA),
        pasv_min=args.pasv_min, pasv_max=args.pasv_max,
        max_clientes=args.max_clientes, max_transferencias=args.max_transferencias,
        timeout_datos=args.timeout_datos, timeout_control=args.timeout_control,
        ip_pasv=args.ip_pasv,
    )
    try:
        servidor.servir()
    except KeyboardInterrupt:
        servidor.cerrar()
    except OSError as error:
        print(f"Error iniciando servidor FTP: {error}")
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
