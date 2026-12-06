#!/usr/bin/env python3
"""Cliente FTP para el Proyecto Final de Redes II.

Implementación directa mediante sockets TCP (sin ftplib):
  USER, PASS, TYPE I, PWD, CWD, PASV, LIST, RETR, STOR y QUIT.

Puede usarse como módulo importable desde HTTP/SNMP o como menú de consola.
Las transferencias usan PASV y una conexión de datos nueva por operación.
"""

import argparse
import getpass
import os
import re
import socket
import tempfile
import threading
from pathlib import Path


# Valores usados en la práctica previa. Se pueden cambiar al ejecutar.
HOST_PREDETERMINADO = "10.179.31.100"
PUERTO_PREDETERMINADO = 2121
BUFFER_SIZE = 4096
MAX_LINEA = 8192


class ErrorFTP(Exception):
    """Error de protocolo FTP o de comunicación con el servidor."""

    def __init__(self, mensaje, codigo=None):
        super().__init__(mensaje)
        self.codigo = codigo


class ClienteFTP:
    """Una sesión FTP por instancia; operaciones sincronizadas por RLock.

    Para transferencias realmente paralelas se debe usar UNA INSTANCIA
    DIFERENTE por trabajador/hilo. Una misma sesión no puede ejecutar
    LIST, RETR y STOR de manera simultánea sobre su canal de control.
    """

    def __init__(self, host=HOST_PREDETERMINADO, puerto=PUERTO_PREDETERMINADO,
                 timeout=15, verbose=False, usar_ip_pasv=False):
        self.host = host
        self.puerto = int(puerto)
        self.timeout = float(timeout)
        self.verbose = verbose
        self.usar_ip_pasv = usar_ip_pasv
        self._control = None
        self._lector = None
        self._autenticado = False
        self.tipo_binario_confirmado = False
        self._candado = threading.RLock()

    @property
    def conectado(self):
        return self._control is not None

    def _registrar(self, mensaje):
        if self.verbose:
            print(mensaje)

    def _desconectar(self):
        """Libera los recursos sin enviar comandos de protocolo."""
        lector, control = self._lector, self._control
        self._lector = None
        self._control = None
        self._autenticado = False
        self.tipo_binario_confirmado = False
        if lector is not None:
            try:
                lector.close()
            except OSError:
                pass
        if control is not None:
            try:
                control.close()
            except OSError:
                pass

    def _leer_respuesta(self):
        """Lee exactamente una respuesta FTP, incluso si es multilínea.

        Se conserva el buffer de lectura entre comandos para no perder
        respuestas que TCP haya entregado juntas (por ejemplo, 150 y 226).
        """
        if self._lector is None:
            raise ErrorFTP("No hay conexión de control abierta")

        def leer_linea():
            linea = self._lector.readline(MAX_LINEA + 1)
            if not linea:
                raise ErrorFTP("El servidor cerró el canal de control")
            if len(linea) > MAX_LINEA or not linea.endswith(b"\n"):
                raise ErrorFTP("Respuesta FTP demasiado larga o incompleta")
            return linea.decode("utf-8", errors="replace").rstrip("\r\n")

        primera = leer_linea()
        coincidencia = re.match(r"^(\d{3})([ -])(.*)$", primera)
        if coincidencia is None:
            raise ErrorFTP(f"Respuesta FTP inválida: {primera!r}")

        codigo = int(coincidencia.group(1))
        lineas = [primera]
        if coincidencia.group(2) == "-":
            # RFC 959: una respuesta multilínea termina con 'mismo_codigo '.
            for _ in range(100):
                linea = leer_linea()
                lineas.append(linea)
                if linea.startswith(f"{codigo} "):
                    break
            else:
                raise ErrorFTP("Respuesta FTP multilínea demasiado extensa")

        texto = "\n".join(lineas)
        self._registrar(f"Servidor -> {texto}")
        return codigo, texto

    @staticmethod
    def _validar_argumento(argumento):
        argumento = str(argumento)
        if not argumento or any(c in argumento for c in "\r\n\x00"):
            raise ValueError("Argumento FTP vacío o con caracteres no permitidos")
        return argumento

    def _comando(self, comando):
        """Envía un comando CRLF y lee su respuesta sin perder el buffer."""
        if self._control is None:
            raise ErrorFTP("No hay conexión con el servidor FTP")
        if any(c in comando for c in "\r\n\x00"):
            raise ValueError("El comando contiene caracteres no permitidos")

        # Nunca exponer la contraseña en el registro de depuración.
        visible = "PASS ********" if comando.upper().startswith("PASS ") else comando
        self._registrar(f"Cliente -> {visible}")
        try:
            self._control.sendall((comando + "\r\n").encode("utf-8"))
            return self._leer_respuesta()
        except (OSError, ErrorFTP):
            # Una respuesta incompleta/timeout puede desincronizar la sesión.
            self._desconectar()
            raise

    @staticmethod
    def _exigir_codigo(respuesta, aceptados, operacion):
        codigo, texto = respuesta
        if codigo not in aceptados:
            raise ErrorFTP(f"{operacion}: {texto}", codigo=codigo)
        return texto

    def _exigir_autenticacion(self):
        if not self._autenticado or self._control is None:
            raise ErrorFTP("Primero debe conectarse y autenticarse")

    def conectar(self):
        """Abre el canal de control y procesa el mensaje 220."""
        with self._candado:
            self._desconectar()
            try:
                self._control = socket.create_connection(
                    (self.host, self.puerto), timeout=self.timeout
                )
                self._control.settimeout(self.timeout)
                self._lector = self._control.makefile("rb")
                respuesta = self._leer_respuesta()
                self._exigir_codigo(respuesta, {220}, "Conexión")
                return respuesta[1]
            except Exception:
                self._desconectar()
                raise

    def autenticar(self, usuario, contrasena, *, exigir_type_i=False):
        """Autentica y solicita TYPE I.

        El ServidorFTP.py de la práctica antigua responde 502 a TYPE I.
        Por compatibilidad, ese código se admite si exigir_type_i=False;
        ese servidor ya envía/recibe los bytes sin convertirlos.
        Para un servidor FTP compatible, usar exigir_type_i=True.
        """
        with self._candado:
            if self._control is None:
                raise ErrorFTP("Conéctese antes de autenticarse")
            usuario = self._validar_argumento(usuario)
            contrasena = self._validar_argumento(contrasena)

            respuesta = self._comando(f"USER {usuario}")
            if respuesta[0] == 331:
                respuesta = self._comando(f"PASS {contrasena}")
            self._exigir_codigo(respuesta, {230}, "Autenticación")
            self._autenticado = True
            self.seleccionar_tipo_binario(exigir_soporte=exigir_type_i)
            return True

    def seleccionar_tipo_binario(self, *, exigir_soporte=False):
        """Selecciona TYPE I, requerido para transferencias binarias FTP."""
        with self._candado:
            self._exigir_autenticacion()
            respuesta = self._comando("TYPE I")
            if respuesta[0] == 200:
                self.tipo_binario_confirmado = True
                return True
            if respuesta[0] == 502 and not exigir_soporte:
                self.tipo_binario_confirmado = False
                self._registrar("Aviso: el servidor antiguo no implementa TYPE I; "
                               "se usarán los bytes sin conversión.")
                return False
            self._exigir_codigo(respuesta, {200}, "Seleccionar TYPE I")

    def obtener_directorio(self):
        """Ejecuta PWD y devuelve el directorio remoto si está entre comillas."""
        with self._candado:
            self._exigir_autenticacion()
            respuesta = self._comando("PWD")
            texto = self._exigir_codigo(respuesta, {257}, "PWD")
            encontrado = re.search(r'"([^"]*)"', texto)
            return encontrado.group(1) if encontrado else texto

    def cambiar_directorio(self, directorio):
        """Ejecuta CWD. Devuelve True si el servidor acepta el cambio."""
        with self._candado:
            self._exigir_autenticacion()
            directorio = self._validar_argumento(directorio)
            respuesta = self._comando(f"CWD {directorio}")
            self._exigir_codigo(respuesta, {250}, "CWD")
            return True

    def _abrir_pasv(self):
        """Solicita 227 y conecta el canal TCP de datos al puerto anunciado."""
        respuesta = self._comando("PASV")
        texto = self._exigir_codigo(respuesta, {227}, "PASV")
        encontrado = re.search(
            r"\((\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})\)",
            texto,
        )
        if not encontrado:
            raise ErrorFTP(f"No se pudo interpretar la respuesta PASV: {texto}")
        valores = [int(valor) for valor in encontrado.groups()]
        if any(valor > 255 for valor in valores):
            raise ErrorFTP("Respuesta PASV con valores fuera de rango")

        ip_anunciada = ".".join(map(str, valores[:4]))
        puerto_datos = valores[4] * 256 + valores[5]
        if puerto_datos == 0:
            raise ErrorFTP("Puerto PASV inválido")

        # Por seguridad y para evitar problemas de NAT se usa normalmente la
        # misma IP que en el canal de control. El puerto sí viene de 227.
        ip_servidor = self._control.getpeername()[0]
        host_datos = ip_anunciada if self.usar_ip_pasv else ip_servidor
        datos = socket.create_connection(
            (host_datos, puerto_datos), timeout=self.timeout
        )
        datos.settimeout(self.timeout)
        return datos

    def _inicio_transferencia(self, comando):
        respuesta = self._comando(comando)
        self._exigir_codigo(respuesta, {125, 150}, comando.split(" ", 1)[0])

    def _fin_transferencia(self):
        respuesta = self._leer_respuesta()
        self._exigir_codigo(respuesta, {226, 250}, "Finalizar transferencia")

    def listar_archivos(self):
        """Ejecuta LIST por PASV; devuelve una lista de líneas del servidor."""
        with self._candado:
            self._exigir_autenticacion()
            datos = self._abrir_pasv()
            iniciado = False
            try:
                self._inicio_transferencia("LIST")
                iniciado = True
                bloques = []
                while True:
                    fragmento = datos.recv(BUFFER_SIZE)
                    if not fragmento:
                        break
                    bloques.append(fragmento)
                datos.close()
                self._fin_transferencia()
                return b"".join(bloques).decode("utf-8", errors="replace").splitlines()
            except Exception:
                if iniciado:
                    self._desconectar()  # No reutilizar una sesión desincronizada.
                raise
            finally:
                datos.close()

    def descargar_archivo(self, remoto, local=None, *, sobrescribir=False):
        """Descarga RETR y devuelve Path del archivo guardado.

        Usa un archivo temporal y lo confirma solo tras recibir 226/250.
        """
        with self._candado:
            self._exigir_autenticacion()
            remoto = self._validar_argumento(remoto)
            nombre = remoto.replace("\\", "/").rstrip("/").split("/")[-1]
            if not nombre:
                raise ValueError("Indique un nombre de archivo remoto válido")
            destino = Path(local) if local is not None else Path(nombre)
            if destino.exists() and not sobrescribir:
                raise FileExistsError(f"Ya existe el archivo local: {destino}")
            if not destino.parent.is_dir():
                raise FileNotFoundError(f"No existe el directorio local: {destino.parent}")

            datos = self._abrir_pasv()
            iniciado = False
            temporal = None
            try:
                self._inicio_transferencia(f"RETR {remoto}")
                iniciado = True
                with tempfile.NamedTemporaryFile(
                    mode="wb", dir=str(destino.parent),
                    prefix=f".{destino.name}.", suffix=".part", delete=False
                ) as archivo:
                    temporal = Path(archivo.name)
                    while True:
                        fragmento = datos.recv(BUFFER_SIZE)
                        if not fragmento:
                            break
                        archivo.write(fragmento)
                datos.close()
                self._fin_transferencia()
                # No sobrescribir un archivo preexistente si no se pidió.
                if destino.exists() and not sobrescribir:
                    raise FileExistsError(f"Ya existe el archivo local: {destino}")
                os.replace(temporal, destino)
                temporal = None
                return destino
            except Exception:
                if iniciado:
                    self._desconectar()
                raise
            finally:
                datos.close()
                if temporal is not None:
                    try:
                        temporal.unlink(missing_ok=True)
                    except OSError:
                        pass

    def subir_archivo(self, local, remoto=None):
        """Ejecuta STOR por PASV. Devuelve la cantidad de bytes enviados."""
        with self._candado:
            self._exigir_autenticacion()
            origen = Path(local)
            if not origen.is_file():
                raise FileNotFoundError(f"No existe el archivo local: {origen}")
            remoto = self._validar_argumento(
                remoto if remoto is not None else origen.name
            )
            datos = self._abrir_pasv()
            iniciado = False
            enviados = 0
            try:
                self._inicio_transferencia(f"STOR {remoto}")
                iniciado = True
                with origen.open("rb") as archivo:
                    while True:
                        bloque = archivo.read(BUFFER_SIZE)
                        if not bloque:
                            break
                        datos.sendall(bloque)
                        enviados += len(bloque)
                datos.shutdown(socket.SHUT_WR)  # EOF: fin del flujo de datos.
                datos.close()
                self._fin_transferencia()
                return enviados
            except Exception:
                if iniciado:
                    self._desconectar()
                raise
            finally:
                datos.close()

    def cerrar(self):
        """Solicita QUIT y libera sockets, incluso si el servidor no responde."""
        with self._candado:
            try:
                if self._control is not None:
                    respuesta = self._comando("QUIT")
                    self._exigir_codigo(respuesta, {221}, "QUIT")
            finally:
                self._desconectar()

    def __enter__(self):
        self.conectar()
        return self

    def __exit__(self, tipo, valor, traceback):
        try:
            self.cerrar()
        except (OSError, ErrorFTP):
            if tipo is None:  # Si ya hubo error, preservar el error original.
                raise
        return False


# ============================================================
# MENÚ DE CONSOLA: solo se ejecuta si se invoca el archivo.
# Si se importa desde HTTP/SNMP, no se inicia el menú.
# ============================================================

def menu_interactivo(cliente):
    while True:
        print("\n========== CLIENTE FTP ==========")
        print("1. PWD - Directorio actual")
        print("2. CWD - Cambiar directorio")
        print("3. LIST - Listar archivos")
        print("4. RETR - Descargar")
        print("5. STOR - Subir")
        print("6. QUIT - Salir")
        opcion = input("Selecciona una opción: ").strip()
        try:
            if opcion == "1":
                print("Directorio remoto:", cliente.obtener_directorio())
            elif opcion == "2":
                directorio = input("Directorio remoto: ").strip()
                cliente.cambiar_directorio(directorio)
                print("Directorio cambiado correctamente")
            elif opcion == "3":
                print("\n===== ARCHIVOS REMOTOS =====")
                for linea in cliente.listar_archivos():
                    print(linea)
            elif opcion == "4":
                remoto = input("Archivo remoto: ").strip()
                local = input("Ruta local (Enter = mismo nombre): ").strip() or None
                sobrescribir = False
                if (local and Path(local).exists()) or (not local and Path(remoto).name and Path(Path(remoto).name).exists()):
                    sobrescribir = input("¿Sobrescribir archivo local? [s/N]: ").strip().lower() == "s"
                guardado = cliente.descargar_archivo(remoto, local, sobrescribir=sobrescribir)
                print("Archivo descargado:", guardado)
            elif opcion == "5":
                local = input("Archivo local: ").strip()
                remoto = input("Nombre remoto (Enter = mismo nombre): ").strip() or None
                cantidad = cliente.subir_archivo(local, remoto)
                print(f"Archivo subido correctamente: {cantidad} bytes")
            elif opcion == "6":
                break
            else:
                print("Opción incorrecta")
        except (OSError, ErrorFTP, ValueError) as error:
            print("Error:", error)
            if not cliente.conectado:
                print("La conexión FTP se cerró; vuelve a iniciar el programa")
                break


def main():
    parser = argparse.ArgumentParser(description="Cliente FTP mediante sockets TCP")
    parser.add_argument("--host", default=HOST_PREDETERMINADO, help="IP o nombre del servidor")
    parser.add_argument("--puerto", type=int, default=PUERTO_PREDETERMINADO)
    parser.add_argument("--usuario", default=None, help="Usuario FTP")
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--exigir-type-i", action="store_true",
                        help="Rechazar servidores que no admitan TYPE I")
    parser.add_argument("--usar-ip-pasv", action="store_true",
                        help="Usar IP anunciada en 227 en vez de IP de control")
    parser.add_argument("--verbose", action="store_true",
                        help="Mostrar comandos y respuestas (oculta PASS)")
    args = parser.parse_args()

    usuario = args.usuario or input("Usuario: ").strip()
    contrasena = getpass.getpass("Contraseña: ")
    cliente = ClienteFTP(args.host, args.puerto, args.timeout,
                         args.verbose, args.usar_ip_pasv)
    try:
        cliente.conectar()
        cliente.autenticar(usuario, contrasena, exigir_type_i=args.exigir_type_i)
        print("Autenticación correcta")
        if not cliente.tipo_binario_confirmado:
            print("AVISO: servidor antiguo sin TYPE I; requiere adaptación posterior.")
        menu_interactivo(cliente)
    except (OSError, ErrorFTP, ValueError) as error:
        print("Error FTP:", error)
    finally:
        try:
            cliente.cerrar()
        except (OSError, ErrorFTP):
            pass


if __name__ == "__main__":
    main()
