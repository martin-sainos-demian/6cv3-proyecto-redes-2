#!/usr/bin/env python3
"""Modalidad B: Servidor HTTP con sockets no bloqueantes y multiplexación select().

Atiende múltiples clientes concurrentes desde un único hilo de eventos sin
dedicar un hilo por conexión, manteniendo buffers independientes de lectura y
escritura por socket y evitando bloqueos ante clientes lentos o desconexiones.
"""

import select
import socket
import threading
import time

TIMEOUT_SELECT = 0.5
TIMEOUT_CLIENTE = 10.0
TAM_LECTURA = 4096


def _parsear_peticion_desde_buffer(buffer_bytes):
    """Intenta extraer una petición HTTP completa del buffer de entrada.

    Devuelve (peticion_dict, bytes_restantes) o (None, buffer_bytes) si aún
    faltan datos por recibir. Lanza ValueError si la petición es malformada.
    """
    sep = b"\r\n\r\n"
    idx = buffer_bytes.find(sep)
    salto = 4
    if idx == -1:
        idx = buffer_bytes.find(b"\n\n")
        salto = 2
    if idx == -1:
        return None, buffer_bytes

    bloque_cabecera = buffer_bytes[:idx].decode("iso-8859-1")
    lineas = bloque_cabecera.splitlines()
    if not lineas:
        raise ValueError("Línea de petición vacía")

    partes = lineas[0].split()
    if len(partes) != 3:
        raise ValueError(f"Línea de petición inválida: {lineas[0]!r}")
    metodo, ruta_completa, version = partes

    encabezados = {}
    for linea in lineas[1:]:
        if ":" not in linea:
            raise ValueError(f"Encabezado malformado: {linea!r}")
        clave, valor = linea.split(":", 1)
        encabezados[clave.strip().lower()] = valor.strip()

    content_length = 0
    if "content-length" in encabezados:
        try:
            content_length = int(encabezados["content-length"])
        except ValueError as exc:
            raise ValueError("Content-Length inválido") from exc
        if content_length < 0:
            raise ValueError("Content-Length negativo")

    inicio_cuerpo = idx + salto
    fin_cuerpo = inicio_cuerpo + content_length
    if len(buffer_bytes) < fin_cuerpo:
        return None, buffer_bytes

    cuerpo = buffer_bytes[inicio_cuerpo:fin_cuerpo]
    restante = buffer_bytes[fin_cuerpo:]

    ruta_limpia = ruta_completa.split("?", 1)[0]
    consulta = ruta_completa.split("?", 1)[1] if "?" in ruta_completa else ""

    return {
        "metodo": metodo.upper(),
        "ruta": ruta_limpia,
        "ruta_completa": ruta_completa,
        "consulta": consulta,
        "version": version,
        "encabezados": encabezados,
        "cuerpo": cuerpo,
    }, restante


def _mantener_abierta(peticion):
    conn = peticion["encabezados"].get("connection", "").lower()
    if peticion["version"] == "HTTP/1.0":
        return conn == "keep-alive"
    return conn != "close"


def _construir_respuesta_http(codigo, razon, cuerpo, tipo="text/plain; charset=utf-8",
                              mantener=True):
    if isinstance(cuerpo, str):
        cuerpo_bytes = cuerpo.encode("utf-8")
    else:
        cuerpo_bytes = bytes(cuerpo)
    conexion = "keep-alive" if mantener else "close"
    cabecera = (
        f"HTTP/1.1 {codigo} {razon}\r\n"
        f"Content-Type: {tipo}\r\n"
        f"Content-Length: {len(cuerpo_bytes)}\r\n"
        f"Connection: {conexion}\r\n"
        f"\r\n"
    ).encode("ascii")
    return cabecera + cuerpo_bytes


def _adaptar_respuesta_modulo_server(resultado, mantener):
    """Convierte la salida de server.enrutar(peticion) a bytes HTTP listos para enviar."""
    if isinstance(resultado, (bytes, bytearray)):
        return bytes(resultado)
    if isinstance(resultado, tuple):
        if len(resultado) == 2 and isinstance(resultado[0], int):
            codigo, cuerpo = resultado
            return _construir_respuesta_http(codigo, "OK", cuerpo, mantener=mantener)
        if len(resultado) >= 3:
            codigo, razon_o_tipo, cuerpo = resultado[0], resultado[1], resultado[2]
            tipo = resultado[3] if len(resultado) > 3 else "text/html; charset=utf-8"
            return _construir_respuesta_http(codigo, str(razon_o_tipo), cuerpo, tipo=tipo, mantener=mantener)
    if isinstance(resultado, dict):
        codigo = resultado.get("codigo", 200)
        razon = resultado.get("razon", "OK")
        cuerpo = resultado.get("cuerpo", b"")
        tipo = resultado.get("tipo", "text/html; charset=utf-8")
        return _construir_respuesta_http(codigo, razon, cuerpo, tipo=tipo, mantener=mantener)
    return _construir_respuesta_http(200, "OK", str(resultado), mantener=mantener)


class ServidorHTTPSelect:
    """Servidor HTTP/1.1 no bloqueante multiplexado con select()."""

    def __init__(self, host="0.0.0.0", puerto=8080, enrutador=None, cierre=None):
        self.host = host
        self.puerto = puerto
        self.cierre = cierre or threading.Event()
        self._enrutador = enrutador
        self._servidor = None
        self._conexiones = {}  # sock -> {entrada, salida, cerrar_despues, ultimo_uso}

    def _despachar(self, peticion, mantener):
        if self._enrutador is not None:
            res = self._enrutador(peticion)
            return _adaptar_respuesta_modulo_server(res, mantener)

        import server as http_mod
        if hasattr(http_mod, "construir_respuesta") and hasattr(http_mod, "enrutar"):
            res = http_mod.enrutar(peticion)
            if isinstance(res, (bytes, bytearray)):
                return bytes(res)
            try:
                return http_mod.construir_respuesta(res, mantener=mantener)
            except TypeError:
                return _adaptar_respuesta_modulo_server(res, mantener)
        return _construir_respuesta_http(500, "Internal Server Error", "Sin enrutador\n", mantener=False)

    def _cerrar_cliente(self, sock):
        self._conexiones.pop(sock, None)
        try:
            sock.close()
        except OSError:
            pass

    def iniciar_socket(self):
        self._servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._servidor.setblocking(False)
        self._servidor.bind((self.host, self.puerto))
        self._servidor.listen(128)
        self.puerto = self._servidor.getsockname()[1]
        return self.puerto

    def ejecutar(self):
        if self._servidor is None:
            self.iniciar_socket()
        try:
            while not self.cierre.is_set():
                lectura = [self._servidor] + list(self._conexiones.keys())
                escritura = [
                    s for s, st in self._conexiones.items() if len(st["salida"]) > 0
                ]
                try:
                    listos_r, listos_w, _ = select.select(
                        lectura, escritura, [], TIMEOUT_SELECT
                    )
                except (OSError, ValueError):
                    break

                ahora = time.monotonic()

                for sock in listos_r:
                    if sock is self._servidor:
                        self._aceptar_pendientes(ahora)
                    else:
                        self._leer_cliente(sock, ahora)

                for sock in listos_w:
                    if sock in self._conexiones:
                        self._escribir_cliente(sock, ahora)

                # Limpiar conexiones inactivas
                expirados = [
                    s for s, st in self._conexiones.items()
                    if (ahora - st["ultimo_uso"]) > TIMEOUT_CLIENTE
                ]
                for s in expirados:
                    self._cerrar_cliente(s)
        finally:
            for s in list(self._conexiones.keys()):
                self._cerrar_cliente(s)
            if self._servidor is not None:
                try:
                    self._servidor.close()
                except OSError:
                    pass
                self._servidor = None

    def _aceptar_pendientes(self, ahora):
        while True:
            try:
                cliente, _ = self._servidor.accept()
            except BlockingIOError:
                break
            except OSError:
                break
            cliente.setblocking(False)
            self._conexiones[cliente] = {
                "entrada": bytearray(),
                "salida": bytearray(),
                "cerrar_despues": False,
                "ultimo_uso": ahora,
            }

    def _leer_cliente(self, sock, ahora):
        estado = self._conexiones.get(sock)
        if estado is None:
            return
        try:
            datos = sock.recv(TAM_LECTURA)
        except BlockingIOError:
            return
        except OSError:
            self._cerrar_cliente(sock)
            return

        if not datos:
            # El cliente cerró la conexión (FIN)
            self._cerrar_cliente(sock)
            return

        estado["ultimo_uso"] = ahora
        estado["entrada"].extend(datos)

        while True:
            try:
                peticion, restante = _parsear_peticion_desde_buffer(bytes(estado["entrada"]))
            except ValueError as exc:
                resp = _construir_respuesta_http(
                    400, "Bad Request", f"Peticion invalida: {exc}\n", mantener=False
                )
                estado["salida"].extend(resp)
                estado["entrada"].clear()
                estado["cerrar_despues"] = True
                break

            if peticion is None:
                break

            estado["entrada"] = bytearray(restante)
            mantener = _mantener_abierta(peticion) and not self.cierre.is_set()
            try:
                resp_bytes = self._despachar(peticion, mantener)
            except Exception as exc:
                resp_bytes = _construir_respuesta_http(
                    500, "Internal Server Error", f"Error interno: {exc}\n", mantener=False
                )
                mantener = False
            estado["salida"].extend(resp_bytes)
            if not mantener:
                estado["cerrar_despues"] = True
                break

    def _escribir_cliente(self, sock, ahora):
        estado = self._conexiones.get(sock)
        if estado is None:
            return
        try:
            enviados = sock.send(estado["salida"])
        except BlockingIOError:
            return
        except OSError:
            self._cerrar_cliente(sock)
            return

        if enviados > 0:
            del estado["salida"][:enviados]
            estado["ultimo_uso"] = ahora

        if not estado["salida"] and estado["cerrar_despues"]:
            self._cerrar_cliente(sock)

    def detener(self):
        self.cierre.set()


def main(host="0.0.0.0", puerto=8080):
    servidor = ServidorHTTPSelect(host=host, puerto=puerto)
    servidor.iniciar_socket()
    print(f"Servidor HTTP (Modalidad B - select) en http://{host}:{servidor.puerto}", flush=True)
    try:
        servidor.ejecutar()
    except KeyboardInterrupt:
        servidor.detener()


if __name__ == "__main__":
    main()
