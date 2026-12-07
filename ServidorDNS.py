#!/usr/bin/env python3
"""Servidor DNS de laboratorio para el Proyecto Final de Redes II.

Servidor autoritativo hecho con sockets: responde A, AAAA, MX y CNAME de los
registros de zona_lab.json y, si recibe el registro central, también A/AAAA
de los dispositivos cuyo nombre sea un dominio válido.

No hace recursión: fuera de su zona responde REFUSED.

CONCURRENCIA (modalidad A: sockets bloqueantes + hilos)
    - Un hilo por consulta UDP y por conexión TCP.
    - BoundedSemaphore: limita los hilos activos. Sin él, una ráfaga de
      consultas crearía hilos sin límite.
    - Lock: protege la zona (agregar_registro mientras otros hilos leen), los
      contadores y la lista de hilos.
    - Event: coordina el cierre de los dos bucles de escucha.
"""

import argparse
import json
import socket
import struct
import threading
from pathlib import Path

import ProtocoloDNS as dns

HOST_PREDETERMINADO = "0.0.0.0"  # --host 0.0.0.0 para pruebas entre equipos
PUERTO_PREDETERMINADO = 5300       # el 53 requiere administrador
ZONA_PREDETERMINADA = str(Path(__file__).with_name("zona_lab.json"))
SUFIJO = "lab"
TTL = 60
MAX_UDP = 512


class ServidorDNS:
    def __init__(self, host=HOST_PREDETERMINADO, puerto=PUERTO_PREDETERMINADO,
                 archivo_zona=ZONA_PREDETERMINADA, registro=None, max_hilos=32,
                 sufijo=SUFIJO):
        self.host = host
        self.puerto = int(puerto)
        self.registro = registro
        self.sufijo = dns.normalizar_nombre(sufijo)
        self.semaforo = threading.BoundedSemaphore(int(max_hilos))
        self.candado = threading.Lock()
        self.detener = threading.Event()
        self.zona = {}      # nombre -> {tipo: [valores]}
        self.contadores = {}
        self.hilos = set()
        self.udp = None
        self.tcp = None
        if archivo_zona:
            self.cargar_zona(archivo_zona)

    def cargar_zona(self, archivo):
        with open(archivo, "r", encoding="utf-8") as f:
            for nombre, tipos in json.load(f).items():
                for tipo, valores in tipos.items():
                    for valor in valores:
                        self.agregar_registro(nombre, tipo, valor)

    def agregar_registro(self, nombre, tipo, valor):
        """Agrega un registro a la zona. Lanza ValueError si es inválido."""
        nombre = dns.normalizar_nombre(nombre)
        if tipo == "MX":
            valor = (int(valor[0]), dns.normalizar_nombre(valor[1]))
            if not 0 <= valor[0] <= 65535:
                raise ValueError("Preferencia MX fuera de rango")
        elif tipo == "CNAME":
            valor = dns.normalizar_nombre(valor)
        try:
            dns.codificar_rdata(tipo, valor)   # valida antes de guardar
        except OSError as error:
            raise ValueError(f"Dirección inválida para {tipo}: {valor}") from error
        with self.candado:
            self.zona.setdefault(nombre, {}).setdefault(tipo, []).append(valor)

    def _registros_de(self, nombre):
        """Copia de los registros de un nombre (zona + registro central)."""
        with self.candado:
            datos = {t: list(v) for t, v in self.zona.get(nombre, {}).items()}
        if self.registro is not None:
            for d in self.registro.listar_dispositivos():
                propio = d["nombre"].casefold()
                if nombre in (propio, f"{propio}.{self.sufijo}"):
                    tipo = "AAAA" if ":" in d["ip"] else "A"
                    if d["ip"] not in datos.get(tipo, []):
                        datos.setdefault(tipo, []).append(d["ip"])
        return datos

    def resolver(self, nombre, tipo):
        """Salida: (rcode, lista de (nombre, tipo, ttl, valor))."""
        respuestas = []
        visitados = set()
        while nombre not in visitados:
            visitados.add(nombre)
            datos = self._registros_de(nombre)
            if not datos:
                if respuestas:
                    return 0, respuestas
                en_zona = nombre == self.sufijo or nombre.endswith("." + self.sufijo)
                return (3 if en_zona else 5), []
            if "CNAME" in datos and tipo != "CNAME":
                destino = datos["CNAME"][0]
                respuestas.append((nombre, "CNAME", TTL, destino))
                nombre = destino
                continue
            respuestas += [(nombre, tipo, TTL, v) for v in datos.get(tipo, [])]
            return 0, respuestas
        return 2, []   # ciclo de CNAME

    def procesar(self, datos, por_udp):
        """Recibe los bytes de una consulta y devuelve los de la respuesta (o None)."""
        if len(datos) < 12:
            return None
        ident, flags = struct.unpack_from("!2H", datos)
        if flags & dns.FLAG_QR:
            return None     # nunca responder a una respuesta
        base = dns.FLAG_QR | (flags & dns.FLAG_RD)
        try:
            consulta = dns.interpretar_mensaje(datos)
            if len(consulta["preguntas"]) != 1:
                raise ValueError("Se espera exactamente una pregunta")
            nombre, qtype, qclass = consulta["preguntas"][0]
            pregunta = (nombre, qtype, qclass)
            dns.codificar_nombre(nombre)
        except ValueError:
            return dns.construir_respuesta(ident, base | 1, None)   # FORMERR
        tipo = dns.NOMBRES_TIPO.get(qtype)
        if flags & 0x7800 or qclass != dns.CLASE_IN or tipo is None:
            return dns.construir_respuesta(ident, base | 4, pregunta)   # NOTIMP
        try:
            rcode, respuestas = self.resolver(nombre, tipo)
            flags_r = base | rcode | (dns.FLAG_AA if rcode != 5 else 0)
            salida = dns.construir_respuesta(ident, flags_r, pregunta, respuestas)
        except Exception as error:
            print("Error al resolver:", error, flush=True)
            return dns.construir_respuesta(ident, base | 2, pregunta)   # SERVFAIL
        if por_udp and len(salida) > MAX_UDP:
            salida = dns.construir_respuesta(ident, flags_r | dns.FLAG_TC, pregunta)
        texto = dns.RCODES[rcode]
        with self.candado:
            self.contadores[texto] = self.contadores.get(texto, 0) + 1
        print(f"Consulta {nombre} {tipo} -> {texto} ({len(respuestas)} registro(s))", flush=True)
        return salida

    def atender_udp(self, datos, direccion):
        respuesta = self.procesar(datos, por_udp=True)
        if respuesta:
            self.udp.sendto(respuesta, direccion)

    def atender_tcp(self, conn, direccion):
        """Atiende varias consultas por la misma conexión hasta que se cierre."""
        with conn:
            conn.settimeout(5)
            with conn.makefile("rb") as lector:
                while not self.detener.is_set():
                    prefijo = lector.read(2)
                    if len(prefijo) != 2:
                        return
                    largo = struct.unpack("!H", prefijo)[0]
                    datos = lector.read(largo)
                    if len(datos) != largo:
                        return
                    respuesta = self.procesar(datos, por_udp=False)
                    if respuesta is None:
                        return
                    conn.sendall(struct.pack("!H", len(respuesta)) + respuesta)

    def _trabajador(self, funcion, argumentos):
        try:
            funcion(*argumentos)
        except OSError as error:
            if not self.detener.is_set():
                print("Conexión interrumpida:", error, flush=True)
        finally:
            with self.candado:
                self.hilos.discard(threading.current_thread())
            self.semaforo.release()

    def _lanzar(self, funcion, *argumentos):
        """Crea un hilo si hay cupo; si no, la petición se descarta."""
        if not self.semaforo.acquire(timeout=0.5):
            return False
        hilo = threading.Thread(target=self._trabajador, args=(funcion, argumentos), daemon=True)
        with self.candado:
            self.hilos.add(hilo)
        hilo.start()
        return True

    def _bucle_udp(self):
        while not self.detener.is_set():
            try:
                datos, direccion = self.udp.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue    # Windows: un cliente UDP cerró antes de recibir
            except OSError:
                break
            self._lanzar(self.atender_udp, datos, direccion)

    def _bucle_tcp(self):
        while not self.detener.is_set():
            try:
                conn, direccion = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._lanzar(self.atender_tcp, conn, direccion):
                conn.close()

    def iniciar(self):
        """Abre los sockets y arranca los bucles en segundo plano (no bloquea)."""
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.udp.bind((self.host, self.puerto))
            self.puerto = self.udp.getsockname()[1]    # útil si puerto=0
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.tcp.bind((self.host, self.puerto))
            self.tcp.listen(32)
        except OSError:
            self.udp.close()
            self.tcp.close()
            raise
        self.udp.settimeout(0.5)
        self.tcp.settimeout(0.5)
        self.bucles = [threading.Thread(target=f, daemon=True)
                       for f in (self._bucle_udp, self._bucle_tcp)]
        for hilo in self.bucles:
            hilo.start()
        return self.puerto

    def cerrar(self):
        """Deja de aceptar, espera a los hilos en curso y cierra los sockets."""
        self.detener.set()
        for hilo in getattr(self, "bucles", []):
            hilo.join(timeout=2)
        with self.candado:
            pendientes = list(self.hilos)
        for hilo in pendientes:
            hilo.join(timeout=2)
        for sock in (self.udp, self.tcp):
            if sock is not None:
                sock.close()


def main():
    parser = argparse.ArgumentParser(description="Servidor DNS de laboratorio")
    parser.add_argument("--host", default=HOST_PREDETERMINADO)
    parser.add_argument("--puerto", type=int, default=PUERTO_PREDETERMINADO)
    parser.add_argument("--zona", default=ZONA_PREDETERMINADA)
    args = parser.parse_args()
    try:
        servidor = ServidorDNS(args.host, args.puerto, args.zona)
        servidor.iniciar()
    except (OSError, ValueError) as error:
        raise SystemExit(f"Error iniciando servidor DNS: {error}") from error
    print(f"Servidor DNS activo en {servidor.host}:{servidor.puerto} (UDP y TCP). Ctrl+C para detener.")
    try:
        while not servidor.detener.wait(0.5):
            pass
    except KeyboardInterrupt:
        print("\nApagando servidor...")
    finally:
        servidor.cerrar()
        print("Servidor DNS detenido. Consultas atendidas:", servidor.contadores)


if __name__ == "__main__":
    main()
