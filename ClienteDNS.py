#!/usr/bin/env python3
"""Cliente DNS para el Proyecto Final de Redes II.

Implementación directa con sockets (UDP, y TCP si la respuesta llega
truncada), sin bibliotecas externas.

Permite consultar registros A, AAAA y MX, maneja dominios inexistentes y
errores, y se integra con el registro central usando SOLO sus métodos
públicos (registrar_dispositivo y listar_dispositivos).

Puede importarse desde HTTP/SNMP/SMTP o usarse como menú de consola.

CONCURRENCIA
    Cada consulta usa su propio socket, así que varios hilos pueden usar la
    misma instancia. Lo compartido es:
        - _historial: protegido con Lock (_candado_historial).
        - número de consultas simultáneas: limitado con BoundedSemaphore.
"""

import argparse
import ipaddress
import secrets
import socket
import struct
import threading
from datetime import datetime

import ProtocoloDNS as dns

SERVIDOR_PREDETERMINADO = "8.8.8.8"  # Para el servidor de laboratorio: --servidor IP --puerto 5300
PUERTO_PREDETERMINADO = 53
TIPOS_CONSULTA = ("A", "AAAA", "MX")


class ErrorDNS(Exception):
    """
    Error de resolución. El atributo codigo indica la causa:
    NXDOMAIN, SERVFAIL, REFUSED, FORMERR, NOTIMP, TIMEOUT, RED o FORMATO.
    """

    def __init__(self, mensaje, codigo):
        super().__init__(mensaje)
        self.codigo = codigo


class ClienteDNS:
    """Resuelve nombres preguntando a un servidor DNS."""

    def __init__(self, servidor=SERVIDOR_PREDETERMINADO, puerto=PUERTO_PREDETERMINADO,
                 timeout=3, intentos=2, max_consultas=8, verbose=False):
        if int(intentos) < 1 or int(max_consultas) < 1:
            raise ValueError("intentos y max_consultas deben ser positivos")
        self.servidor = str(ipaddress.ip_address(servidor))
        self.puerto = int(puerto)
        self.timeout = float(timeout)
        self.intentos = int(intentos)
        self.verbose = verbose
        self._familia = socket.AF_INET6 if ":" in self.servidor else socket.AF_INET
        self._semaforo = threading.BoundedSemaphore(int(max_consultas))
        self._candado_historial = threading.Lock()
        self._historial = []

    def _trazar(self, texto):
        if self.verbose:
            print(texto, flush=True)

    @staticmethod
    def _validar_respuesta(datos, ident, nombre, tipo):
        """Devuelve el mensaje interpretado, o None si no responde a esta consulta."""
        mensaje = dns.interpretar_mensaje(datos)
        if (mensaje["id"] != ident or not mensaje["flags"] & dns.FLAG_QR
                or mensaje["preguntas"] != [(nombre, dns.TIPOS[tipo], dns.CLASE_IN)]):
            return None
        return mensaje

    def _por_udp(self, consulta, ident, nombre, tipo):
        with socket.socket(self._familia, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((self.servidor, self.puerto))  # descarta otros orígenes
            for intento in range(1, self.intentos + 1):
                self._trazar(f"Cliente -> UDP consulta id={ident} {nombre} {tipo} (intento {intento})")
                sock.send(consulta)
                try:
                    for _ in range(5):  # tolera datagramas ajenos o atrasados
                        mensaje = self._validar_respuesta(sock.recv(4096), ident, nombre, tipo)
                        if mensaje is not None:
                            return mensaje
                except socket.timeout:
                    continue
        raise ErrorDNS(f"El servidor DNS {self.servidor}:{self.puerto} no respondió", "TIMEOUT")

    def _por_tcp(self, consulta, ident, nombre, tipo):
        """En TCP cada mensaje va precedido por su longitud en 2 bytes."""
        self._trazar("Cliente -> respuesta truncada (TC=1); se repite por TCP")
        with socket.create_connection((self.servidor, self.puerto), self.timeout) as sock:
            sock.sendall(struct.pack("!H", len(consulta)) + consulta)
            with sock.makefile("rb") as lector:
                prefijo = lector.read(2)
                if len(prefijo) != 2:
                    raise ValueError("El servidor cerró la conexión TCP")
                largo = struct.unpack("!H", prefijo)[0]
                datos = lector.read(largo)
        mensaje = self._validar_respuesta(datos, ident, nombre, tipo)
        if mensaje is None:
            raise ValueError("La respuesta TCP no corresponde a la consulta")
        return mensaje

    def consultar(self, nombre, tipo="A"):
        """
        Hace una consulta DNS.

        Entrada:
            nombre (str): dominio, por ejemplo "www.ipn.mx".
            tipo (str): "A", "AAAA" o "MX".

        Salida:
            dict {"nombre", "tipo", "servidor", "autoritativa", "registros",
                  "alias", "fecha_hora"}
            registros: lista de {"nombre", "tipo", "ttl", "valor"} del tipo
                pedido. En MX, valor es (preferencia, servidor_de_correo).
                Lista vacía = el dominio existe pero no tiene ese tipo.
            alias: lista de registros CNAME recibidos.

        Errores:
            ValueError si el nombre o el tipo no son válidos.
            ErrorDNS si el dominio no existe o falla la resolución.
        """
        nombre = dns.normalizar_nombre(nombre)
        tipo = str(tipo).strip().upper()
        if tipo not in TIPOS_CONSULTA:
            raise ValueError(f"Tipo no soportado: {tipo} (use A, AAAA o MX)")

        ident = secrets.randbits(16)
        consulta = dns.construir_consulta(ident, nombre, tipo)
        estado = "ERROR"
        try:
            with self._semaforo:
                mensaje = self._por_udp(consulta, ident, nombre, tipo)
                if mensaje["flags"] & dns.FLAG_TC:
                    mensaje = self._por_tcp(consulta, ident, nombre, tipo)
            estado = dns.RCODES.get(mensaje["rcode"], str(mensaje["rcode"]))
            self._trazar(f"Servidor -> {estado}, {len(mensaje['respuestas'])} registro(s)")
            if estado == "NXDOMAIN":
                raise ErrorDNS(f"El dominio '{nombre}' no existe", estado)
            if estado != "NOERROR":
                raise ErrorDNS(f"El servidor DNS respondió {estado} para '{nombre}'", estado)
        except ErrorDNS as error:
            estado = error.codigo
            raise
        except socket.timeout as error:
            estado = "TIMEOUT"
            raise ErrorDNS("Tiempo de espera agotado", estado) from error
        except OSError as error:
            estado = "RED"
            raise ErrorDNS(f"Error de red al consultar DNS: {error}", estado) from error
        except ValueError as error:
            estado = "FORMATO"
            raise ErrorDNS(f"Respuesta DNS inválida: {error}", estado) from error
        finally:
            fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with self._candado_historial:
                self._historial.append({"nombre": nombre, "tipo": tipo,
                                        "estado": estado, "fecha_hora": fecha})

        return {
            "nombre": nombre,
            "tipo": tipo,
            "servidor": self.servidor,
            "autoritativa": bool(mensaje["flags"] & dns.FLAG_AA),
            "registros": [r for r in mensaje["respuestas"] if r["tipo"] == tipo],
            "alias": [r for r in mensaje["respuestas"] if r["tipo"] == "CNAME"],
            "fecha_hora": fecha,
        }

    def resolver_ipv4(self, nombre):
        """Lista de direcciones IPv4 (registros A)."""
        return [r["valor"] for r in self.consultar(nombre, "A")["registros"]]

    def resolver_ipv6(self, nombre):
        """Lista de direcciones IPv6 (registros AAAA)."""
        return [r["valor"] for r in self.consultar(nombre, "AAAA")["registros"]]

    def consultar_mx(self, nombre):
        """Lista de (preferencia, servidor), la preferencia menor primero."""
        return sorted(r["valor"] for r in self.consultar(nombre, "MX")["registros"])

    def listar_historial(self):
        """Copia de las consultas hechas (nombre, tipo, estado, fecha_hora)."""
        with self._candado_historial:
            return [dict(h) for h in self._historial]


# ============================================================
# INTEGRACIÓN CON EL REGISTRO CENTRAL (solo métodos públicos)
# ============================================================

def registrar_por_dominio(registro, cliente, dominio, tipo_dispositivo):
    """
    Resuelve un dominio y lo da de alta como dispositivo: nombre = dominio,
    ip = primera dirección A (o AAAA si no tiene A).

    Salida: el dispositivo creado.
    Errores: ErrorDNS (resolución) o ValueError (datos inválidos o repetidos).
    """
    dominio = dns.normalizar_nombre(dominio)
    direcciones = cliente.resolver_ipv4(dominio) or cliente.resolver_ipv6(dominio)
    if not direcciones:
        raise ErrorDNS(f"'{dominio}' no tiene registros A ni AAAA", "SIN_DATOS")
    return registro.registrar_dispositivo(dominio, direcciones[0], tipo_dispositivo)


def identificar_por_dominio(registro, cliente, dominio):
    """
    Dice qué dispositivos registrados corresponden a un dominio: los que se
    llaman igual o tienen alguna de las IP a las que resuelve.

    Salida: dict {"dominio", "direcciones", "dispositivos"}.
    Errores: ErrorDNS o ValueError.
    """
    dominio = dns.normalizar_nombre(dominio)
    direcciones = cliente.resolver_ipv4(dominio) + cliente.resolver_ipv6(dominio)
    canonicas = {str(ipaddress.ip_address(d)) for d in direcciones}
    dispositivos = [d for d in registro.listar_dispositivos()
                    if d["ip"] in canonicas or d["nombre"].casefold() == dominio]
    return {"dominio": dominio, "direcciones": direcciones, "dispositivos": dispositivos}


def formatear_resultado(resultado):
    """Convierte la salida de consultar() en texto para mostrar."""
    origen = "autoritativa" if resultado["autoritativa"] else "no autoritativa"
    lineas = [f"{resultado['nombre']} [{resultado['tipo']}] "
              f"(servidor {resultado['servidor']}, respuesta {origen})"]
    for r in resultado["alias"]:
        lineas.append(f"  {r['nombre']}  CNAME -> {r['valor']}")
    for r in resultado["registros"]:
        valor = r["valor"]
        if r["tipo"] == "MX":
            valor = f"preferencia {valor[0]}, servidor {valor[1]}"
        lineas.append(f"  {r['nombre']}  {r['tipo']}  TTL={r['ttl']}  {valor}")
    if not resultado["registros"]:
        lineas.append(f"  El dominio existe pero no tiene registros {resultado['tipo']}")
    return "\n".join(lineas)


# ============================================================
# MENÚ DE CONSOLA: solo se ejecuta si se invoca el archivo.
# ============================================================

def menu_interactivo(cliente, registro):
    while True:
        print("\n========== CLIENTE DNS ==========")
        print("1. Resolver IPv4 (A)")
        print("2. Consultar AAAA")
        print("3. Consultar MX")
        print("4. Registrar dispositivo por dominio")
        print("5. Identificar dispositivos de un dominio")
        print("6. Ver dispositivos registrados")
        print("7. Ver historial de consultas")
        print("8. Salir")
        opcion = input("Selecciona una opción: ").strip()
        try:
            if opcion in ("1", "2", "3"):
                tipo = TIPOS_CONSULTA[int(opcion) - 1]
                print(formatear_resultado(cliente.consultar(input("Dominio: "), tipo)))
            elif opcion == "4":
                dominio = input("Dominio: ")
                tipo = input("Tipo de dispositivo: ")
                print("Registrado:", registrar_por_dominio(registro, cliente, dominio, tipo))
            elif opcion == "5":
                info = identificar_por_dominio(registro, cliente, input("Dominio: "))
                print("Direcciones:", ", ".join(info["direcciones"]) or "ninguna")
                for d in info["dispositivos"] or ["Ningún dispositivo registrado coincide"]:
                    print(" ", d)
            elif opcion == "6":
                for d in registro.listar_dispositivos() or ["No hay dispositivos"]:
                    print(d)
            elif opcion == "7":
                for h in cliente.listar_historial() or ["Sin consultas"]:
                    print(h)
            elif opcion == "8":
                break
            else:
                print("Opción incorrecta")
        except ErrorDNS as error:
            print(f"Error DNS [{error.codigo}]: {error}")
        except ValueError as error:
            print("Error:", error)


def main():
    parser = argparse.ArgumentParser(description="Cliente DNS con sockets de Python")
    parser.add_argument("--servidor", default=SERVIDOR_PREDETERMINADO, help="IP del servidor DNS")
    parser.add_argument("--puerto", type=int, default=PUERTO_PREDETERMINADO)
    parser.add_argument("--timeout", type=float, default=3)
    parser.add_argument("--verbose", action="store_true", help="Muestra el intercambio")
    args = parser.parse_args()

    from registro import Registro  # solo el menú crea un registro propio
    try:
        cliente = ClienteDNS(args.servidor, args.puerto, args.timeout, verbose=args.verbose)
        menu_interactivo(cliente, Registro())
    except ValueError as error:
        raise SystemExit(f"Configuración inválida: {error}") from error
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    main()
