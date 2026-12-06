#!/usr/bin/env python3
"""Formato de mensajes DNS (RFC 1035) para el módulo DNS del proyecto final.

Lo usan ClienteDNS.py y ServidorDNS.py. Solo arma y lee bytes: no abre sockets.

ESTRUCTURA DE UN MENSAJE DNS
    Cabecera (12 bytes): ID | FLAGS | QDCOUNT | ANCOUNT | NSCOUNT | ARCOUNT
    FLAGS (16 bits):     QR(1) Opcode(4) AA(1) TC(1) RD(1) RA(1) Z(3) RCODE(4)
    Pregunta:            QNAME | QTYPE(2) | QCLASS(2)
    Registro (RR):       NAME | TYPE(2) | CLASS(2) | TTL(4) | RDLENGTH(2) | RDATA

    Un nombre viaja como etiquetas [longitud][texto]... terminadas en 0.
    Compresión: un byte que empieza con los bits 11 es, junto con el
    siguiente, un puntero (14 bits) a un nombre ya escrito en el mensaje.
"""

import socket
import struct

TIPOS = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "AAAA": 28}
NOMBRES_TIPO = {v: k for k, v in TIPOS.items()}
CLASE_IN = 1

FLAG_QR = 0x8000   # es respuesta
FLAG_AA = 0x0400   # respuesta autoritativa
FLAG_TC = 0x0200   # truncada
FLAG_RD = 0x0100   # recursión deseada
FLAG_RA = 0x0080   # recursión disponible

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED"}


def normalizar_nombre(nombre):
    """Valida un nombre de dominio y lo devuelve en minúsculas y sin punto final."""
    if not isinstance(nombre, str):
        raise ValueError("El nombre de dominio debe ser texto")
    nombre = nombre.strip().rstrip(".").lower()
    if not nombre:
        raise ValueError("El nombre de dominio está vacío")
    etiquetas = nombre.split(".")
    for etiqueta in etiquetas:
        if not 1 <= len(etiqueta) <= 63:
            raise ValueError(f"Etiqueta vacía o mayor a 63 caracteres en '{nombre}'")
        if not all(c.isascii() and (c.isalnum() or c in "-_") for c in etiqueta):
            raise ValueError(f"Caracteres no permitidos en el dominio '{nombre}'")
    if len(nombre) > 253:
        raise ValueError("Nombre de dominio demasiado largo")
    return nombre


def codificar_nombre(nombre):
    """'www.ipn.mx' -> b'\\x03www\\x03ipn\\x02mx\\x00' ('' es la raíz)."""
    salida = b""
    for etiqueta in filter(None, nombre.split(".")):
        datos = etiqueta.encode("ascii")
        salida += bytes([len(datos)]) + datos
    return salida + b"\x00"


def leer_nombre(mensaje, pos):
    """
    Lee un nombre a partir de pos, siguiendo punteros de compresión.

    Salida: (nombre, posición del primer byte después del nombre).
    Lanza ValueError si el mensaje está mal formado.
    """
    etiquetas = []
    fin = None          # a dónde regresar después del primer puntero
    limite = pos        # cada puntero debe ir hacia atrás: evita ciclos
    total = 0
    while True:
        if pos >= len(mensaje):
            raise ValueError("Nombre DNS incompleto")
        largo = mensaje[pos]
        if largo & 0xC0 == 0xC0:
            if pos + 1 >= len(mensaje):
                raise ValueError("Puntero DNS incompleto")
            destino = ((largo & 0x3F) << 8) | mensaje[pos + 1]
            if destino >= limite:
                raise ValueError("Puntero DNS inválido")
            if fin is None:
                fin = pos + 2
            pos = limite = destino
        elif largo & 0xC0:
            raise ValueError("Tipo de etiqueta DNS no soportado")
        elif largo == 0:
            return ".".join(etiquetas), (fin if fin is not None else pos + 1)
        else:
            trozo = mensaje[pos + 1:pos + 1 + largo]
            total += largo + 1
            if len(trozo) != largo or total > 254:
                raise ValueError("Etiqueta DNS inválida")
            etiquetas.append(trozo.decode("ascii", errors="replace").lower())
            pos += 1 + largo


def codificar_rdata(tipo, valor):
    """Convierte el valor de un registro a sus bytes RDATA."""
    if tipo == "A":
        return socket.inet_pton(socket.AF_INET, valor)
    if tipo == "AAAA":
        return socket.inet_pton(socket.AF_INET6, valor)
    if tipo == "MX":
        preferencia, servidor = valor
        return struct.pack("!H", preferencia) + codificar_nombre(servidor)
    if tipo in ("CNAME", "NS"):
        return codificar_nombre(valor)
    raise ValueError(f"Tipo de registro no soportado: {tipo}")


def _leer_rdata(mensaje, pos, largo, tipo):
    datos = mensaje[pos:pos + largo]
    if tipo == "A" and largo == 4:
        return socket.inet_ntop(socket.AF_INET, datos)
    if tipo == "AAAA" and largo == 16:
        return socket.inet_ntop(socket.AF_INET6, datos)
    if tipo == "MX" and largo >= 3:
        preferencia = struct.unpack("!H", datos[:2])[0]
        return (preferencia, leer_nombre(mensaje, pos + 2)[0])
    if tipo in ("CNAME", "NS"):
        return leer_nombre(mensaje, pos)[0]
    if tipo in ("A", "AAAA", "MX"):
        raise ValueError(f"RDATA de longitud inválida para {tipo}")
    return datos.hex()


def construir_consulta(ident, nombre, tipo):
    """Mensaje de consulta con una sola pregunta y recursión deseada."""
    cabecera = struct.pack("!6H", ident, FLAG_RD, 1, 0, 0, 0)
    return cabecera + codificar_nombre(nombre) + struct.pack("!2H", TIPOS[tipo], CLASE_IN)


def construir_respuesta(ident, flags, pregunta, respuestas=()):
    """
    Arma una respuesta.

    pregunta:   (nombre, qtype numérico, qclass) o None.
    respuestas: lista de (nombre, tipo texto, ttl, valor).
    """
    cuerpo = b""
    if pregunta:
        cuerpo += codificar_nombre(pregunta[0]) + struct.pack("!2H", *pregunta[1:])
    for nombre, tipo, ttl, valor in respuestas:
        rdata = codificar_rdata(tipo, valor)
        # Si el dueño es el de la pregunta se usa un puntero al byte 12.
        dueno = b"\xc0\x0c" if pregunta and nombre == pregunta[0] else codificar_nombre(nombre)
        cuerpo += dueno + struct.pack("!2HIH", TIPOS[tipo], CLASE_IN, ttl, len(rdata)) + rdata
    cabecera = struct.pack("!6H", ident, flags, 1 if pregunta else 0, len(respuestas), 0, 0)
    return cabecera + cuerpo


def interpretar_mensaje(mensaje):
    """
    Lee cabecera, preguntas y sección de respuestas de un mensaje DNS.

    Salida: dict {"id", "flags", "rcode", "preguntas", "respuestas"}.
        preguntas:  lista de (nombre, qtype, qclass)
        respuestas: lista de {"nombre", "tipo", "ttl", "valor"}
    Si el mensaje viene truncado (TC) no se leen las respuestas.
    Lanza ValueError si está mal formado.
    """
    try:
        ident, flags, qd, an, _, _ = struct.unpack_from("!6H", mensaje, 0)
        pos = 12
        preguntas = []
        for _ in range(qd):
            nombre, pos = leer_nombre(mensaje, pos)
            qtype, qclass = struct.unpack_from("!2H", mensaje, pos)
            pos += 4
            preguntas.append((nombre, qtype, qclass))
        respuestas = []
        for _ in range(0 if flags & FLAG_TC else an):
            nombre, pos = leer_nombre(mensaje, pos)
            tipo, _, ttl, largo = struct.unpack_from("!2HIH", mensaje, pos)
            pos += 10
            if pos + largo > len(mensaje):
                raise ValueError("Registro DNS incompleto")
            texto = NOMBRES_TIPO.get(tipo, str(tipo))
            respuestas.append({"nombre": nombre, "tipo": texto, "ttl": ttl,
                               "valor": _leer_rdata(mensaje, pos, largo, texto)})
            pos += largo
    except struct.error as error:
        raise ValueError(f"Mensaje DNS incompleto: {error}") from error
    return {"id": ident, "flags": flags, "rcode": flags & 0x000F,
            "preguntas": preguntas, "respuestas": respuestas}
