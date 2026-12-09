#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
snmp_cliente.py — Módulo 3 (SNMP) listo para ejecutar en el EQUIPO CLIENTE.

Un solo archivo, SIN dependencias externas (solo librería estándar de Python 3.8+).
Incluye todo lo que pide el proyecto final:

  * Cliente SNMPv1 / SNMPv2c real sobre sockets UDP (puerto 161).
  * Codificación y decodificación ASN.1 / BER de los mensajes (no es simulación).
  * GET, GETNEXT, GETBULK y SET; walk automático de tablas de la MIB-II.
  * Consulta de información del dispositivo, de sus interfaces y de estadísticas
    de tráfico (bps calculados con deltas de contadores Counter32/Counter64).
  * Detección de dispositivos que NO responden (timeout, reintentos, ICMP
    "port unreachable") y registro de resultados en CSV / JSONL / JSON.
  * Receptor de TRAP (UDP 162) y emisor de TRAP para probar las alertas.
  * Agente SNMP de laboratorio embebido, para que el cliente funcione sin
    necesidad de un router físico (modo `demo` y modo `agente`).

Uso rápido (prueba todo en localhost, sin configurar nada):

    python3 snmp_cliente.py demo

Uso contra un agente real del laboratorio:

    python3 snmp_cliente.py interfaces 192.168.1.1 --comunidad public --ber
    python3 snmp_cliente.py trafico    192.168.1.1 --muestras 5 --intervalo 2
    python3 snmp_cliente.py escanear   --lista dispositivos_ejemplo.csv
    python3 snmp_cliente.py monitor    --lista dispositivos_ejemplo.csv --cada 10

Salida esperada y códigos de retorno: 0 = todo OK, 2 = hubo dispositivos sin
respuesta o anomalías, 1 = error de uso/red.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

# ===========================================================================
# 1. CONSTANTES DEL PROTOCOLO (RFC 1155 / 1157 / 1902 / 1905 / 1213 / 3418)
# ===========================================================================

# --- Etiquetas ASN.1 / BER universales -------------------------------------
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30

# --- Tipos de objeto SMI (etiquetas específicas de SNMP) -------------------
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46
TAG_UNSIGNED32 = TAG_GAUGE32  # mismo tag en la práctica

# --- Excepciones SNMPv2c dentro de un VarBind -----------------------------
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

# --- Tipos de PDU (CONTEXT, construcción) ---------------------------------
PDU_GET_REQUEST = 0xA0      # 0
PDU_GET_NEXT_REQUEST = 0xA1  # 1
PDU_GET_RESPONSE = 0xA2      # 2
PDU_SET_REQUEST = 0xA3       # 3
PDU_TRAP_REQUEST = 0xA4      # 4 (SNMPv1)
PDU_GET_BULK_REQUEST = 0xA5  # 5 (SNMPv2c)
PDU_INFORM_REQUEST = 0xA6    # 6
PDU_SNMPV2_TRAP = 0xA7       # 7

NOMBRES_PDU = {
    PDU_GET_REQUEST: "GetRequest",
    PDU_GET_NEXT_REQUEST: "GetNextRequest",
    PDU_GET_RESPONSE: "GetResponse",
    PDU_SET_REQUEST: "SetRequest",
    PDU_TRAP_REQUEST: "Trap (v1)",
    PDU_GET_BULK_REQUEST: "GetBulkRequest",
    PDU_INFORM_REQUEST: "InformRequest",
    PDU_SNMPV2_TRAP: "SNMPv2-Trap",
}

VERSION_V1 = 0
VERSION_V2C = 1
NOMBRES_VERSION = {VERSION_V1: "v1", VERSION_V2C: "v2c"}

# --- error-status (RFC 1905 / 3411) ---------------------------------------
ESTADOS_ERROR = {
    0: "noError",
    1: "tooBig",
    2: "noSuchName (v1)",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "commitWriteFailed",
    14: "undoFailed",
    15: "authorizationError",
    16: "notWritable",
    17: "inconsistentName",
}

# --- ifOperStatus (MIB-II) -------------------------------------------------
ESTADO_INTERFAZ = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

# --- OIDs estándar usados por el módulo -----------------------------------
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"
OID_SYS_SERVICES = "1.3.6.1.2.1.1.7.0"

OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_MTU = "1.3.6.1.2.1.2.2.1.4"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"          # Gauge32, bits por segundo
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"   # ( writable en el agente local )
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"    # ( writable en el agente local )
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"     # Counter32
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"    # Counter32
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"

OID_IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"   # Counter64 (ifXTable)
OID_IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"  # Counter64

OID_IP_ADDR = "1.3.6.1.2.1.4.20.1.1"          # ipAddrTable
OID_TCP_RETRANSMIT = "1.3.6.1.2.1.6.15.0"

OID_SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
OID_LINK_DOWN = "1.3.6.1.6.3.1.1.5.3"
OID_LINK_UP = "1.3.6.1.6.3.1.1.5.4"
OID_COLD_START = "1.3.6.1.6.3.1.1.5.1"
OID_WARM_START = "1.3.6.1.6.3.1.1.5.2"
OID_AUTH_FAILURE = "1.3.6.1.6.3.1.1.5.5"

# Nombres legibles para imprimir OIDs en la consola.
NOMBRES_OID = {
    OID_SYS_DESCR: "system.sysDescr.0",
    OID_SYS_OBJECT_ID: "system.sysObjectID.0",
    OID_SYS_UPTIME: "system.sysUpTime.0",
    OID_SYS_CONTACT: "system.sysContact.0",
    OID_SYS_NAME: "system.sysName.0",
    OID_SYS_LOCATION: "system.sysLocation.0",
    OID_SYS_SERVICES: "system.sysServices.0",
    OID_IF_NUMBER: "interfaces.ifNumber.0",
    OID_SNMP_TRAP_OID: "snmpTrapOID.0",
    OID_LINK_DOWN: "linkDown",
    OID_LINK_UP: "linkUp",
    OID_COLD_START: "coldStart",
    OID_WARM_START: "warmStart",
    OID_AUTH_FAILURE: "authenticationFailure",
}
PREFIJOS_OID = {
    OID_IF_DESCR: "ifTable.ifDescr",
    OID_IF_TYPE: "ifTable.ifType",
    OID_IF_MTU: "ifTable.ifMtu",
    OID_IF_SPEED: "ifTable.ifSpeed",
    OID_IF_ADMIN_STATUS: "ifTable.ifAdminStatus",
    OID_IF_OPER_STATUS: "ifTable.ifOperStatus",
    OID_IF_IN_OCTETS: "ifTable.ifInOctets",
    OID_IF_IN_ERRORS: "ifTable.ifInErrors",
    OID_IF_OUT_OCTETS: "ifTable.ifOutOctets",
    OID_IF_OUT_ERRORS: "ifTable.ifOutErrors",
    OID_IF_HC_IN_OCTETS: "ifXTable.ifHCInOctets",
    OID_IF_HC_OUT_OCTETS: "ifXTable.ifHCOutOctets",
    OID_IP_ADDR: "ipAddrTable.ipAdEntAddr",
    OID_TCP_RETRANSMIT: "tcp.tcpRetransSegs.0",
}
TRAPS_GENERICOS_V1 = {
    0: "coldStart",
    1: "warmStart",
    2: "linkDown",
    3: "linkUp",
    4: "authenticationFailure",
    5: "egpLoss",
    6: "enterpriseSpecific",
}


# ===========================================================================
# 2. CODIFICACIÓN ASN.1 / BER  (longitud, TLV, enteros, OID, valores SMI)
# ===========================================================================

class SNMPError(Exception):
    """Error de protocolo o de comunicación SNMP."""


class SNMPTimeoutError(SNMPError):
    """El agente no respondió dentro del tiempo límite (dispositivo caído)."""


class SNMPUnreachableError(SNMPError):
    """El destino respondió ICMP 'port unreachable': no hay agente SNMP escuchando."""


def _codificar_longitud(longitud: int) -> bytes:
    """Longitud BER: forma corta (<128) o forma larga (0x81/0x82 + bytes)."""
    if longitud < 0x80:
        return bytes([longitud])
    cuerpo = []
    n = longitud
    while n > 0:
        cuerpo.append(n & 0xFF)
        n >>= 8
    cuerpo.reverse()
    return bytes([0x80 | len(cuerpo)]) + bytes(cuerpo)


def _tlv(etiqueta: int, contenido: bytes) -> bytes:
    """Construye un triplet TLV: Tag + Length + Value."""
    return bytes([etiqueta]) + _codificar_longitud(len(contenido)) + contenido


def _entero_ber(valor: int) -> bytes:
    """Entero con signo en complemento a dos, con el mínimo número de bytes."""
    if valor == 0:
        return b"\x00"
    negativo = valor < 0
    if negativo:
        nbytes = 1
        while -(1 << (8 * nbytes - 1)) > valor:
            nbytes += 1
        return valor.to_bytes(nbytes, "big", signed=True)
    nbytes = (valor.bit_length() + 8) // 8
    datos = valor.to_bytes(nbytes, "big", signed=False)
    return datos


def codificar_entero(valor: int) -> bytes:
    return _tlv(TAG_INTEGER, _entero_ber(int(valor)))


def codificar_unsigned(tag: int, valor: int) -> bytes:
    """Counter32 / Gauge32 / TimeTicks / Counter64: enteros sin signo."""
    n = max(0, int(valor))
    datos = _entero_ber(n) if n else b"\x00"
    return _tlv(tag, datos)


def codificar_octeto_string(texto) -> bytes:
    datos = texto.encode("utf-8") if isinstance(texto, str) else bytes(texto)
    return _tlv(TAG_OCTET_STRING, datos)


def codificar_null() -> bytes:
    return b"\x05\x00"


def _codificar_subid(n: int) -> bytes:
    """Sub-identificador base 128 (bit 0x80 = "sigue otro byte")."""
    if n < 0x80:
        return bytes([n])
    partes = [n & 0x7F]
    n >>= 7
    while n > 0:
        partes.append((n & 0x7F) | 0x80)
        n >>= 7
    partes.reverse()
    return bytes(partes)


def codificar_oid(oid: str) -> bytes:
    """OID -> BER. Los dos primeros componentes se empaquetan en un solo byte."""
    partes = [int(p) for p in oid.strip().strip(".").split(".") if p != ""]
    if len(partes) < 2:
        raise ValueError(f"OID inválido: {oid}")
    if partes[0] > 2 or (partes[0] == 2 and partes[1] > 1):
        raise ValueError(f"OID fuera del arco ITU-T/ISO: {oid}")
    cuerpo = bytearray([40 * partes[0] + partes[1]])
    for sub in partes[2:]:
        cuerpo.extend(_codificar_subid(sub))
    return _tlv(TAG_OID, bytes(cuerpo))


def codificar_direccion_ipv4(direccion: str) -> bytes:
    return _tlv(TAG_IPADDRESS, socket.inet_aton(direccion))


def codificar_valor(tag: int, valor):
    """Serializa el VALOR de un VarBind según su tipo SMI."""
    if tag == TAG_INTEGER:
        return codificar_entero(valor)
    if tag == TAG_OCTET_STRING:
        return codificar_octeto_string(valor)
    if tag == TAG_OID:
        return codificar_oid(valor)
    if tag == TAG_NULL:
        return codificar_null()
    if tag == TAG_IPADDRESS:
        return codificar_direccion_ipv4(str(valor))
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return codificar_unsigned(tag, valor)
    if tag == TAG_OPAQUE:
        datos = valor if isinstance(valor, (bytes, bytearray)) else str(valor).encode()
        return _tlv(TAG_OPAQUE, bytes(datos))
    if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
        return _tlv(tag, b"")
    raise ValueError(f"Tipo SNMP no soportado: {hex(tag)}")


def construir_mensaje(comunidad: str, tipo_pdu: int, request_id: int, varbinds,
                      version: int = VERSION_V2C, error_status: int = 0,
                      error_index: int = 0) -> bytes:
    """Ensambla el mensaje SNMP completo.

    Message ::= SEQUENCE {
        version     INTEGER,            -- 0 = v1, 1 = v2c, 3 = v2u
        community   OCTET STRING,       -- 'password' de la comunidad
        pdu         SEQUENCE { request-id, error-status, error-index,
                               varbind-list } }
    """
    lista_vb = bytearray()
    for item in varbinds:
        if isinstance(item, str):                       # GET/GETNEXT: solo OID
            vb = _tlv(TAG_SEQUENCE, codificar_oid(item) + codificar_null())
        elif isinstance(item, tuple) and len(item) == 3:  # SET/Response: (oid, tag, val)
            oid, tag, val = item
            vb = _tlv(TAG_SEQUENCE, codificar_oid(oid) + codificar_valor(tag, val))
        else:
            raise ValueError(f"VarBind no reconocido: {item!r}")
        lista_vb.extend(vb)

    contenido_pdu = (
        codificar_entero(request_id)
        + codificar_entero(error_status)
        + codificar_entero(error_index)
        + _tlv(TAG_SEQUENCE, bytes(lista_vb))
    )
    cuerpo = (
        codificar_entero(version)
        + codificar_octeto_string(comunidad)
        + _tlv(tipo_pdu, contenido_pdu)
    )
    return _tlv(TAG_SEQUENCE, cuerpo)


def construir_trap_v1(comunidad: str, enterprise: str, direccion_agente: str,
                      generico: int, especifico: int, uptime_ticks: int,
                      varbinds, version: int = VERSION_V1) -> bytes:
    """Trap SNMPv1: PDU 0xA4 con formato propio (no lleva request-id)."""
    lista_vb = bytearray()
    for item in varbinds:
        if isinstance(item, str):
            lista_vb.extend(_tlv(TAG_SEQUENCE, codificar_oid(item) + codificar_null()))
        else:
            oid, tag, val = item
            lista_vb.extend(
                _tlv(TAG_SEQUENCE, codificar_oid(oid) + codificar_valor(tag, val))
            )
    contenido = (
        codificar_oid(enterprise)
        + codificar_direccion_ipv4(direccion_agente)
        + codificar_entero(generico)
        + codificar_entero(especifico)
        + codificar_unsigned(TAG_TIMETICKS, uptime_ticks)
        + _tlv(TAG_SEQUENCE, bytes(lista_vb))
    )
    cuerpo = (
        codificar_entero(version)
        + codificar_octeto_string(comunidad)
        + _tlv(PDU_TRAP_REQUEST, contenido)
    )
    return _tlv(TAG_SEQUENCE, cuerpo)


def construir_trap_v2c(comunidad: str, oid_trap: str, uptime_ticks: int,
                       varbinds=(), version: int = VERSION_V2C,
                       request_id: int | None = None) -> bytes:
    """Notification SNMPv2c: PDU 0xA7 con sysUpTime.0 y snmpTrapOID.0."""
    vb = [
        ("1.3.6.1.2.1.1.3.0", TAG_TIMETICKS, uptime_ticks),
        (OID_SNMP_TRAP_OID, TAG_OID, oid_trap),
    ] + list(varbinds)
    rid = request_id if request_id is not None else random.randint(1, 0x7FFFFFFF)
    return construir_mensaje(comunidad, PDU_SNMPV2_TRAP, rid, vb, version=version)


# ===========================================================================
# 3. DECODIFICACIÓN ASN.1 / BER
# ===========================================================================

def _leer_tlv(datos: bytes, offset: int = 0):
    """Devuelve (tag, contenido, nuevo_offset). Valida que no esté truncado."""
    if offset >= len(datos):
        raise SNMPError("Paquete BER truncado: falta la etiqueta")
    tag = datos[offset]
    offset += 1
    if offset >= len(datos):
        raise SNMPError("Paquete BER truncado: falta la longitud")
    primero = datos[offset]
    offset += 1
    if primero < 0x80:
        longitud = primero
    else:
        n_bytes = primero & 0x7F
        if n_bytes == 0 or offset + n_bytes > len(datos):
            raise SNMPError("Longitud BER inválida o truncada")
        longitud = int.from_bytes(datos[offset:offset + n_bytes], "big")
        offset += n_bytes
    fin = offset + longitud
    if fin > len(datos):
        raise SNMPError("Contenido BER truncado")
    return tag, datos[offset:fin], fin


def _decodificar_oid(contenido: bytes) -> str:
    if not contenido:
        return ""
    primero = contenido[0]
    partes = [primero // 40, primero % 40]
    valor = 0
    for b in contenido[1:]:
        valor = (valor << 7) | (b & 0x7F)
        if not (b & 0x80):
            partes.append(valor)
            valor = 0
    return ".".join(str(p) for p in partes)


def _decodificar_valor(tag: int, contenido: bytes):
    if tag == TAG_INTEGER:
        return int.from_bytes(contenido, "big", signed=True) if contenido else 0
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return int.from_bytes(contenido, "big", signed=False) if contenido else 0
    if tag == TAG_OCTET_STRING:
        try:
            return contenido.decode("utf-8")
        except UnicodeDecodeError:
            return contenido.hex(":")
    if tag == TAG_OID:
        return _decodificar_oid(contenido)
    if tag == TAG_IPADDRESS and len(contenido) == 4:
        return socket.inet_ntoa(contenido)
    if tag == TAG_NULL:
        return None
    if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
        return None
    return contenido


def _parsear_pdu(contenido_pdu: bytes, tag_pdu: int) -> dict:
    """Decodifica el cuerpo de una PDU estándar o de un Trap v1."""
    resultado = {"varbinds": []}
    if tag_pdu == PDU_TRAP_REQUEST:
        t, raw, off = _leer_tlv(contenido_pdu, 0)
        resultado["enterprise"] = _decodificar_oid(raw)
        t, raw, off = _leer_tlv(contenido_pdu, off)
        resultado["direccion_agente"] = socket.inet_ntoa(raw) if len(raw) == 4 else raw.hex()
        t, raw, off = _leer_tlv(contenido_pdu, off)
        resultado["generico"] = _decodificar_valor(TAG_INTEGER, raw)
        t, raw, off = _leer_tlv(contenido_pdu, off)
        resultado["especifico"] = _decodificar_valor(TAG_INTEGER, raw)
        t, raw, off = _leer_tlv(contenido_pdu, off)
        resultado["uptime"] = _decodificar_valor(TAG_TIMETICKS, raw)
        _, raw_vb, _ = _leer_tlv(contenido_pdu, off)
        resultado["varbinds"] = _parsear_lista_varbinds(raw_vb)
        return resultado

    _, raw, off = _leer_tlv(contenido_pdu, 0)
    resultado["request_id"] = _decodificar_valor(TAG_INTEGER, raw)
    _, raw, off = _leer_tlv(contenido_pdu, off)
    resultado["error_status"] = _decodificar_valor(TAG_INTEGER, raw)
    _, raw, off = _leer_tlv(contenido_pdu, off)
    resultado["error_index"] = _decodificar_valor(TAG_INTEGER, raw)
    _, raw_vb, _ = _leer_tlv(contenido_pdu, off)
    resultado["varbinds"] = _parsear_lista_varbinds(raw_vb)
    return resultado


def _parsear_lista_varbinds(datos: bytes):
    varbinds = []
    offset = 0
    while offset < len(datos):
        _, raw_vb, offset = _leer_tlv(datos, offset)
        t_oid, raw_oid, boff = _leer_tlv(raw_vb, 0)
        oid = _decodificar_oid(raw_oid)
        t_val, raw_val, _ = _leer_tlv(raw_vb, boff)
        varbinds.append((oid, t_val, _decodificar_valor(t_val, raw_val)))
    return varbinds


def decodificar_mensaje(datos: bytes) -> dict:
    """Decodifica un mensaje SNMP completo recibido por UDP."""
    tag_msg, cuerpo, _ = _leer_tlv(datos, 0)
    if tag_msg != TAG_SEQUENCE:
        raise SNMPError("El mensaje no comienza con SEQUENCE (0x30)")
    t_ver, raw_ver, off = _leer_tlv(cuerpo, 0)
    version = _decodificar_valor(TAG_INTEGER, raw_ver)
    t_com, raw_com, off = _leer_tlv(cuerpo, off)
    comunidad = raw_com.decode("utf-8", errors="replace")
    tag_pdu, contenido_pdu, _ = _leer_tlv(cuerpo, off)
    resultado = _parsear_pdu(contenido_pdu, tag_pdu)
    resultado.update({
        "version": version,
        "comunidad": comunidad,
        "pdu_tipo": tag_pdu,
        "pdu_nombre": NOMBRES_PDU.get(tag_pdu, f"0x{tag_pdu:02X}"),
        "error_status": resultado.get("error_status", 0),
        "error_index": resultado.get("error_index", 0),
        "solicitud_oid": None,
    })
    if tag_pdu == PDU_GET_BULK_REQUEST:
        # En GetBulkRequest: error-status = non-repeaters, error-index = max-repetitions
        resultado["non_repeaters"] = resultado["error_status"]
        resultado["max_repetitions"] = resultado["error_index"]
    return resultado


# ===========================================================================
# 4. VOLCADOS PARA EL INFORME / LA DEFENSA (hex + árbol BER anotado)
# ===========================================================================

NOMBRES_TAG = {
    TAG_INTEGER: "INTEGER",
    TAG_OCTET_STRING: "OCTET STRING",
    TAG_NULL: "NULL",
    TAG_OID: "OBJECT IDENTIFIER",
    TAG_SEQUENCE: "SEQUENCE",
    TAG_IPADDRESS: "IpAddress",
    TAG_COUNTER32: "Counter32",
    TAG_GAUGE32: "Gauge32",
    TAG_TIMETICKS: "TimeTicks",
    TAG_OPAQUE: "Opaque",
    TAG_COUNTER64: "Counter64",
    TAG_NO_SUCH_OBJECT: "noSuchObject",
    TAG_NO_SUCH_INSTANCE: "noSuchInstance",
    TAG_END_OF_MIB_VIEW: "endOfMibView",
}


def hexdump(datos: bytes, max_bytes: int = 128) -> str:
    lineas = []
    for i in range(0, len(datos), 16):
        chunk = datos[i:i + 16]
        hexa = " ".join(f"{b:02x}" for b in chunk)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lineas.append(f"  {i:04x}  {hexa:<47}  |{ascii_}|")
        if i + 16 >= max_bytes:
            lineas.append(f"  ... ({len(datos)} bytes en total)")
            break
    return "\n".join(lineas)


def desglosar_ber(datos: bytes, nivel: int = 0) -> list[str]:
    """Árbol BER anotado: sirve para 'explicar la estructura de la solicitud'."""
    sangria = "  " * (nivel + 1)
    lineas = []
    try:
        tag, contenido, fin = _leer_tlv(datos, 0)
    except SNMPError as exc:
        return [f"{sangria}! {exc}"]

    nombre = NOMBRES_TAG.get(tag)
    pref = f"[{tag & 0x1F}]"
    if nombre is None:
        if (tag & 0xC0) == 0x80:  # CONTEXT-SPECIFIC: las PDU de SNMP
            nombre = f"CONTEXT {pref} ({NOMBRES_PDU.get(tag, 'PDU')})"
        else:
            nombre = f"tag=0x{tag:02X}"

    es_context = (tag & 0xC0) == 0x80          # CONTEXT-SPECIFIC (clase 10)
    if tag == TAG_SEQUENCE or es_context:
        lineas.append(f"{sangria}{nombre} ({len(contenido)} bytes)")
        if es_context:                          # es una PDU: campos fijos
            lineas.extend(_anatomia_pdu(tag, contenido, nivel + 1))
        else:
            off = 0
            while off < len(contenido):
                _, _, nuevo = _leer_tlv(contenido, off)
                lineas.extend(desglosar_ber(contenido[off:nuevo], nivel + 1))
                off = nuevo
    else:
        valor = _decodificar_valor(tag, contenido)
        texto = ""
        if tag == TAG_OID:
            texto = f" = {valor}  ({nombre_oid(valor)})"
        elif isinstance(valor, str):
            texto = f" = {valor!r}"
        elif valor is not None:
            texto = f" = {valor}"
        lineas.append(
            f"{sangria}{nombre} ({len(contenido)} bytes): {contenido.hex()}".rstrip() + texto
        )
    return lineas


def _anatomia_pdu(tag: int, contenido: bytes, nivel: int = 1) -> list[str]:
    """Desglosa los campos fijos de una PDU (request-id, error, varbind-list)."""
    sangria = "  " * (nivel + 1)
    lineas = []
    try:
        if tag == PDU_TRAP_REQUEST:
            campos = [("enterprise", TAG_OID), ("agent-addr", TAG_IPADDRESS),
                      ("generic-trap", TAG_INTEGER), ("specific-trap", TAG_INTEGER),
                      ("time-stamp", TAG_TIMETICKS)]
            off = 0
            for nombre_campo, _ in campos:
                t, raw, off = _leer_tlv(contenido, off)
                val = _decodificar_valor(t, raw)
                extra = TRAPS_GENERICOS_V1.get(val, "") if nombre_campo == "generic-trap" else ""
                lineas.append(f"{sangria}{nombre_campo} = {val}{extra}".rstrip())
            _, raw_vb, _ = _leer_tlv(contenido, off)
            lineas.append(f"{sangria}varbind-list:")
            off2 = 0
            while off2 < len(raw_vb):
                _, raw_vb_item, off2 = _leer_tlv(raw_vb, off2)
                lineas.extend(desglosar_ber(_tlv(TAG_SEQUENCE, raw_vb_item), nivel + 1))
            return lineas

        nombres = ["request-id", "error-status", "error-index"]
        if tag == PDU_GET_BULK_REQUEST:
            nombres[1] = "non-repeaters"
            nombres[2] = "max-repetitions"
        off = 0
        for nombre_campo in nombres:
            t, raw, off = _leer_tlv(contenido, off)
            val = _decodificar_valor(TAG_INTEGER, raw)
            extra = f"  ({ESTADOS_ERROR.get(val, '?')})" if nombre_campo == "error-status" and val else ""
            lineas.append(f"{sangria}{nombre_campo} = {val}{extra}")
        _, raw_vb, off = _leer_tlv(contenido, off)
        lineas.append(f"{sangria}varbind-list ({_contar_varbinds(raw_vb)} entradas)")
        pos = 0
        while pos < len(raw_vb):
            _, item, pos = _leer_tlv(raw_vb, pos)
            lineas.extend(desglosar_ber(_tlv(TAG_SEQUENCE, item), nivel + 1))
    except SNMPError as exc:
        lineas.append(f"{sangria}! {exc}")
    return lineas


def _contar_varbinds(datos: bytes) -> int:
    n, off = 0, 0
    try:
        while off < len(datos):
            _, _, off = _leer_tlv(datos, off)
            n += 1
    except SNMPError:
        pass
    return n


# ===========================================================================
# 5. HELPERS DE OID
# ===========================================================================

def nombre_oid(oid: str) -> str:
    """Nombre legible (sysDescr.0, ifTable.ifInOctets.2) o vacío si no se conoce."""
    if oid in NOMBRES_OID:
        return NOMBRES_OID[oid]
    mejor_prefijo, mejor_nombre = "", ""
    for prefijo, nombre in PREFIJOS_OID.items():
        if (oid == prefijo or oid.startswith(prefijo + ".")) and len(prefijo) > len(mejor_prefijo):
            mejor_prefijo, mejor_nombre = prefijo, nombre
    if mejor_prefijo:
        sufijo = oid[len(mejor_prefijo):].lstrip(".")
        return f"{mejor_nombre}.{sufijo}" if sufijo else mejor_nombre
    return ""


def oid_mayor(a: str, b: str) -> bool:
    """Comparación lexicográfica numérica de OIDs (a > b)."""
    ka = tuple(int(x) for x in a.split(".") if x != "")
    kb = tuple(int(x) for x in b.split(".") if x != "")
    return ka > kb


def oid_siguiente(oid: str) -> str:
    """Aproximación a lexNext: incrementa el último sub-id (marca de fin de walk)."""
    partes = [int(x) for x in oid.strip(".").split(".")]
    partes[-1] += 1
    return ".".join(str(p) for p in partes)


def fmt_timeticks(ticks) -> str:
    if not isinstance(ticks, int):
        return str(ticks)
    segundos = ticks // 100
    dias, resto = divmod(segundos, 86400)
    horas, resto = divmod(resto, 3600)
    minutos, seg = divmod(resto, 60)
    return f"{dias}d {horas:02d}:{minutos:02d}:{seg:02d} ({ticks} ticks)"


def fmt_bytes(n) -> str:
    if not isinstance(n, (int, float)):
        return str(n)
    for unidad, divisor in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024), ("B", 1)):
        if n >= divisor:
            return f"{n / divisor:.2f} {unidad}"
    return f"{n} B"


def fmt_bps(n) -> str:
    if n is None:
        return "-"
    for unidad, divisor in (("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3), ("bit/s", 1)):
        if abs(n) >= divisor:
            return f"{n / divisor:.2f} {unidad}"
    return f"{n:.0f} bit/s"


# ===========================================================================
# 6. CLIENTE SNMP (UDP 161)
# ===========================================================================

class ClienteSNMP:
    """Cliente SNMPv1/v2c real sobre datagramas UDP con timeout y reintentos."""

    def __init__(self, comunidad: str = "public", puerto: int = 161,
                 timeout: float = 2.0, reintentos: int = 2,
                 version: int = VERSION_V2C, verbose: bool = False,
                 mostrar_ber: bool = False):
        self.comunidad = comunidad
        self.puerto = puerto
        self.timeout = timeout
        self.reintentos = reintentos
        self.version = version
        self.verbose = verbose
        self.mostrar_ber = mostrar_ber
        self._lock = threading.Lock()
        self._ctr = int(time.time()) & 0x7FFFF
        self.estadisticas = {
            "enviadas": 0, "recibidas": 0, "timeouts": 0,
            "rechazos_icmp": 0, "tiempo_total_ms": 0.0,
        }

    def _nuevo_request_id(self) -> int:
        with self._lock:
            self._ctr = (self._ctr + 1) % 0x7FFFFFFF
            return self._ctr or 1

    # ------------------------------------------------------------------ core
    def _intercambio(self, host: str, mensaje: bytes, request_id: int,
                     puerto: int, descripcion: str):
        """Envía un datagrama UDP y devuelve la respuesta decodificada."""
        if self.mostrar_ber:
            print(f"\n>>> {descripcion}  {host}:{puerto}  ({len(mensaje)} bytes UDP)")
            print(hexdump(mensaje))
            print("  Árbol BER de la solicitud:")
            print("\n".join(desglosar_ber(mensaje)))
        intento = 0
        while intento <= self.reintentos:
            inicio = time.perf_counter()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                try:
                    # Socket conectado: si el agente no escucha, el kernel entrega
                    # el ICMP "port unreachable" como ConnectionRefused y el
                    # cliente lo distingue de un host apagado (timeout) sin esperar.
                    sock.connect((host, puerto))
                    sock.send(mensaje)
                    with self._lock:
                        self.estadisticas["enviadas"] += 1
                    while True:                     # descarta respuestas fuera de secuencia
                        datos = sock.recv(65535)
                        respuesta = decodificar_mensaje(datos)
                        if respuesta.get("request_id") == request_id:
                            break
                    duracion_ms = (time.perf_counter() - inicio) * 1000
                    with self._lock:
                        self.estadisticas["recibidas"] += 1
                        self.estadisticas["tiempo_total_ms"] += duracion_ms
                    if self.mostrar_ber:
                        print(f"<<< GetResponse ({len(datos)} bytes) en {duracion_ms:.1f} ms")
                        print("  Árbol BER de la respuesta:")
                        print("\n".join(desglosar_ber(datos)))
                    elif self.verbose:
                        print(f"    {descripcion} -> {duracion_ms:.1f} ms", file=sys.stderr)
                    return respuesta, duracion_ms
                except socket.timeout:
                    duracion_ms = (time.perf_counter() - inicio) * 1000
                    intento += 1
                    with self._lock:
                        self.estadisticas["timeouts"] += 1
                    if self.verbose:
                        print(f"    timeout #{intento} hacia {host}:{puerto} "
                              f"({duracion_ms:.0f} ms)", file=sys.stderr)
                except ConnectionRefusedError:
                    with self._lock:
                        self.estadisticas["rechazos_icmp"] += 1
                    raise SNMPUnreachableError(
                        f"{host}:{puerto} envió ICMP 'port unreachable': no hay "
                        "agente SNMP escuchando (servicio detenido o puerto errado)"
                    ) from None
                except OSError as exc:
                    raise SNMPError(f"Error de red SNMP hacia {host}:{puerto}: {exc}") from exc
        raise SNMPTimeoutError(
            f"{host}:{puerto} no respondió tras {self.reintentos + 1} intento(s) "
            f"con timeout de {self.timeout}s"
        )

    def _peticion(self, host: str, tipo_pdu: int, varbinds, puerto=None,
                  error_status=0, error_index=0, descripcion=None):
        puerto = puerto or self.puerto
        rid = self._nuevo_request_id()
        mensaje = construir_mensaje(
            self.comunidad, tipo_pdu, rid, varbinds, version=self.version,
            error_status=error_status, error_index=error_index,
        )
        desc = descripcion or NOMBRES_PDU.get(tipo_pdu, "PDU")
        return self._intercambio(host, mensaje, rid, puerto, desc)

    # ------------------------------------------------------------------ GET
    def get(self, host: str, oids, puerto=None) -> dict:
        """GetRequest: valor exacto de una o varias instancias de OID."""
        if isinstance(oids, str):
            oids = [oids]
        respuesta, _ = self._peticion(host, PDU_GET_REQUEST, list(oids), puerto=puerto,
                                      descripcion=f"GetRequest({len(oids)} OID)")
        self._validar_error(respuesta, host)
        resultado = {}
        for oid, tag, valor in respuesta["varbinds"]:
            if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
                resultado[oid] = None
            else:
                resultado[oid] = valor
        return resultado

    # ------------------------------------------------------------- GETNEXT
    def get_next(self, host: str, oid: str, puerto=None):
        respuesta, _ = self._peticion(host, PDU_GET_NEXT_REQUEST, [oid], puerto=puerto,
                                      descripcion=f"GetNextRequest({nombre_oid(oid) or oid})")
        self._validar_error(respuesta, host)
        if not respuesta["varbinds"]:
            return None
        oid_resp, tag, valor = respuesta["varbinds"][0]
        if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
            return None
        return oid_resp, valor

    # -------------------------------------------------------------- WALK
    def walk(self, host: str, oid_raiz: str, puerto=None, max_pasos: int = 512):
        """Walk clásico: repite GetNextRequest mientras el OID siga en el subárbol."""
        resultados = []
        actual = oid_raiz
        prefijo = oid_raiz.rstrip(".") + "."
        for _ in range(max_pasos):
            siguiente = self.get_next(host, actual, puerto=puerto)
            if siguiente is None:
                break
            oid_resp, valor = siguiente
            if not (oid_resp == oid_raiz or oid_resp.startswith(prefijo)):
                break                       # salió del subárbol: fin de la tabla
            if not oid_mayor(oid_resp, actual):
                break                       # protección contra bucles
            resultados.append((oid_resp, valor))
            actual = oid_resp
        return resultados

    # ------------------------------------------------------------ GETBULK
    def bulk_walk(self, host: str, oid_raiz: str, puerto=None,
                  max_repetitions: int = 10, max_pasos: int = 512):
        """Walk rápido con GetBulkRequest (solo v2c). Cae a walk en v1.

        Se pide una sola columna repetible (non-repeaters=0, max-repetitions=N);
        el agente devuelve N instancias siguientes y aquí se recorta lo que sale
        del subárbol de `oid_raiz`.
        """
        if self.version == VERSION_V1:
            return self.walk(host, oid_raiz, puerto=puerto, max_pasos=max_pasos)
        resultados = []
        actual = oid_raiz
        prefijo = oid_raiz.rstrip(".") + "."
        for _ in range(max_pasos):
            respuesta, _ = self._peticion(
                host, PDU_GET_BULK_REQUEST, [actual], puerto=puerto,
                error_status=0, error_index=max_repetitions,
                descripcion=f"GetBulkRequest(max-rep={max_repetitions})",
            )
            self._validar_error(respuesta, host)
            if not respuesta["varbinds"]:
                # Agente que no implementa GetBulk (típico SNMPv1 puro): degradar
                # a GetNext en lugar de devolver una tabla vacía.
                return self.walk(host, oid_raiz, puerto=puerto, max_pasos=max_pasos)
            nuevos = []
            termino = False
            for oid_resp, tag, valor in respuesta["varbinds"]:
                if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
                    termino = True
                    continue
                if not oid_resp.startswith(prefijo):
                    termino = True          # el agente pasó al siguiente subárbol
                    continue
                if oid_mayor(oid_resp, actual):
                    nuevos.append((oid_resp, valor))
            if not nuevos:
                break
            for item in nuevos:
                if item not in resultados:
                    resultados.append(item)
            actual = nuevos[-1][0]
            if termino or len(nuevos) < max_repetitions:
                break
        return resultados

    # --------------------------------------------------------------- SET
    def set(self, host: str, oid: str, tipo: str, valor, puerto=None):
        """SetRequest. `tipo`: s=string, i=integer, u=unsigned/gauge, t=timeticks,
        a=ipaddress, o=oid, c=counter32, x=counter64."""
        tag = AUTOLES_TIPO.get(tipo[0].lower())
        if tag is None:
            raise ValueError(f"Tipo desconocido '{tipo}' (usa s,i,u,t,a,o,c,x)")
        valor_conv = convertir_valor(tag, valor)
        respuesta, _ = self._peticion(host, PDU_SET_REQUEST, [(oid, tag, valor_conv)],
                                      puerto=puerto, descripcion=f"SetRequest({oid})")
        self._validar_error(respuesta, host)
        for oid_resp, _, valor_resp in respuesta["varbinds"]:
            if oid_resp == oid:
                return valor_resp
        return None

    # ----------------------------------------------------------- validación
    @staticmethod
    def _validar_error(respuesta: dict, host: str):
        estado = respuesta.get("error_status", 0)
        if respuesta["pdu_tipo"] == PDU_GET_BULK_REQUEST:
            return
        if estado:
            indice = respuesta.get("error_index", 0)
            raise SNMPError(
                f"{host}: el agente devolvió error-status={estado} "
                f"({ESTADOS_ERROR.get(estado, 'desconocido')}) en el índice {indice}"
            )

    # ------------------------------------------------- consulta de nivel alto
    def consultar_dispositivo(self, host: str, puerto=None, usar_bulk=True) -> dict:
        """Sistema + interfaces + tráfico. Misma forma de dict que el proyecto."""
        basicos = self.get(
            host,
            [OID_SYS_DESCR, OID_SYS_UPTIME, OID_SYS_NAME, OID_SYS_LOCATION,
             OID_IF_NUMBER],
            puerto=puerto,
        )
        n_if = basicos.get(OID_IF_NUMBER) or 0
        metodo = self.bulk_walk if usar_bulk else self.walk
        descrs = metodo(host, OID_IF_DESCR, puerto=puerto)
        estados = dict(metodo(host, OID_IF_OPER_STATUS, puerto=puerto))
        admin = dict(metodo(host, OID_IF_ADMIN_STATUS, puerto=puerto))
        velocidades = dict(metodo(host, OID_IF_SPEED, puerto=puerto))
        oct_in = dict(metodo(host, OID_IF_IN_OCTETS, puerto=puerto))
        oct_out = dict(metodo(host, OID_IF_OUT_OCTETS, puerto=puerto))
        hc_in = dict(metodo(host, OID_IF_HC_IN_OCTETS, puerto=puerto))
        hc_out = dict(metodo(host, OID_IF_HC_OUT_OCTETS, puerto=puerto))
        errores_in = dict(metodo(host, OID_IF_IN_ERRORS, puerto=puerto))
        errores_out = dict(metodo(host, OID_IF_OUT_ERRORS, puerto=puerto))

        def indice_de(oid):
            return oid.rsplit(".", 1)[-1]

        interfaces = []
        for oid_descr, nombre_if in descrs:
            idx = indice_de(oid_descr)
            clave = lambda base: base + "." + idx
            in_o = hc_in.get(clave(OID_IF_HC_IN_OCTETS))
            out_o = hc_out.get(clave(OID_IF_HC_OUT_OCTETS))
            contadores_64 = in_o is not None and out_o is not None
            if not contadores_64:
                in_o = oct_in.get(clave(OID_IF_IN_OCTETS), 0) or 0
                out_o = oct_out.get(clave(OID_IF_OUT_OCTETS), 0) or 0
            codigo = estados.get(clave(OID_IF_OPER_STATUS))
            interfaces.append({
                "indice": int(idx) if idx.isdigit() else idx,
                "nombre": str(nombre_if),
                "estado": ESTADO_INTERFAZ.get(codigo, str(codigo)),
                "estado_codigo": codigo,
                "administrativo": ESTADO_INTERFAZ.get(admin.get(clave(OID_IF_ADMIN_STATUS))),
                "velocidad_bps": velocidades.get(clave(OID_IF_SPEED)),
                "in_octets": in_o,
                "out_octets": out_o,
                "contadores_64": contadores_64,
                "in_errors": errores_in.get(clave(OID_IF_IN_ERRORS), 0) or 0,
                "out_errors": errores_out.get(clave(OID_IF_OUT_ERRORS), 0) or 0,
            })
        if not interfaces and isinstance(n_if, int) and n_if:
            print(f"    aviso: {host} reporta ifNumber={n_if} pero ifTable vacía",
                  file=sys.stderr)

        return {
            "host": host,
            "puerto": puerto or self.puerto,
            "version": NOMBRES_VERSION.get(self.version, str(self.version)),
            "comunidad": self.comunidad,
            "sysDescr": basicos.get(OID_SYS_DESCR, ""),
            "sysUpTime": basicos.get(OID_SYS_UPTIME, 0),
            "sysName": basicos.get(OID_SYS_NAME, ""),
            "sysLocation": basicos.get(OID_SYS_LOCATION, ""),
            "ifNumber": n_if,
            "interfaces": interfaces,
            "total_in_octets": sum(i["in_octets"] or 0 for i in interfaces),
            "total_out_octets": sum(i["out_octets"] or 0 for i in interfaces),
            "total_in_errors": sum(i["in_errors"] or 0 for i in interfaces),
            "total_out_errors": sum(i["out_errors"] or 0 for i in interfaces),
            "marca_tiempo": ahora_iso(),
        }


AUTOLES_TIPO = {
    "s": TAG_OCTET_STRING,
    "i": TAG_INTEGER,
    "u": TAG_GAUGE32,
    "g": TAG_GAUGE32,
    "t": TAG_TIMETICKS,
    "a": TAG_IPADDRESS,
    "o": TAG_OID,
    "c": TAG_COUNTER32,
    "x": TAG_COUNTER64,
    "n": TAG_NULL,
}

NOMBRES_TIPO_SMI = {
    TAG_INTEGER: "INTEGER", TAG_OCTET_STRING: "OCTET STRING", TAG_NULL: "NULL",
    TAG_OID: "OBJECT IDENTIFIER", TAG_IPADDRESS: "IpAddress",
    TAG_COUNTER32: "Counter32", TAG_GAUGE32: "Gauge32", TAG_TIMETICKS: "TimeTicks",
    TAG_COUNTER64: "Counter64", TAG_OPAQUE: "Opaque",
}


def convertir_valor(tag: int, valor):
    if tag in (TAG_INTEGER, TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return int(valor)
    if tag == TAG_IPADDRESS and not isinstance(valor, str):
        raise ValueError("Se necesita una dirección IPv4 en texto")
    return valor


_INICIO_PROCESO = time.monotonic()


def ahora_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def calcular_bps(anterior: int, actual: int, dt: float, bits64: bool = False) -> float:
    """Bits por segundo a partir del delta de un Counter (maneja el wrap-around)."""
    if anterior is None or actual is None or dt <= 0:
        return 0.0
    delta = actual - anterior
    if delta < 0:                       # el contador llegó a su máximo y reinició
        modulo = (1 << 64) if bits64 else (1 << 32)
        delta += modulo
    return delta * 8.0 / dt


# ===========================================================================
# 7. AGENTE SNMP DE LABORATORIO (para probar el cliente sin router físico)
# ===========================================================================

class AgenteSNMLab:
    """Agente SNMPv1/v2c ligero y concurrente sobre UDP.

    Responde GET, GETNEXT, GETBULK y SET; simula tráfico real incrementando los
    contadores en cada lectura y puede "caerse" para probar el manejo de errores.
    """

    def __init__(self, host: str = "127.0.0.1", puerto: int = 0,
                 comunidad: str = "public", nombre: str = "Router-Lab-1",
                 descripcion: str = "Agente SNMP de laboratorio (snmp_cliente.py)",
                 interfaces=("eth0", "eth1", "wlan0"), caidos=(),
                 trafico_bps=(6_000_000, 1_500_000, 900_000), escribir=True,
                 comunidad_lectura=None):
        self.host = host
        self.puerto = puerto
        self.comunidad = comunidad
        self.comunidad_escritura = comunidad_lectura or "private"
        self.escribir = escribir
        self._lock = threading.RLock()
        self._cierre = threading.Event()
        self._hilo = None
        self._sock = None
        self._inicio = time.monotonic()
        self._peticiones = 0
        self._caido = False
        self._ultimas_preguntas = []

        self._mib = {}
        self._escribible = set()
        self._base = {}       # contadores acumulados por OID
        self._tasas = {}      # octetos por segundo simulados

        def poner(oid, tag, valor, writable=False):
            self._mib[oid] = (tag, valor)
            if writable:
                self._escribible.add(oid)

        poner(OID_SYS_DESCR, TAG_OCTET_STRING, descripcion)
        poner(OID_SYS_OBJECT_ID, TAG_OID, "1.3.6.1.4.1.9.1.1238")
        poner(OID_SYS_UPTIME, TAG_TIMETICKS, 0)
        poner(OID_SYS_CONTACT, TAG_OCTET_STRING, "admin@laboratorio.local", True)
        poner(OID_SYS_NAME, TAG_OCTET_STRING, nombre, True)
        poner(OID_SYS_LOCATION, TAG_OCTET_STRING, "Equipo de Redes II", True)
        poner(OID_SYS_SERVICES, TAG_INTEGER, 78)
        poner(OID_IF_NUMBER, TAG_INTEGER, len(interfaces))

        for i, nombre_if in enumerate(interfaces, start=1):
            caida = i in caidos
            poner(f"{OID_IF_DESCR}.{i}", TAG_OCTET_STRING, nombre_if)
            poner(f"{OID_IF_TYPE}.{i}", TAG_INTEGER, 6)               # 6 = ethernetCsmacd
            poner(f"{OID_IF_MTU}.{i}", TAG_INTEGER, 1500)
            poner(f"{OID_IF_SPEED}.{i}", TAG_GAUGE32, 1_000_000_000)
            poner(f"{OID_IF_ADMIN_STATUS}.{i}", TAG_INTEGER, 1, True)
            poner(f"{OID_IF_OPER_STATUS}.{i}", TAG_INTEGER, 2 if caida else 1, True)
            tasa = trafico_bps[(i - 1) % len(trafico_bps)] / 8.0
            for base, factor in ((OID_IF_IN_OCTETS, 1.0), (OID_IF_OUT_OCTETS, 0.6)):
                poner(f"{base}.{i}", TAG_COUNTER32, 0)
                self._base[f"{base}.{i}"] = random.randint(10_000, 500_000)
                self._tasas[f"{base}.{i}"] = tasa * factor
            for base, factor in ((OID_IF_HC_IN_OCTETS, 1.0), (OID_IF_HC_OUT_OCTETS, 0.6)):
                poner(f"{base}.{i}", TAG_COUNTER64, 0)
                self._base[f"{base}.{i}"] = random.randint(10_000, 500_000)
                self._tasas[f"{base}.{i}"] = tasa * factor
            poner(f"{OID_IF_IN_ERRORS}.{i}", TAG_COUNTER32, 0)
            poner(f"{OID_IF_OUT_ERRORS}.{i}", TAG_COUNTER32, 0)
            self._base[f"{OID_IF_IN_ERRORS}.{i}"] = 0
            self._base[f"{OID_IF_OUT_ERRORS}.{i}"] = 0
            if not caida:
                self._tasas[f"{OID_IF_IN_ERRORS}.{i}"] = 0.002   # errores/s simulados

        poner("1.3.6.1.2.1.4.20.1.1.10.0.0.1", TAG_IPADDRESS, "10.0.0.1")
        poner("1.3.6.1.2.1.6.15.0", TAG_COUNTER32, 42)
        self._base["1.3.6.1.2.1.6.15.0"] = 42
        self._tasas["1.3.6.1.2.1.6.15.0"] = 0.05

    # ------------------------------------------------------------- ciclo de vida
    def iniciar(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, self.puerto))
        self.puerto = self._sock.getsockname()[1]
        self._sock.settimeout(0.2)
        self._hilo = threading.Thread(target=self._bucle, daemon=True,
                                      name="AgenteSNMLab")
        self._hilo.start()
        return self.puerto

    def cerrar(self):
        self._cierre.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._hilo:
            self._hilo.join(timeout=2)

    @property
    def direccion(self) -> str:
        host = self.host if self.host not in ("0.0.0.0", "") else "127.0.0.1"
        return f"{host}:{self.puerto}"

    def establecer_disponible(self, disponible: bool):
        """True = responde; False = deja de contestar (simula equipo apagado)."""
        with self._lock:
            self._caido = not disponible

    def establecer_estado_interfaz(self, indice: int, oper: int):
        with self._lock:
            oid = f"{OID_IF_OPER_STATUS}.{indice}"
            if oid in self._mib:
                self._mib[oid] = (TAG_INTEGER, oper)

    def cargar_mib(self, ruta: str):
        """Carga OIDs adicionales desde un JSON: {"oid": ["tipo", valor]}."""
        with open(ruta, "r", encoding="utf-8") as archivo:
            datos = json.load(archivo)
        for oid, (tipo, valor) in datos.items():
            tag = AUTOLES_TIPO.get(str(tipo)[0].lower())
            if tag is None:
                raise ValueError(f"Tipo no soportado en la MIB JSON: {tipo}")
            with self._lock:
                self._mib[oid] = (tag, convertir_valor(tag, valor))

    # -------------------------------------------------------------- atención UDP
    def _bucle(self):
        while not self._cierre.is_set():
            try:
                datos, origen = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._peticiones += 1
                disponible = not self._caido
            if not disponible:
                continue                              # timeout en el cliente: caso de fallo
            try:
                peticion = decodificar_mensaje(datos)
            except SNMPError:
                continue
            self._ultimas_preguntas.append((peticion["pdu_nombre"], origen))
            self._ultimas_preguntas = self._ultimas_preguntas[-20:]
            if peticion["comunidad"] != self.comunidad and peticion["comunidad"] != self.comunidad_escritura:
                # SNMPv1/v2c: el agente descarta el paquete (no hay respuesta)
                print(f"    agente: comunidad '{peticion['comunidad']}' no autorizada "
                      f"desde {origen[0]} -> paquete descartado", file=sys.stderr)
                continue
            respuesta = self._responder(peticion)
            if respuesta is not None:
                try:
                    self._sock.sendto(respuesta, origen)
                except OSError:
                    pass

    def _valor_actual(self, oid: str):
        """Deriva el valor de los contadores del tiempo transcurrido.

        Así un Counter32/64 crece a la tasa simulada (octetos/segundo) y el
        cálculo de bps entre dos muestras refleja tráfico real, no el número
        de peticiones recibidas.
        """
        tag, valor = self._mib[oid]
        if oid == OID_SYS_UPTIME:
            return tag, int((time.monotonic() - self._inicio) * 100)
        tasa = self._tasas.get(oid)
        if tasa is not None:
            transcurrido = time.monotonic() - self._inicio
            incremento = int(self._base[oid] + tasa * transcurrido)
            limite = (1 << 64) if tag == TAG_COUNTER64 else (1 << 32)
            return tag, incremento % limite
        return tag, valor

    def _responder(self, peticion: dict):
        tipo = peticion["pdu_tipo"]
        varbinds_resp = []
        error_status = 0
        error_index = 0
        repeticiones = 0
        rid = peticion.get("request_id", 0)
        es_v1 = peticion.get("version", VERSION_V2C) == VERSION_V1

        with self._lock:
            claves = sorted(self._mib, key=lambda o: tuple(int(x) for x in o.split(".")))

            if tipo in (PDU_GET_REQUEST, PDU_GET_NEXT_REQUEST, PDU_SET_REQUEST):
                for i, (oid, tag_pedida, valor_pedido) in enumerate(peticion["varbinds"], 1):
                    if tipo == PDU_GET_REQUEST:
                        if oid in self._mib:
                            tag, valor = self._valor_actual(oid)
                            varbinds_resp.append((oid, tag, valor))
                        elif es_v1:
                            error_status, error_index = 2, i    # noSuchName (v1)
                            varbinds_resp = []
                            break
                        else:
                            varbinds_resp.append((oid, TAG_NO_SUCH_OBJECT, None))
                    elif tipo == PDU_GET_NEXT_REQUEST:
                        siguiente = next((k for k in claves if oid_mayor(k, oid)), None)
                        if siguiente is None:
                            varbinds_resp.append((oid, TAG_END_OF_MIB_VIEW, None))
                        else:
                            tag, valor = self._valor_actual(siguiente)
                            varbinds_resp.append((siguiente, tag, valor))
                    else:  # SET
                        if oid not in self._mib or oid not in self._escribible:
                            error_status, error_index = (17 if es_v1 else 17, i)
                            varbinds_resp = []
                            break
                        if peticion["comunidad"] != self.comunidad_escritura:
                            error_status, error_index = (15 if not es_v1 else 4, i)
                            varbinds_resp = []
                            break
                        if self._mib[oid][0] != tag_pedida:
                            error_status, error_index = (7 if not es_v1 else 3, i)
                            varbinds_resp = []
                            break
                        self._mib[oid] = (tag_pedida, valor_pedido)
                        varbinds_resp.append((oid, tag_pedida, valor_pedido))

            elif tipo == PDU_GET_BULK_REQUEST:
                no_repetibles = int(peticion.get("non_repeaters", 0) or 0)
                repeticiones = max(1, min(int(peticion.get("max_repetitions", 10) or 10), 60))
                vbs = peticion["varbinds"]
                for oid, _, _ in vbs[:no_repetibles]:
                    siguiente = next((k for k in claves if oid_mayor(k, oid)), None)
                    if siguiente is None:
                        varbinds_resp.append((oid, TAG_END_OF_MIB_VIEW, None))
                    else:
                        tag, valor = self._valor_actual(siguiente)
                        varbinds_resp.append((siguiente, tag, valor))
                columnas = [[oid, False] for oid, _, _ in vbs[no_repetibles:]]
                for _ in range(repeticiones):
                    progreso = False
                    for col in columnas:
                        if col[1]:
                            continue
                        siguiente = next((k for k in claves if oid_mayor(k, col[0])), None)
                        if siguiente is None:
                            varbinds_resp.append((col[0], TAG_END_OF_MIB_VIEW, None))
                            col[1] = True
                        else:
                            tag, valor = self._valor_actual(siguiente)
                            varbinds_resp.append((siguiente, tag, valor))
                            col[0] = siguiente
                            progreso = True
                    if not progreso:
                        break
                error_index = repeticiones   # RFC 3418: eco de max-repetitions
            else:
                return None

        return construir_mensaje(
            peticion["comunidad"], PDU_GET_RESPONSE, rid, varbinds_resp,
            version=peticion["version"], error_status=error_status,
            error_index=error_index,
        )

    def resumen(self) -> dict:
        with self._lock:
            return {"peticiones": self._peticiones, "direcciones": self.direccion,
                    "oid": len(self._mib), "disponible": not self._caido}


# ===========================================================================
# 8. MONITOR: deltas de tráfico, incidentes y persistencia
# ===========================================================================

def leer_lista_dispositivos(ruta: str) -> list[dict]:
    """CSV con columnas: nombre,ip,puerto,comunidad,tipo (opcional)."""
    dispositivos = []
    with open(ruta, "r", encoding="utf-8-sig", newline="") as archivo:
        lector = csv.DictReader(archivo)
        for fila in lector:
            fila = {k.strip(): (v.strip() if isinstance(v, str) else v)
                    for k, v in fila.items() if k}
            ip = fila.get("ip") or fila.get("host") or fila.get("direccion")
            if not ip:
                continue
            dispositivos.append({
                "nombre": fila.get("nombre") or ip,
                "ip": ip,
                "puerto": int(fila.get("puerto") or 161),
                "comunidad": fila.get("comunidad") or "public",
                "tipo": fila.get("tipo") or "desconocido",
            })
    return dispositivos


class RegistroMonitor:
    """Escribe resultados (CSV) e incidentes (JSONL) de forma thread-safe."""

    def __init__(self, ruta_csv=None, ruta_jsonl=None):
        self.ruta_csv = ruta_csv
        self.ruta_jsonl = ruta_jsonl
        self._lock = threading.Lock()
        if ruta_csv:
            nuevos = not os.path.exists(ruta_csv) or os.path.getsize(ruta_csv) == 0
            with open(ruta_csv, "a", newline="", encoding="utf-8") as f:
                if nuevos:
                    f.write("marca_tiempo,nombre,ip,estado,sysName,sysUpTime_ticks,"
                            "interfaces,if_in_octets,if_out_octets,in_bps,out_bps,"
                            "detalle\n")

    def metrica(self, fila: dict):
        if not self.ruta_csv:
            return
        with self._lock:
            with open(self.ruta_csv, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([
                    fila.get("marca_tiempo", ahora_iso()), fila.get("nombre", ""),
                    fila.get("ip", ""), fila.get("estado", ""), fila.get("sysName", ""),
                    fila.get("sysUpTime", ""), fila.get("interfaces", 0),
                    fila.get("in_octets", ""), fila.get("out_octets", ""),
                    f"{fila.get('in_bps', 0):.0f}", f"{fila.get('out_bps', 0):.0f}",
                    fila.get("detalle", ""),
                ])

    def incidente(self, dato: dict):
        if self.ruta_jsonl:
            with self._lock:
                with open(self.ruta_jsonl, "a", encoding="utf-8") as f:
                    f.write(json.dumps(dato, ensure_ascii=False) + "\n")
        print(f"[{dato['marca_tiempo']}] INCIDENTE {dato['severidad'].upper():8s} "
              f"{dato['nombre']} ({dato['ip']}) :: {dato['tipo']} :: {dato['descripcion']}")


def disparar_comando(plantilla: str, incidente: dict):
    """Invoca un comando externo al producirse un incidente (SMTP/FTP/HTTP)."""
    if not plantilla:
        return
    texto = json.dumps(incidente, ensure_ascii=False)
    comando = plantilla.replace("{json}", "'" + texto.replace("'", "'\"'\"'") + "'")
    print(f"    -> ejecutando hook: {plantilla.split()[0]} …", file=sys.stderr)
    try:
        subprocess.run(comando, shell=True, check=False,
                       env={**os.environ, "SNMP_INCIDENTE": texto}, timeout=30)
    except Exception as exc:                                  # noqa: BLE001
        print(f"    ! el hook falló: {exc}", file=sys.stderr)


class MonitorSNMP:
    """Sondeo periódico concurrente: disponibilidad, interfaces y tráfico."""

    def __init__(self, dispositivos, timeout=2.0, reintentos=2, usar_bulk=True,
                 umbral_mbps=None, registrar=None, comando_incidente=None):
        self.dispositivos = dispositivos
        self.timeout = timeout
        self.reintentos = reintentos
        self.usar_bulk = usar_bulk
        self.umbral_mbps = umbral_mbps
        self.registrar = registrar
        self.comando_incidente = comando_incidente
        self.anteriores = {}
        self._lock = threading.Lock()
        self.incidentes = []
        self.dedonde = {}

    def _cliente(self, dispositivo):
        return ClienteSNMP(
            comunidad=dispositivo.get("comunidad", "public"),
            puerto=int(dispositivo.get("puerto", 161)),
            timeout=self.timeout, reintentos=self.reintentos,
            version=dispositivo.get("_version", VERSION_V2C),
        )

    def _nuevo_incidente(self, dispositivo, tipo, descripcion, severidad="alta"):
        dato = {
            "marca_tiempo": ahora_iso(),
            "nombre": dispositivo.get("nombre", "?"),
            "ip": dispositivo.get("ip", "?"),
            "tipo": tipo,
            "severidad": severidad,
            "descripcion": descripcion,
            "protocolo": "SNMP",
            "puerto": int(dispositivo.get("puerto", 161)),
        }
        clave = (dato["nombre"], dato["ip"], dato["puerto"], tipo)
        with self._lock:
            self.incidentes.append(dato)
            ya_notificado = self.dedonde.get(clave) == descripcion
            self.dedonde[clave] = descripcion
        if ya_notificado:
            return
        if self.registrar:
            self.registrar.incidente(dato)
        else:
            print(json.dumps(dato, ensure_ascii=False))
        disparar_comando(self.comando_incidente, dato)

    @staticmethod
    def _clave(dispositivo):
        """Identifica la sonda: misma IP/puerto con otra comunidad es otro dispositivo."""
        return (dispositivo.get("nombre", ""), dispositivo["ip"],
                int(dispositivo.get("puerto", 161)),
                str(dispositivo.get("comunidad", "public")))

    def sondear(self, dispositivo) -> dict:
        nombre = dispositivo.get("nombre", dispositivo["ip"])
        clave = self._clave(dispositivo)
        muestra = {"marca_tiempo": ahora_iso(), "nombre": nombre, "ip": dispositivo["ip"],
                   "in_bps": 0.0, "out_bps": 0.0, "interfaces": 0, "detalle": ""}
        cliente = self._cliente(dispositivo)
        try:
            info = cliente.consultar_dispositivo(dispositivo["ip"],
                                                 puerto=int(dispositivo.get("puerto", 161)),
                                                 usar_bulk=self.usar_bulk)
        except (SNMPTimeoutError, SNMPUnreachableError) as exc:
            muestra["estado"] = "sin_respuesta"
            muestra["detalle"] = str(exc)
            with self._lock:
                self.anteriores.pop(clave, None)
            self._nuevo_incidente(dispositivo, "dispositivo_sin_respuesta", str(exc))
            if self.registrar:
                self.registrar.metrica(muestra)
            return muestra
        except SNMPError as exc:
            muestra["estado"] = "error"
            muestra["detalle"] = str(exc)
            self._nuevo_incidente(dispositivo, "error_snmp", str(exc), severidad="media")
            if self.registrar:
                self.registrar.metrica(muestra)
            return muestra

        caidas = [i["nombre"] for i in info["interfaces"] if i["estado_codigo"] == 2]
        if caidas:
            self._nuevo_incidente(
                dispositivo, "interfaz_caida",
                f"Interfaces con ifOperStatus=down en {nombre}: {', '.join(caidas)}",
                severidad="media")

        ahora = time.monotonic()
        in_oct = sum(i["in_octets"] or 0 for i in info["interfaces"])
        out_oct = sum(i["out_octets"] or 0 for i in info["interfaces"])
        usar64 = any(i.get("contadores_64") for i in info["interfaces"])
        with self._lock:
            previo = self.anteriores.get(clave)
            self.anteriores[clave] = (ahora, in_oct, out_oct, usar64)
        if previo:
            dt = max(ahora - previo[0], 0.001)
            muestra["in_bps"] = calcular_bps(previo[1], in_oct, dt, previo[3])
            muestra["out_bps"] = calcular_bps(previo[2], out_oct, dt, previo[3])
            if self.umbral_mbps and max(muestra["in_bps"], muestra["out_bps"]) / 1e6 > self.umbral_mbps:
                self._nuevo_incidente(
                    dispositivo, "trafico_anormal",
                    f"Tráfico {fmt_bps(max(muestra['in_bps'], muestra['out_bps']))} supera "
                    f"el umbral de {self.umbral_mbps} Mbit/s en {nombre}",
                    severidad="media")

        errores = info["total_in_errors"] + info["total_out_errors"]
        muestra.update({
            "estado": "disponible",
            "sysName": info["sysName"],
            "sysUpTime": info["sysUpTime"],
            "interfaces": len(info["interfaces"]),
            "in_octets": in_oct,
            "out_octets": out_oct,
            "detalle": f"ifCaida={','.join(caidas) or '-'}; errores={errores}",
        })
        # debe coincidir con la clave de deduplicación de _nuevo_incidente:
        # (nombre, ip, puerto, tipo)
        clave_caido = (nombre, dispositivo["ip"],
                       int(dispositivo.get("puerto", 161)), "dispositivo_sin_respuesta")
        with self._lock:
            estaba_caido = self.dedonde.get(clave_caido)
        if estaba_caido:
            self._nuevo_incidente(dispositivo, "dispositivo_disponible",
                                  f"{nombre} volvió a responder a SNMP", severidad="info")
            with self._lock:
                self.dedonde[clave_caido] = None
        if self.registrar:
            self.registrar.metrica(muestra)
        return muestra

    def ejecutar(self, intervalo=10.0, iteraciones=0, paralelo=4):
        """Bucle de monitoreo. `iteraciones=0` ejecuta indefinidamente (Ctrl+C)."""
        ciclo = 0
        try:
            while True:
                ciclo += 1
                inicio = time.monotonic()
                with ThreadPoolExecutor(max_workers=paralelo) as grupo:
                    futuros = {grupo.submit(self.sondear, d): d for d in self.dispositivos}
                    for futuro in as_completed(futuros):
                        muestra = futuro.result()
                        estado = muestra["estado"]
                        print(f"  [{ciclo:>3}] {muestra['nombre']:<16} {muestra['ip']:<15} "
                              f"{estado:<14} if={muestra['interfaces']:<2} "
                              f"in={fmt_bps(muestra['in_bps']):>11} "
                              f"out={fmt_bps(muestra['out_bps']):>11}")
                restantes = intervalo - (time.monotonic() - inicio)
                if iteraciones and ciclo >= iteraciones:
                    break
                if restantes > 0:
                    time.sleep(restantes)
        except KeyboardInterrupt:
            print("\n  monitoreo detenido por el usuario")
        return self.incidentes


# ===========================================================================
# 9. ESCÁNER DE DISPOSITIVOS (descubrimiento y disponibilidad)
# ===========================================================================

def escanear(dispositivos, timeout=2.0, reintentos=2, paralelo=8, usar_bulk=True,
             mostrar_ber=False, version=VERSION_V2C):
    """Consulta concurrente de varios agentes. Devuelve lista de resultados."""
    resultados = []
    lock = threading.Lock()

    def uno(dispositivo):
        cliente = ClienteSNMP(
            comunidad=dispositivo.get("comunidad", "public"),
            puerto=int(dispositivo.get("puerto", 161)),
            timeout=timeout, reintentos=reintentos, version=version,
            mostrar_ber=mostrar_ber,
        )
        inicio = time.perf_counter()
        try:
            info = cliente.consultar_dispositivo(dispositivo["ip"],
                                                 puerto=int(dispositivo.get("puerto", 161)),
                                                 usar_bulk=usar_bulk)
            info.update({"nombre": dispositivo.get("nombre", dispositivo["ip"]),
                         "ip": dispositivo["ip"],
                         "puerto_consultado": int(dispositivo.get("puerto", 161)),
                         "tipo": dispositivo.get("tipo", ""),
                         "disponible": True,
                         "rtt_ms": (time.perf_counter() - inicio) * 1000,
                         "peticiones": cliente.estadisticas["enviadas"]})
            return info
        except SNMPError as exc:
            return {"nombre": dispositivo.get("nombre", dispositivo["ip"]),
                    "ip": dispositivo["ip"], "disponible": False, "error": str(exc),
                    "rtt_ms": (time.perf_counter() - inicio) * 1000,
                    "marca_tiempo": ahora_iso()}

    print(f"Consultando {len(dispositivos)} dispositivo(s) con SNMP"
          f"{NOMBRES_VERSION.get(version)} (UDP) en paralelo={paralelo} …")
    with ThreadPoolExecutor(max_workers=paralelo) as grupo:
        futuros = {grupo.submit(uno, d): d for d in dispositivos}
        for futuro in as_completed(futuros):
            res = futuro.result()
            with lock:
                resultados.append(res)

    resultados.sort(key=lambda r: r["nombre"])
    print()
    print(f"{'DISPOSITIVO':<18}{'IP':<16}{'ESTADO':<10}{'sysName':<18}"
          f"{'if#':<5}{'RTT (ms)':<10}DETALLE")
    print("-" * 100)
    for r in resultados:
        if r["disponible"]:
            caidas = [i["nombre"] for i in r["interfaces"] if i["estado_codigo"] == 2]
            detalle = f"{len(r['interfaces'])} interfaces"
            if caidas:
                detalle += f" | CAÍDAS: {', '.join(caidas)}"
            anomalia = "  <-- ALERTA" if caidas else ""
            print(f"{str(r['nombre'])[:17]:<18}{str(r['ip']):<16}{'ONLINE':<10}"
                  f"{str(r['sysName'] or '-')[:17]:<18}{str(r['ifNumber']):<5}"
                  f"{r['rtt_ms']:<10.1f}{detalle}{anomalia}")
        else:
            print(f"{str(r['nombre'])[:17]:<18}{str(r['ip']):<16}{'SIN RESP':<10}{'-':<18}"
                  f"{'-':<5}{r['rtt_ms']:<10.1f}{r['error']}")
    return resultados


# ===========================================================================
# 10. TRAP: emisor y receptor (UDP 162)
# ===========================================================================

def recibir_traps(puerto=162, host="0.0.0.0", segundos=0, ruta_jsonl=None,
                  mostrar_ber=False):
    """Escucha TRAP/SNMPv2-Trap y los imprime decodificados. Devuelve lo recibido."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, puerto))
    except OSError as exc:
        raise SNMPError(f"No se pudo escuchar en UDP/{puerto}: {exc} "
                        "(¿puerto privilegiado o en uso?)") from exc
    sock.settimeout(0.5)
    trampas = []
    print(f"Gestor SNMP (traps) escuchando en {host}:{puerto} … "
          "(Ctrl+C para salir)")
    fin = time.monotonic() + segundos if segundos else None
    try:
        while True:
            if fin and time.monotonic() >= fin:
                break
            try:
                datos, origen = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                t = decodificar_mensaje(datos)
            except SNMPError as exc:
                print(f"  paquete no decodificable de {origen[0]}: {exc}", file=sys.stderr)
                continue
            varbinds = {oid: valor for oid, tag, valor in t["varbinds"]}
            evento = {
                "marca_tiempo": ahora_iso(),
                "origen": origen[0],
                "version": NOMBRES_VERSION.get(t["version"], str(t["version"])),
                "comunidad": t["comunidad"],
                "pdu": t["pdu_nombre"],
                "uptime": t.get("uptime") or varbinds.get("1.3.6.1.2.1.1.3.0"),
            }
            if t["pdu_tipo"] == PDU_TRAP_REQUEST:
                evento["trap"] = TRAPS_GENERICOS_V1.get(t.get("generico"), "específica")
                evento["enterprise"] = t.get("enterprise")
            else:
                evento["trap_oid"] = varbinds.get(OID_SNMP_TRAP_OID, "?")
                evento["trap"] = NOMBRES_OID.get(evento["trap_oid"],
                                                 nombre_oid(evento["trap_oid"])
                                                 or evento["trap_oid"])
            evento["varbinds"] = [{"oid": o, "nombre": nombre_oid(o) or o,
                                   "tipo": NOMBRES_TIPO_SMI.get(tg, hex(tg)), "valor": v}
                                  for o, tg, v in t["varbinds"]]
            trampas.append(evento)
            print(f"TRAP recibida #{len(trampas)} de {evento['origen']} "
                  f"[{evento['version']}] {evento['pdu']}: {evento['trap']} "
                  f"(uptime={evento['uptime']} ticks)")
            for vb in evento["varbinds"]:
                print(f"    {vb['nombre']:<34} {vb['tipo']:<18} {vb['valor']}")
            if mostrar_ber:
                print("\n".join(desglosar_ber(datos)))
            if ruta_jsonl:
                with open(ruta_jsonl, "a", encoding="utf-8") as f:
                    f.write(json.dumps(evento, ensure_ascii=False) + "\n")
    finally:
        sock.close()
    return trampas


def enviar_trap(destino, puerto=162, comunidad="public", trampa="linkDown",
                version=VERSION_V2C, interfaz=1, direccion="127.0.0.1",
                host_origen="127.0.0.1"):
    """Emite una TRAP (v1 o v2c) hacia el gestor. Sirve para probar el receptor."""
    oid_trampa = {"linkDown": OID_LINK_DOWN, "linkUp": OID_LINK_UP,
                  "coldStart": OID_COLD_START, "warmStart": OID_WARM_START,
                  "authenticationFailure": OID_AUTH_FAILURE}.get(trampa, OID_LINK_DOWN)
    uptime = int((time.monotonic() - _INICIO_PROCESO) * 100) or 100
    if version == VERSION_V1:
        generico = {"coldStart": 0, "warmStart": 1, "linkDown": 2, "linkUp": 3,
                    "authenticationFailure": 4}.get(trampa, 6)
        mensaje = construir_trap_v1(
            comunidad, "1.3.6.1.4.1.9.1.1238", direccion, generico, interfaz, uptime,
            [(f"{OID_IF_OPER_STATUS}.{interfaz}", TAG_INTEGER,
              2 if trampa == "linkDown" else 1)],
        )
    else:
        mensaje = construir_trap_v2c(
            comunidad, oid_trampa, uptime,
            [(f"{OID_IF_DESCR}.{interfaz}", TAG_OCTET_STRING, f"if-{interfaz}"),
             (f"{OID_IF_OPER_STATUS}.{interfaz}", TAG_INTEGER,
              2 if trampa == "linkDown" else 1)],
        )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(mensaje, (destino, puerto))
    print(f"TRAP {trampa} enviada a {destino}:{puerto} "
          f"({'v1' if version == VERSION_V1 else 'v2c'}, {len(mensaje)} bytes)")
    print("\n".join(desglosar_ber(mensaje)))
    return len(mensaje)


# ===========================================================================
# 11. SALIDA BONITA
# ===========================================================================

def imprimir_tabla(filas, columnas, encabezados=None):
    encabezados = encabezados or columnas
    ancho = [len(str(h)) for h in encabezados]
    for fila in filas:
        for i, c in enumerate(columnas):
            ancho[i] = max(ancho[i], len(str(fila[i])))
    linea = "  ".join(str(h).ljust(ancho[i]) for i, h in enumerate(encabezados))
    print(linea)
    print("-" * len(linea))
    for fila in filas:
        print("  ".join(str(v).ljust(ancho[i]) for i, v in enumerate(fila)))


def cmd_interfaces(cliente, host, puerto=None, **_):
    info = cliente.consultar_dispositivo(host, puerto=puerto)
    print(f"Dispositivo : {info['sysName'] or host}")
    print(f"Descripción : {info['sysDescr']}")
    print(f"sysObjectID : {cliente.get(host, [OID_SYS_OBJECT_ID], puerto=puerto).get(OID_SYS_OBJECT_ID)}")
    print(f"Ubicación   : {info['sysLocation']}")
    print(f"uptime      : {fmt_timeticks(info['sysUpTime'])}")
    print(f"ifNumber    : {info['ifNumber']}")
    filas = []
    for i in info["interfaces"]:
        filas.append([
            i["indice"], i["nombre"], i["estado"], i["administrativo"] or "-",
            fmt_bps(i["velocidad_bps"]) if i["velocidad_bps"] else "-",
            fmt_bytes(i["in_octets"]), fmt_bytes(i["out_octets"]),
            i["in_errors"], i["out_errors"],
        ])
    print()
    imprimir_tabla(filas,
                   ["idx", "interface", "operStatus", "admin", "velocidad",
                    "inOctets", "outOctets", "inErr", "outErr"])
    return info


def cmd_trafico(cliente, host, muestras=5, intervalo=2.0, puerto=None,
                solo_up=True, **_):
    """Muestrea los contadores y calcula la tasa real (bps) entre muestras."""
    historial = {}
    anterior = None
    print(f"Muestreando ifInOctets/ifOutOctets de {host} "
          f"{muestras} veces cada {intervalo}s …\n")
    for n in range(muestras):
        inicio = time.perf_counter()
        info = cliente.consultar_dispositivo(host, puerto=puerto)
        ahora = time.perf_counter()
        if anterior:
            dt = max(ahora - anterior[0], 0.001)
            lineas = []
            total_in = total_out = 0.0
            for i in info["interfaces"]:
                prev = anterior[1].get(i["indice"])
                if prev:
                    in_bps = calcular_bps(prev[0], i["in_octets"], dt, i["contadores_64"])
                    out_bps = calcular_bps(prev[1], i["out_octets"], dt, i["contadores_64"])
                else:
                    in_bps = out_bps = 0.0
                total_in += in_bps
                total_out += out_bps
                if solo_up and i["estado_codigo"] == 2:
                    continue
                lineas.append([i["indice"], i["nombre"], i["estado"],
                               fmt_bps(in_bps), fmt_bps(out_bps)])
            imprimir_tabla(lineas, ["idx", "interface", "estado", "RX", "TX"])
            print(f"  TOTAL en {dt:.2f}s -> RX {fmt_bps(total_in)}   TX {fmt_bps(total_out)}\n")
            historial[f"muestra_{n}"] = {"dt": round(dt, 3), "rx_bps": round(total_in, 1),
                                         "tx_bps": round(total_out, 1)}
        anterior = (ahora, {i["indice"]: (i["in_octets"], i["out_octets"])
                            for i in info["interfaces"]})
        if n < muestras - 1:
            espera = intervalo - (time.perf_counter() - inicio)
            if espera > 0:
                time.sleep(espera)
    return historial


def cmd_mostrar_oid(cliente, host, oids, puerto=None, **_):
    valores = cliente.get(host, oids, puerto=puerto)
    filas = []
    for oid in oids:
        valor = valores.get(oid)
        filas.append([oid, nombre_oid(oid) or "-", str(valor)[:80]])
    imprimir_tabla(filas, ["OID", "nombre", "valor"])
    return valores


def cmd_walk(cliente, host, oid, puerto=None, bulk=True, max_iter=512, **_):
    inicio = time.perf_counter()
    pares = (cliente.bulk_walk(host, oid, puerto=puerto, max_pasos=max_iter) if bulk
             else cliente.walk(host, oid, puerto=puerto, max_pasos=max_iter))
    dur = (time.perf_counter() - inicio) * 1000
    filas = [[o, nombre_oid(o) or "-", str(v)[:60]] for o, v in pares]
    print(f"walk {'GETBULK' if bulk else 'GETNEXT'} de {oid} -> {len(pares)} filas "
          f"en {dur:.0f} ms")
    imprimir_tabla(filas, ["OID", "nombre", "valor"])
    return pares


# ===========================================================================
# 12. DEMOSTRACIÓN AUTONOMAS (sin router ni agente externo)
# ===========================================================================

def cmd_demo(args):
    """Levanta el agente local y ejecuta TODAS las operaciones del módulo."""
    print("=" * 78)
    print("DEMO AUTÓNOMA DEL MÓDULO SNMP (cliente + agente en 127.0.0.1)")
    print("=" * 78)
    agente = AgenteSNMLab(host="127.0.0.1", puerto=0, nombre="Router-Lab-1",
                          interfaces=("eth0", "eth1", "wlan0"), caidos=(3,))
    puerto = agente.iniciar()
    print(f"\n[1] Agente SNMP de laboratorio escuchando en UDP 127.0.0.1:{puerto} "
          f"(comunidad '{agente.comunidad}')")

    cliente = ClienteSNMP(puerto=puerto, timeout=2.0, reintentos=2,
                          mostrar_ber=args.ber)
    errores = []
    try:
        print("\n[2] GET del grupo system de la MIB-II")
        cmd_mostrar_oid(cliente, "127.0.0.1",
                        [OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME, OID_IF_NUMBER])

        print("\n[3] WALK de ifTable.ifDescr con GETNEXT")
        cmd_walk(cliente, "127.0.0.1", OID_IF_DESCR, puerto=puerto, bulk=False)

        print("\n[4] BULKWALK de ifTable.ifOperStatus con GETBULK (v2c)")
        cmd_walk(cliente, "127.0.0.1", OID_IF_OPER_STATUS, puerto=puerto)

        print("\n[5] Interfaces y estado operativo")
        cmd_interfaces(cliente, "127.0.0.1", puerto=puerto)

        print("\n[6] Estadísticas de tráfico (2 muestras)")
        cmd_trafico(cliente, "127.0.0.1", muestras=2, intervalo=1.0, puerto=puerto)

        print("\n[7] SET sobre sysName (comunidad de escritura 'private')")
        cliente_escritura = ClienteSNMP(comunidad="private", puerto=puerto, timeout=2.0)
        cliente_escritura.set("127.0.0.1", OID_SYS_NAME, "s", "Router-Lab-Cambiado")
        print(f"    nuevo sysName = {cliente.get('127.0.0.1', [OID_SYS_NAME])[OID_SYS_NAME]}")
        try:
            cliente.set("127.0.0.1", OID_SYS_NAME, "s", "NO-DEBERIA-PODER")
            errores.append("el SET sin comunidad de escritura debió fallar")
        except SNMPError as exc:
            print(f"    SET no autorizado correctamente: {exc}")

        print("\n[8] Escáner concurrente: agente vivo + 2 destinos muertos")
        destinos = [
            {"nombre": "Router-Lab-1", "ip": "127.0.0.1", "puerto": puerto},
            {"nombre": "Switch-caido", "ip": "127.0.0.1", "puerto": 1, },
            {"nombre": "AP-inexistente", "ip": "192.0.2.23", "puerto": 161},
        ]
        escanear(destinos, timeout=1.0, reintentos=1, paralelo=3)

        print("\n[9] Detección de incidente, hook externo y registro persistente")
        for evidencia in ("metricas_demo.csv", "incidentes_demo.jsonl"):
            if os.path.exists(evidencia):
                os.remove(evidencia)      # cada demo deja evidencia limpia y comparable
        registro = RegistroMonitor(ruta_csv="metricas_demo.csv",
                                   ruta_jsonl="incidentes_demo.jsonl")
        monitor = MonitorSNMP(
            [{"nombre": "Router-Lab-1", "ip": "127.0.0.1", "puerto": puerto,
              "comunidad": "public"},
             {"nombre": "Router-caido", "ip": "127.0.0.1", "puerto": 1,
              "comunidad": "public"}],
            timeout=1.0, reintentos=1, registrar=registro, umbral_mbps=0.0,
            comando_incidente=None,
        )
        agente.establecer_disponible(False)
        monitor.ejecutar(intervalo=1, iteraciones=1, paralelo=2)
        agente.establecer_disponible(True)
        agente.establecer_estado_interfaz(2, 2)      # eth1 -> down
        monitor.ejecutar(intervalo=1, iteraciones=1, paralelo=2)
        print(f"\n    archivos generados: metricas_demo.csv, incidentes_demo.jsonl "
              f"({len(monitor.incidentes)} eventos)")

        print("\n[10] TRAP: receptor en UDP 1162 + emisión v2c y v1")
        def escuchar():
            try:
                recibir_traps(puerto=1162, host="127.0.0.1", segundos=4)
            except SNMPError as exc:
                print(f"    no se pudo abrir el receptor de traps: {exc}", file=sys.stderr)

        hilo = threading.Thread(target=escuchar, daemon=True)
        hilo.start()
        time.sleep(0.4)
        enviar_trap("127.0.0.1", puerto=1162, trampa="linkDown", interfaz=2)
        enviar_trap("127.0.0.1", puerto=1162, trampa="linkUp", version=VERSION_V1,
                    interfaz=2)
        hilo.join(timeout=6)
    except SNMPError as exc:
        errores.append(str(exc))
    finally:
        print("\n[11] Resumen del intercambio")
        resumen = cliente.estadisticas
        print(f"    peticiones enviadas : {resumen['enviadas']}")
        print(f"    respuestas recibidas: {resumen['recibidas']}")
        print(f"    timeouts            : {resumen['timeouts']}")
        print(f"    estado del agente   : {agente.resumen()}")
        agente.cerrar()

    if errores:
        print("\nERRORES:", "; ".join(errores))
        return 2
    print("\nDEMO COMPLETA: cliente SNMP funcionando de punta a punta.")
    return 0


# ===========================================================================
# 13. INTERFAZ DE LÍNEA DE COMANDOS
# ===========================================================================

def _parser_comun() -> argparse.ArgumentParser:
    """Opciones comunes, repetibles antes o después del subcomando."""
    base = argparse.ArgumentParser(add_help=False)
    base.add_argument("--comunidad", default=argparse.SUPPRESS)
    base.add_argument("--puerto", type=int, default=argparse.SUPPRESS)
    base.add_argument("--version", choices=["v1", "v2c"], default=argparse.SUPPRESS)
    base.add_argument("--timeout", type=float, default=argparse.SUPPRESS)
    base.add_argument("--reintentos", type=int, default=argparse.SUPPRESS)
    base.add_argument("--ber", action="store_true", default=argparse.SUPPRESS,
                      help="vuelca hex + árbol ASN.1/BER de cada mensaje (para el informe)")
    base.add_argument("--sin-bulk", action="store_true", default=argparse.SUPPRESS,
                      help="usa GETNEXT en lugar de GETBULK para los walks")
    base.add_argument("--json", metavar="ARCHIVO", default=argparse.SUPPRESS,
                      help="guarda el resultado en JSON")
    return base


def construir_parser() -> argparse.ArgumentParser:
    base = _parser_comun()
    p = argparse.ArgumentParser(
        prog="snmp_cliente.py",
        description="Cliente SNMPv1/v2c autónomo para el Módulo 3 del proyecto "
                    "(HTTP/FTP/SNMP/SMTP/DNS).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Ejemplos:\n"
               "  python3 snmp_cliente.py demo\n"
               "  python3 snmp_cliente.py agente --puerto 1161 --nombre Router-1\n"
               "  python3 snmp_cliente.py get 192.168.1.1 sysDescr --puerto 161 --ber\n"
               "  python3 snmp_cliente.py interfaces 192.168.1.1 --json interfaces.json\n"
               "  python3 snmp_cliente.py trafico 192.168.1.1 --muestras 5 --intervalo 2\n"
               "  python3 snmp_cliente.py walk 192.168.1.1 ifTable\n"
               "  python3 snmp_cliente.py escanear --lista dispositivos_ejemplo.csv\n"
               "  python3 snmp_cliente.py monitor --lista lab.csv --cada 10 --umbral-mbps 80\n"
               "  python3 snmp_cliente.py set 192.168.1.1 sysContact s admin@lab.local "
               "--comunidad private\n"
               "  python3 snmp_cliente.py trampas --puerto 162\n"
               "  python3 snmp_cliente.py enviar-trap 192.168.1.10 --trampa linkDown\n"
               "\nTip: si el router usa SNMPv1, agregue --version v1.\n",
    )
    # valores por defecto globales (las sub-parseres los pisan sólo si se indican)
    p.set_defaults(comunidad="public", puerto=None, version="v2c", timeout=2.0,
                   reintentos=2, ber=False, sin_bulk=False, json=None)

    sub = p.add_subparsers(dest="accion", required=True, metavar="ACCIÓN")

    sub.add_parser("demo", parents=[base],
                   help="prueba completa cliente+agente en localhost (no requiere router)")

    q = sub.add_parser("get", parents=[base], help="GetRequest de uno o varios OID")
    q.add_argument("host")
    q.add_argument("oids", nargs="+", help="OID numérico o nombre: sysDescr, ifOperStatus…")

    q = sub.add_parser("walk", parents=[base], help="walk de una tabla MIB (GETBULK/GETNEXT)")
    q.add_argument("host")
    q.add_argument("oid")
    q.add_argument("--max", type=int, default=512, help="máximo de filas del walk")

    q = sub.add_parser("interfaces", parents=[base],
                       help="inventario de interfaces con estado operativo")
    q.add_argument("host")

    q = sub.add_parser("trafico", parents=[base],
                       help="estadísticas de tráfico (bps) muestreando contadores")
    q.add_argument("host")
    q.add_argument("--muestras", type=int, default=5)
    q.add_argument("--intervalo", type=float, default=2.0)
    q.add_argument("--todas", action="store_true", help="incluye interfaces caídas")

    q = sub.add_parser("set", parents=[base],
                       help="SetRequest sobre un OID escribible del agente")
    q.add_argument("host")
    q.add_argument("oid")
    q.add_argument("tipo", help="s=string i=integer u=gauge t=timeticks a=ip o=oid c=counter")
    q.add_argument("valor")

    q = sub.add_parser("escanear", parents=[base],
                       help="consulta concurrente de varios dispositivos (CSV)")
    q.add_argument("--lista", required=True, help="CSV: nombre,ip,puerto,comunidad,tipo")
    q.add_argument("--paralelo", type=int, default=8)

    q = sub.add_parser("monitor", parents=[base],
                       help="sondeo periódico con incidentes, CSV y JSONL")
    q.add_argument("--lista", required=True)
    q.add_argument("--cada", type=float, default=10.0, help="segundos entre rondas")
    q.add_argument("--iteraciones", type=int, default=0, help="0 = indefinido")
    q.add_argument("--paralelo", type=int, default=4)
    q.add_argument("--umbral-mbps", type=float, default=None,
                   help="genera una anomalía si se supera este tráfico")
    q.add_argument("--csv", default="metricas_snmp.csv")
    q.add_argument("--jsonl", default="incidentes_snmp.jsonl")
    q.add_argument("--comando-incidente", default=None,
                   help="plantilla de comando a lanzar en cada incidente ({json})")

    q = sub.add_parser("agente", parents=[base],
                       help="agente SNMP de laboratorio (lado servidor del laboratorio)")
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--nombre", default="Router-Lab-1")
    q.add_argument("--interfaces", default="eth0,eth1,wlan0")
    q.add_argument("--mib-json", default=None, help="OIDs extra desde un archivo JSON")
    q.add_argument("--comunidad-escritura", default="private")
    q.add_argument("--segundos", type=float, default=0, help="0 = correr hasta Ctrl+C")

    q = sub.add_parser("trampas", parents=[base],
                       help="recibe TRAP (gestor SNMP, normalmente UDP 162)")
    q.add_argument("--host", default="0.0.0.0")
    q.add_argument("--segundos", type=float, default=0)
    q.add_argument("--jsonl", default=None)

    q = sub.add_parser("enviar-trap", parents=[base], help="emite una TRAP hacia un gestor")
    q.add_argument("host")
    q.add_argument("--trampa", default="linkDown",
                   choices=["linkDown", "linkUp", "coldStart", "warmStart",
                            "authenticationFailure"])
    q.add_argument("--interfaz", type=int, default=1)

    sub.add_parser("selftest", parents=[base],
                   help="pruebas del códec BER sin usar la red")
    return p


def cmd_selftest(_args):
    """Verifica codificación/decodificación BER contra valores conocidos."""
    print("Pruebas del codec ASN.1/BER:")
    # Vectores de referencia: idénticos a los que produce pyasn1/pysnmp
    # (1.2.840.113554.1.2.1.0 es el ejemplo clásico del X.208 / RFC 1155).
    casos_oid = [
        ("1.3.6.1.2.1.1.1.0", "06082b06010201010100"),
        ("1.3.6.1.2.1.2.2.1.2.1", "060a2b060102010202010201"),
        ("1.3.6.1.4.1.9.1.1238", "06092b0601040109018956"),
        ("1.2.840.113554.1.2.1.0", "060a2a864886f71201020100"),
    ]
    for oid, esperado in casos_oid:
        obtenido = codificar_oid(oid)
        ok = obtenido.hex() == esperado
        print(f"  [{'ok' if ok else 'FALLO'}] codificar_oid({oid}) = {obtenido.hex()}")
        if not ok:
            print(f"        esperado {esperado}")
        round_trip = _decodificar_oid(_leer_tlv(obtenido, 0)[1])
        assert round_trip == oid, f"round-trip OID: {round_trip} != {oid}"
    for valor in (0, 1, 127, 128, 255, 65535, 2**31 - 1, -1, -300):
        enc = codificar_entero(valor)
        dec = _decodificar_valor(TAG_INTEGER, _leer_tlv(enc, 0)[1])
        assert dec == valor, f"entero {valor} -> {dec}"
    print("  [ok] enteros con signo (0..2^31-1, negativos)")
    for tag, valor in ((TAG_COUNTER32, 2**32 - 1), (TAG_TIMETICKS, 999999),
                       (TAG_COUNTER64, 2**64 - 1), (TAG_OCTET_STRING, "Router-1"),
                       (TAG_IPADDRESS, "10.0.0.1")):
        enc = codificar_valor(tag, valor)
        t, raw, _ = _leer_tlv(enc, 0)
        dec = _decodificar_valor(t, raw)
        assert t == tag and dec == valor, f"{tag} {valor} -> {dec}"
    print("  [ok] tipos SMI (Counter32/64, TimeTicks, OCTET STRING, IpAddress)")
    msg = construir_mensaje("public", PDU_GET_REQUEST, 123456789,
                            [OID_SYS_DESCR, OID_IF_NUMBER], version=VERSION_V2C)
    dec = decodificar_mensaje(msg)
    assert dec["comunidad"] == "public" and dec["request_id"] == 123456789
    assert [o for o, _, _ in dec["varbinds"]] == [OID_SYS_DESCR, OID_IF_NUMBER]
    print(f"  [ok] GetRequest {len(msg)} bytes decodificado "
          f"(request-id={dec['request_id']}, 2 varbinds)")
    trap = construir_trap_v2c("public", OID_LINK_DOWN, 12345,
                              [(f"{OID_IF_OPER_STATUS}.1", TAG_INTEGER, 2)])
    dtrap = decodificar_mensaje(trap)
    assert dtrap["pdu_tipo"] == PDU_SNMPV2_TRAP
    print("  [ok] SNMPv2-Trap con sysUpTime + snmpTrapOID + ifOperStatus.0")
    trap1 = construir_trap_v1("public", "1.3.6.1.4.1.9.1.1238", "10.0.0.1",
                              2, 3, 1000, [])
    d1 = decodificar_mensaje(trap1)
    assert d1["generico"] == 2 and d1["direccion_agente"] == "10.0.0.1"
    print("  [ok] Trap v1 (enterprise, agent-addr, generic=linkDown, specific)")
    bps = calcular_bps(2**32 - 100, 400, 1.0, bits64=False)
    assert abs(bps - (100 + 400) * 8) < 1e-6, bps
    print(f"  [ok] wrap-around de Counter32 -> {bps:.0f} bit/s")
    print("\nTODAS LAS PRUEBAS DEL CODEC PASARON")
    return 0


def main(argv=None) -> int:
    args = construir_parser().parse_args(argv)
    version = VERSION_V1 if args.version == "v1" else VERSION_V2C
    puertos_por_defecto = {"agente": 1161, "trampas": 162, "enviar-trap": 162}
    if getattr(args, "puerto", None) in (None, 161) and args.accion in puertos_por_defecto:
        args.puerto = puertos_por_defecto[args.accion]
    elif args.puerto is None:
        args.puerto = 161

    if args.accion == "demo":
        return cmd_demo(args)
    if args.accion == "selftest":
        return cmd_selftest(args)

    if args.accion == "agente":
        agente = AgenteSNMLab(host=args.host, puerto=args.puerto, comunidad=args.comunidad,
                              nombre=args.nombre,
                              interfaces=tuple(args.interfaces.split(",")),
                              comunidad_lectura=args.comunidad_escritura)
        if args.mib_json:
            agente.cargar_mib(args.mib_json)
        puerto = agente.iniciar()
        print(f"Agente SNMP {NOMBRES_VERSION[version]} en UDP {args.host}:{puerto} "
              f"(lectura='{args.comunidad}', escritura='{args.comunidad_escritura}') "
              f"- Ctrl+C para salir", flush=True)
        fin = time.monotonic() + args.segundos if args.segundos else None
        try:
            while True:
                time.sleep(1)
                if fin and time.monotonic() >= fin:
                    break
        except KeyboardInterrupt:
            pass
        finally:
            print(f"\npeticiones atendidas: {agente.resumen()['peticiones']}")
            agente.cerrar()
        return 0

    if args.accion == "trampas":
        trampas = recibir_traps(puerto=args.puerto, host=args.host,
                                segundos=args.segundos, ruta_jsonl=args.jsonl,
                                mostrar_ber=args.ber)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(trampas, f, ensure_ascii=False, indent=2)
        return 0

    if args.accion == "enviar-trap":
        enviar_trap(args.host, puerto=args.puerto, comunidad=args.comunidad,
                    trampa=args.trampa, version=version, interfaz=args.interfaz)
        return 0

    if args.accion in ("escanear", "monitor"):
        dispositivos = leer_lista_dispositivos(args.lista)
        if not dispositivos:
            print(f"No hay dispositivos válidos en {args.lista}", file=sys.stderr)
            return 1
        if args.accion == "escanear":
            res = escanear(dispositivos, timeout=args.timeout, reintentos=args.reintentos,
                           paralelo=args.paralelo, usar_bulk=not args.sin_bulk,
                           mostrar_ber=args.ber, version=version)
            if args.json:
                with open(args.json, "w", encoding="utf-8") as f:
                    json.dump(res, f, ensure_ascii=False, indent=2, default=str)
            return 0 if all(r["disponible"] for r in res) else 2
        registro = RegistroMonitor(ruta_csv=args.csv, ruta_jsonl=args.jsonl)
        monitor = MonitorSNMP(dispositivos, timeout=args.timeout,
                              reintentos=args.reintentos, usar_bulk=not args.sin_bulk,
                              umbral_mbps=args.umbral_mbps, registrar=registro,
                              comando_incidente=args.comando_incidente)
        incidentes = monitor.ejecutar(intervalo=args.cada,
                                      iteraciones=args.iteraciones,
                                      paralelo=args.paralelo)
        print(f"\nsondeo finalizado: {len(dispositivos)} dispositivo(s), "
              f"{len(incidentes)} evento(s) -> {args.csv}, {args.jsonl}")
        return 0 if not incidentes else 2

    # --- comandos contra un host único -------------------------------------
    cliente = ClienteSNMP(comunidad=args.comunidad, puerto=args.puerto,
                          timeout=args.timeout, reintentos=args.reintentos,
                          version=version, mostrar_ber=args.ber)

    sin_bulk = args.sin_bulk or version == VERSION_V1
    try:
        if args.accion == "get":
            oids = [resolver_oid(o) for o in args.oids]
            valores = cmd_mostrar_oid(cliente, args.host, oids, puerto=args.puerto)
            salida = {oid: {"nombre": nombre_oid(oid) or None, "valor": v}
                      for oid, v in valores.items()}
        elif args.accion == "walk":
            pares = cmd_walk(cliente, args.host, resolver_oid(args.oid),
                             puerto=args.puerto, bulk=not sin_bulk, max_iter=args.max)
            salida = {o: v for o, v in pares}
        elif args.accion == "interfaces":
            info = cmd_interfaces(cliente, args.host, puerto=args.puerto)
            salida = info
        elif args.accion == "trafico":
            salida = cmd_trafico(cliente, args.host, muestras=args.muestras,
                                 intervalo=args.intervalo, puerto=args.puerto,
                                 solo_up=not args.todas)
        elif args.accion == "set":
            oid_set = resolver_oid(args.oid)
            anterior = cliente.get(args.host, [oid_set], puerto=args.puerto).get(oid_set)
            nuevo = cliente.set(args.host, oid_set, args.tipo, args.valor,
                                puerto=args.puerto)
            print(f"{oid_set} ({nombre_oid(oid_set) or 'OID'}): "
                  f"{anterior!r} -> {nuevo!r}  (SetRequest OK)")
            salida = {"oid": oid_set, "anterior": anterior, "nuevo": nuevo}
        else:  # pragma: no cover
            return 1
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(salida, f, ensure_ascii=False, indent=2, default=str)
            print(f"\nresultado guardado en {args.json}")
        print(f"\n[estadísticas SNMP] enviadas={cliente.estadisticas['enviadas']} "
              f"recibidas={cliente.estadisticas['recibidas']} "
              f"timeouts={cliente.estadisticas['timeouts']} "
              f"icmp_rechazos={cliente.estadisticas['rechazos_icmp']} "
              f"rtt_promedio="
              f"{cliente.estadisticas['tiempo_total_ms'] / max(1, cliente.estadisticas['recibidas']):.2f} ms")
        return 0
    except SNMPError as exc:
        print(f"\nERROR SNMP: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrumpido", file=sys.stderr)
        return 130


ATAJOS_OID = {
    "sysdescr": OID_SYS_DESCR,
    "sysobjectid": OID_SYS_OBJECT_ID,
    "sysuptime": OID_SYS_UPTIME,
    "syscontact": OID_SYS_CONTACT,
    "sysname": OID_SYS_NAME,
    "syslocation": OID_SYS_LOCATION,
    "sysservices": OID_SYS_SERVICES,
    "ifnumber": OID_IF_NUMBER,
    "ifdescr": OID_IF_DESCR,
    "iftype": OID_IF_TYPE,
    "ifmtu": OID_IF_MTU,
    "ifspeed": OID_IF_SPEED,
    "ifadminstatus": OID_IF_ADMIN_STATUS,
    "ifoperstatus": OID_IF_OPER_STATUS,
    "ifinoctets": OID_IF_IN_OCTETS,
    "ifinerrors": OID_IF_IN_ERRORS,
    "ifoutoctets": OID_IF_OUT_OCTETS,
    "ifouterrors": OID_IF_OUT_ERRORS,
    "ifhcinoctets": OID_IF_HC_IN_OCTETS,
    "ifhcpout": OID_IF_HC_IN_OCTETS,          # alias del error clásico
    "ifhcoutoctets": OID_IF_HC_OUT_OCTETS,
    "ipaddrentaddr": OID_IP_ADDR,
    "tcpretrans": OID_TCP_RETRANSMIT,
}


def resolver_oid(valor: str) -> str:
    """Acepta un OID numérico (con o sin punto inicial) o un nombre MIB."""
    texto = valor.strip().lstrip(".")
    if texto and texto.replace(".", "").isdigit():
        return texto
    clave = texto.lower().replace("_", "").replace("-", "")
    if clave in ATAJOS_OID:
        return ATAJOS_OID[clave]
    raise SystemExit(f"OID no reconocido: {valor} "
                     "(escribe el número, p. ej. 1.3.6.1.2.1.1.1.0)")


if __name__ == "__main__":
    sys.exit(main())
