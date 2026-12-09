#!/usr/bin/env python3
"""Módulo 3: Monitoreo de dispositivos mediante SNMP (SNMPv1 / SNMPv2c).

Implementa codificación/decodificación ASN.1 BER sobre sockets UDP estándar de
Python (sin dependencias externas), un cliente SNMP real, un agente SNMP local
para pruebas de laboratorio y el trabajador concurrente integrado con
GestorPrincipal y Registro.
"""

import random
import socket
import struct
import threading
import time

# Etiquetas ASN.1 / BER
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30

# Etiquetas específicas de aplicación SNMP (RFC 1155 / 1902)
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46

# Excepciones SNMPv2c en VarBind
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

# Tipos de PDU SNMP
PDU_GET_REQUEST = 0xA0
PDU_GET_NEXT_REQUEST = 0xA1
PDU_GET_RESPONSE = 0xA2
PDU_SET_REQUEST = 0xA3

SNMP_V1 = 0
SNMP_V2C = 1

# OIDs estándar MIB-II (RFC 1213)
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"
OID_IF_DESCR_BASE = "1.3.6.1.2.1.2.2.1.2"
OID_IF_OPER_STATUS_BASE = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS_BASE = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCTETS_BASE = "1.3.6.1.2.1.2.2.1.16"

ESTADO_INTERFAZ = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}


class SNMPError(Exception):
    """Error base de comunicación o protocolo SNMP."""


class SNMPTimeoutError(SNMPError):
    """El agente SNMP no respondió dentro del tiempo límite."""


# ---------------------------------------------------------------------------
# Codificación ASN.1 / BER
# ---------------------------------------------------------------------------

def _codificar_longitud(longitud):
    if longitud < 0x80:
        return bytes([longitud])
    bytes_len = []
    n = longitud
    while n > 0:
        bytes_len.append(n & 0xFF)
        n >>= 8
    bytes_len.reverse()
    return bytes([0x80 | len(bytes_len)]) + bytes(bytes_len)


def _tlv(etiqueta, contenido):
    return bytes([etiqueta]) + _codificar_longitud(len(contenido)) + contenido


def codificar_entero(valor):
    if valor == 0:
        return _tlv(TAG_INTEGER, b"\x00")
    negativo = valor < 0
    if negativo:
        # Complemento a dos mínimo
        nbytes = 1
        while -(1 << (8 * nbytes - 1)) > valor:
            nbytes += 1
        datos = valor.to_bytes(nbytes, "big", signed=True)
    else:
        nbytes = (valor.bit_length() + 8) // 8
        datos = valor.to_bytes(nbytes, "big", signed=False)
        if datos[0] & 0x80:
            datos = b"\x00" + datos
    return _tlv(TAG_INTEGER, datos)


def codificar_octeto_string(texto_o_bytes):
    if isinstance(texto_o_bytes, str):
        datos = texto_o_bytes.encode("utf-8")
    else:
        datos = bytes(texto_o_bytes)
    return _tlv(TAG_OCTET_STRING, datos)


def codificar_null():
    return b"\x05\x00"


def _codificar_subid(n):
    if n < 0x80:
        return bytes([n])
    partes = [n & 0x7F]
    n >>= 7
    while n > 0:
        partes.append((n & 0x7F) | 0x80)
        n >>= 7
    partes.reverse()
    return bytes(partes)


def codificar_oid(oid_str):
    partes = [int(p) for p in oid_str.strip(".").split(".")]
    if len(partes) < 2:
        raise ValueError(f"OID inválido: {oid_str}")
    cuerpo = bytearray([40 * partes[0] + partes[1]])
    for sub in partes[2:]:
        cuerpo.extend(_codificar_subid(sub))
    return _tlv(TAG_OID, bytes(cuerpo))


def codificar_valor_snmp(tipo_tag, valor):
    if tipo_tag == TAG_INTEGER:
        return codificar_entero(int(valor))
    if tipo_tag == TAG_OCTET_STRING:
        return codificar_octeto_string(valor)
    if tipo_tag == TAG_NULL:
        return codificar_null()
    if tipo_tag == TAG_OID:
        return codificar_oid(valor)
    if tipo_tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS):
        n = max(0, int(valor))
        if n == 0:
            datos = b"\x00"
        else:
            nbytes = (n.bit_length() + 7) // 8
            datos = n.to_bytes(nbytes, "big", signed=False)
            if datos[0] & 0x80:
                datos = b"\x00" + datos
        return _tlv(tipo_tag, datos)
    if tipo_tag == TAG_COUNTER64:
        n = max(0, int(valor))
        datos = b"\x00" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
        if datos[0] & 0x80:
            datos = b"\x00" + datos
        return _tlv(tipo_tag, datos)
    if tipo_tag == TAG_IPADDRESS:
        return _tlv(TAG_IPADDRESS, socket.inet_aton(str(valor)))
    if tipo_tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
        return _tlv(tipo_tag, b"")
    raise ValueError(f"Etiqueta SNMP no soportada: {hex(tipo_tag)}")


def construir_paquete_snmp(comunidad, pdu_tipo, request_id, oids_o_varbinds,
                           version=SNMP_V2C, error_status=0, error_index=0):
    varbinds_bytes = bytearray()
    for item in oids_o_varbinds:
        if isinstance(item, str):
            vb = _tlv(TAG_SEQUENCE, codificar_oid(item) + codificar_null())
        else:
            oid, tag, val = item
            vb = _tlv(TAG_SEQUENCE, codificar_oid(oid) + codificar_valor_snmp(tag, val))
        varbinds_bytes.extend(vb)

    pdu_contenido = (
        codificar_entero(request_id)
        + codificar_entero(error_status)
        + codificar_entero(error_index)
        + _tlv(TAG_SEQUENCE, bytes(varbinds_bytes))
    )
    pdu = _tlv(pdu_tipo, pdu_contenido)
    mensaje = (
        codificar_entero(version)
        + codificar_octeto_string(comunidad)
        + pdu
    )
    return _tlv(TAG_SEQUENCE, mensaje)


# ---------------------------------------------------------------------------
# Decodificación ASN.1 / BER
# ---------------------------------------------------------------------------

def _leer_tlv(datos, offset=0):
    if offset >= len(datos):
        raise SNMPError("Paquete BER truncado al leer etiqueta")
    tag = datos[offset]
    offset += 1
    if offset >= len(datos):
        raise SNMPError("Paquete BER truncado al leer longitud")
    primero = datos[offset]
    offset += 1
    if primero < 0x80:
        longitud = primero
    else:
        num_bytes = primero & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(datos):
            raise SNMPError("Longitud BER inválida o truncada")
        longitud = int.from_bytes(datos[offset:offset + num_bytes], "big")
        offset += num_bytes
    fin = offset + longitud
    if fin > len(datos):
        raise SNMPError("Contenido BER truncado")
    return tag, datos[offset:fin], fin


def _decodificar_oid(contenido):
    if not contenido:
        return ""
    primero = contenido[0]
    partes = [primero // 40, primero % 40]
    val = 0
    for b in contenido[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            partes.append(val)
            val = 0
    return ".".join(str(p) for p in partes)


def _decodificar_valor(tag, contenido):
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


def decodificar_paquete_snmp(datos):
    tag_msg, cuerpo_msg, _ = _leer_tlv(datos, 0)
    if tag_msg != TAG_SEQUENCE:
        raise SNMPError("Mensaje SNMP raíz inválido")

    tag_ver, raw_ver, off = _leer_tlv(cuerpo_msg, 0)
    version = _decodificar_valor(tag_ver, raw_ver)

    tag_com, raw_com, off = _leer_tlv(cuerpo_msg, off)
    comunidad = raw_com.decode("utf-8", errors="replace")

    pdu_tag, pdu_cuerpo, _ = _leer_tlv(cuerpo_msg, off)
    _, raw_req, poff = _leer_tlv(pdu_cuerpo, 0)
    request_id = _decodificar_valor(TAG_INTEGER, raw_req)

    _, raw_err, poff = _leer_tlv(pdu_cuerpo, poff)
    error_status = _decodificar_valor(TAG_INTEGER, raw_err)

    _, raw_eidx, poff = _leer_tlv(pdu_cuerpo, poff)
    error_index = _decodificar_valor(TAG_INTEGER, raw_eidx)

    _, raw_vblist, _ = _leer_tlv(pdu_cuerpo, poff)
    varbinds = []
    voff = 0
    while voff < len(raw_vblist):
        _, raw_vb, voff = _leer_tlv(raw_vblist, voff)
        _, raw_oid, boff = _leer_tlv(raw_vb, 0)
        oid = _decodificar_oid(raw_oid)
        vtag, raw_val, _ = _leer_tlv(raw_vb, boff)
        valor = _decodificar_valor(vtag, raw_val)
        varbinds.append((oid, vtag, valor))

    return {
        "version": version,
        "comunidad": comunidad,
        "pdu_tipo": pdu_tag,
        "request_id": request_id,
        "error_status": error_status,
        "error_index": error_index,
        "varbinds": varbinds,
    }


# ---------------------------------------------------------------------------
# Cliente SNMP real por sockets UDP
# ---------------------------------------------------------------------------

class ClienteSNMP:
    """Cliente SNMPv1/v2c por UDP para consultar dispositivos de red."""

    def __init__(self, comunidad="public", puerto=161, timeout=2.0,
                 reintentos=1, version=SNMP_V2C):
        self.comunidad = comunidad
        self.puerto = puerto
        self.timeout = timeout
        self.reintentos = reintentos
        self.version = version

    def _enviar_pdu(self, host, pdu_tipo, oids, puerto=None):
        puerto_destino = puerto or self.puerto
        request_id = random.randint(1, 0x7FFFFFFF)
        paquete = construir_paquete_snmp(
            self.comunidad, pdu_tipo, request_id, oids, version=self.version
        )
        ultimo_error = None
        for _ in range(self.reintentos + 1):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                try:
                    sock.sendto(paquete, (host, puerto_destino))
                    while True:
                        respuesta_bytes, _ = sock.recvfrom(65535)
                        resp = decodificar_paquete_snmp(respuesta_bytes)
                        if resp["request_id"] == request_id:
                            return resp
                except socket.timeout as exc:
                    ultimo_error = exc
                except OSError as exc:
                    raise SNMPError(f"Error de red SNMP hacia {host}:{puerto_destino}: {exc}") from exc
        raise SNMPTimeoutError(
            f"Sin respuesta SNMP de {host}:{puerto_destino} tras {self.reintentos + 1} intento(s)"
        ) from ultimo_error

    def get(self, host, oids, puerto=None):
        if isinstance(oids, str):
            oids = [oids]
        resp = self._enviar_pdu(host, PDU_GET_REQUEST, oids, puerto=puerto)
        if resp["error_status"] != 0:
            raise SNMPError(
                f"Agente SNMP devolvió error_status={resp['error_status']} "
                f"en índice {resp['error_index']}"
            )
        return {oid: val for oid, tag, val in resp["varbinds"]
                if tag not in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW)}

    def walk(self, host, oid_raiz, puerto=None, max_iter=64):
        resultados = []
        actual = oid_raiz
        prefijo = oid_raiz.rstrip(".") + "."
        for _ in range(max_iter):
            resp = self._enviar_pdu(host, PDU_GET_NEXT_REQUEST, [actual], puerto=puerto)
            if resp["error_status"] != 0 or not resp["varbinds"]:
                break
            oid_resp, tag, val = resp["varbinds"][0]
            if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
                break
            if not (oid_resp == oid_raiz or oid_resp.startswith(prefijo)):
                break
            if oid_resp == actual:
                break
            resultados.append((oid_resp, val))
            actual = oid_resp
        return resultados

    def consultar_dispositivo(self, host, puerto=None):
        """Consulta sistema, interfaces y tráfico MIB-II de un dispositivo."""
        basicos = self.get(
            host,
            [OID_SYS_DESCR, OID_SYS_UPTIME, OID_SYS_NAME, OID_IF_NUMBER],
            puerto=puerto,
        )
        descrs = self.walk(host, OID_IF_DESCR_BASE, puerto=puerto)
        estados = dict(self.walk(host, OID_IF_OPER_STATUS_BASE, puerto=puerto))
        oct_in = dict(self.walk(host, OID_IF_IN_OCTETS_BASE, puerto=puerto))
        oct_out = dict(self.walk(host, OID_IF_OUT_OCTETS_BASE, puerto=puerto))

        interfaces = []
        for oid_descr, nombre_if in descrs:
            idx = oid_descr.split(".")[-1]
            cod_estado = estados.get(f"{OID_IF_OPER_STATUS_BASE}.{idx}")
            interfaces.append({
                "indice": int(idx) if idx.isdigit() else idx,
                "nombre": str(nombre_if),
                "estado": ESTADO_INTERFAZ.get(cod_estado, str(cod_estado)),
                "estado_codigo": cod_estado,
                "in_octets": oct_in.get(f"{OID_IF_IN_OCTETS_BASE}.{idx}", 0),
                "out_octets": oct_out.get(f"{OID_IF_OUT_OCTETS_BASE}.{idx}", 0),
            })

        return {
            "sysDescr": basicos.get(OID_SYS_DESCR, ""),
            "sysUpTime": basicos.get(OID_SYS_UPTIME, 0),
            "sysName": basicos.get(OID_SYS_NAME, ""),
            "ifNumber": basicos.get(OID_IF_NUMBER, len(interfaces)),
            "interfaces": interfaces,
            "total_in_octets": sum(i["in_octets"] or 0 for i in interfaces),
            "total_out_octets": sum(i["out_octets"] or 0 for i in interfaces),
        }


# ---------------------------------------------------------------------------
# Agente SNMP local para pruebas de laboratorio / demostración
# ---------------------------------------------------------------------------

def _clave_oid(oid_str):
    return tuple(int(x) for x in oid_str.split("."))


class AgenteSNMPLocal:
    """Agente SNMPv2c UDP ligero para pruebas locales de laboratorio."""

    def __init__(self, host="0.0.0.0", puerto=1161, comunidad="public",
                 nombre_sistema="Router-Lab-1", descripcion="Cisco IOS Lab Agent"):
        self.host = host
        self.puerto = puerto
        self.comunidad = comunidad
        self._lock = threading.Lock()
        self._inicio = time.monotonic()
        self._activo = True
        self._cierre = threading.Event()
        self._sock = None
        self._hilo = None
        self._mib = {
            OID_SYS_DESCR: (TAG_OCTET_STRING, descripcion),
            OID_SYS_OBJECT_ID: (TAG_OID, "1.3.6.1.4.1.9.1.1"),
            OID_SYS_UPTIME: (TAG_TIMETICKS, 100),
            OID_SYS_NAME: (TAG_OCTET_STRING, nombre_sistema),
            OID_IF_NUMBER: (TAG_INTEGER, 2),
            f"{OID_IF_DESCR_BASE}.1": (TAG_OCTET_STRING, "eth0"),
            f"{OID_IF_DESCR_BASE}.2": (TAG_OCTET_STRING, "eth1"),
            f"{OID_IF_OPER_STATUS_BASE}.1": (TAG_INTEGER, 1),
            f"{OID_IF_OPER_STATUS_BASE}.2": (TAG_INTEGER, 1),
            f"{OID_IF_IN_OCTETS_BASE}.1": (TAG_COUNTER32, 1048576),
            f"{OID_IF_IN_OCTETS_BASE}.2": (TAG_COUNTER32, 524288),
            f"{OID_IF_OUT_OCTETS_BASE}.1": (TAG_COUNTER32, 2097152),
            f"{OID_IF_OUT_OCTETS_BASE}.2": (TAG_COUNTER32, 262144),
        }

    def establecer_disponible(self, disponible):
        with self._lock:
            self._activo = bool(disponible)

    def establecer_oid(self, oid, tag, valor):
        with self._lock:
            self._mib[oid] = (tag, valor)

    def iniciar(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, self.puerto))
        self.puerto = self._sock.getsockname()[1]
        self._sock.settimeout(0.3)
        self._hilo = threading.Thread(target=self._bucle, daemon=True, name="AgenteSNMPLocal")
        self._hilo.start()
        return self.puerto

    def _bucle(self):
        while not self._cierre.is_set():
            try:
                datos, addr = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                if not self._activo:
                    continue
                self._mib[OID_SYS_UPTIME] = (
                    TAG_TIMETICKS, int((time.monotonic() - self._inicio) * 100)
                )
            try:
                req = decodificar_paquete_snmp(datos)
            except SNMPError:
                continue
            if req["comunidad"] != self.comunidad:
                continue
            respuesta = self._procesar_pdu(req)
            self._sock.sendto(respuesta, addr)

    def _procesar_pdu(self, req):
        varbinds_resp = []
        with self._lock:
            oids_ordenados = sorted(self._mib.keys(), key=_clave_oid)
            for oid, _, _ in req["varbinds"]:
                if req["pdu_tipo"] == PDU_GET_REQUEST:
                    if oid in self._mib:
                        tag, val = self._mib[oid]
                        varbinds_resp.append((oid, tag, val))
                    else:
                        varbinds_resp.append((oid, TAG_NO_SUCH_OBJECT, None))
                elif req["pdu_tipo"] == PDU_GET_NEXT_REQUEST:
                    clave = _clave_oid(oid)
                    siguiente = next((k for k in oids_ordenados if _clave_oid(k) > clave), None)
                    if siguiente is not None:
                        tag, val = self._mib[siguiente]
                        varbinds_resp.append((siguiente, tag, val))
                    else:
                        varbinds_resp.append((oid, TAG_END_OF_MIB_VIEW, None))
        return construir_paquete_snmp(
            req["comunidad"], PDU_GET_RESPONSE, req["request_id"],
            varbinds_resp, version=req["version"]
        )

    def cerrar(self):
        self._cierre.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._hilo is not None:
            self._hilo.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Trabajador SNMP integrado con GestorPrincipal y Registro
# ---------------------------------------------------------------------------

class TrabajadorSNMP:
    """Atiende solicitudes de monitoreo (HTTP) y sondeo periódico por SNMP."""

    def __init__(self, gestor, cliente_snmp=None, puerto_snmp=161,
             comunidad="public",
             max_concurrentes=4, intervalo_sondeo=15.0,
             umbral_octets_anomalia=100_000_000):
        self.gestor = gestor
        self.registro = gestor.registro

        self.puerto_snmp = puerto_snmp
        self.cliente = cliente_snmp or ClienteSNMP(
            comunidad=comunidad,
            puerto=puerto_snmp,
            timeout=2.0,
            reintentos=2,
            version=SNMP_V2C
        )

        self.semaforo_snmp = threading.BoundedSemaphore(max_concurrentes)
        self.intervalo_sondeo = intervalo_sondeo
        self.umbral_octets_anomalia = umbral_octets_anomalia
        self._hilo = None
        

    def monitorear_dispositivo(self, dispositivo, puerto=None):
        """Ejecuta una consulta SNMP real a un dispositivo y actualiza el gestor."""
        puerto_uso = puerto or self.puerto_snmp
        with self.semaforo_snmp:
            if self.gestor.cierre.is_set():
                return None
            try:
                stats = self.cliente.consultar_dispositivo(dispositivo["ip"], puerto=puerto_uso)
                if hasattr(self.gestor, "registrar_estadisticas_snmp"):
                    self.gestor.registrar_estadisticas_snmp(dispositivo["id"], stats)

                # Detectar condiciones anormales (interfaz caída o tráfico excesivo)
                caidas = [i["nombre"] for i in stats["interfaces"] if i["estado_codigo"] == 2]
                if caidas and hasattr(self.gestor, "notificar_anomalia"):
                    self.gestor.notificar_anomalia(
                        dispositivo["id"],
                        f"Interfaces caídas detectadas por SNMP en {dispositivo['nombre']}: {', '.join(caidas)}",
                    )
                elif (stats["total_in_octets"] + stats["total_out_octets"]) > self.umbral_octets_anomalia:
                    if hasattr(self.gestor, "notificar_anomalia"):
                        self.gestor.notificar_anomalia(
                            dispositivo["id"],
                            f"Tráfico elevado en {dispositivo['nombre']}: "
                            f"{stats['total_in_octets'] + stats['total_out_octets']} octetos",
                        )

                res = self.gestor.resultado_snmp(
                    dispositivo["id"],
                    True,
                    f"SNMP OK: {stats['sysName'] or dispositivo['nombre']} "
                    f"({len(stats['interfaces'])} interfaces)",
                )
                return {"ok": True, "estadisticas": stats, "resultado": res}
            except SNMPError as exc:
                res = self.gestor.resultado_snmp(
                    dispositivo["id"], False, f"Fallo SNMP: {exc}"
                )
                return {"ok": False, "error": str(exc), "resultado": res}

    def procesar_solicitud_pendiente(self):
        solicitud = self.registro.tomar_siguiente_solicitud()
        if solicitud is None:
            return False
        disp = self.registro.obtener_dispositivo(solicitud["id_dispositivo"])
        if disp is None:
            self.registro.finalizar_solicitud(solicitud["id"], False, "Dispositivo no encontrado")
            return True
        res = self.monitorear_dispositivo(disp)
        if res is None:
            self.registro.finalizar_solicitud(solicitud["id"], False, "Plataforma en cierre")
        elif res["ok"]:
            self.registro.finalizar_solicitud(
                solicitud["id"], True,
                f"SNMP OK ({len(res['estadisticas']['interfaces'])} interfaces)"
            )
        else:
            self.registro.finalizar_solicitud(solicitud["id"], False, res["error"])
        return True

    def iniciar(self):
        self._hilo = threading.Thread(target=self._bucle, daemon=True, name="TrabajadorSNMP")
        self._hilo.start()

    def _bucle(self):
        ultimo_sondeo = 0.0
        while not self.gestor.cierre.is_set():
            try:
                atendio = self.procesar_solicitud_pendiente()
                if atendio:
                    continue
                ahora = time.monotonic()
                if self.intervalo_sondeo > 0 and (ahora - ultimo_sondeo) >= self.intervalo_sondeo:
                    ultimo_sondeo = ahora
                    for disp in self.registro.listar_dispositivos():
                        if self.gestor.cierre.is_set():
                            break
                        self.monitorear_dispositivo(disp)
            except Exception:
                pass
            self.gestor.cierre.wait(0.5)

    def detener(self):
        if self._hilo is not None:
            self._hilo.join(timeout=3.0)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Agente SNMP local para nodo monitoreado")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--puerto", type=int, default=1161)
    parser.add_argument("--comunidad", default="public")
    parser.add_argument("--nombre", default="Nodo-Lab")
    args = parser.parse_args()

    agente = AgenteSNMPLocal(
        host=args.host, puerto=args.puerto, comunidad=args.comunidad, nombre_sistema=args.nombre
    )
    puerto_real = agente.iniciar()
    print(f"Agente SNMP escuchando en {args.host}:{puerto_real} (comunidad='{args.comunidad}')", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nDeteniendo agente SNMP...", flush=True)
    finally:
        agente.cerrar()
