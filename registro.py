#!/usr/bin/env python3
"""Registro central V2: repositorio compartido y persistente para el proyecto.

Se crea UNA instancia por proceso de la plataforma y se inyecta en HTTP, DNS,
SNMP, SMTP y el gestor FTP. Los servidores externos no instancian el registro.
SQLite guarda los datos; RLock protege cada operación de la conexión compartida.
No ejecuta protocolos, ni abre sockets, ni manda notificaciones.
"""

import ipaddress
import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path


class Registro:
    def __init__(self, ruta_db="registro_central.db"):
        ruta_db = str(ruta_db)
        if ruta_db != ":memory:":
            Path(ruta_db).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(ruta_db, check_same_thread=False, timeout=15)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA busy_timeout = 15000")
        if ruta_db != ":memory:":
            self._db.execute("PRAGMA journal_mode = WAL")
        with self._lock, self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS dispositivos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nombre TEXT NOT NULL,
                    nombre_key TEXT NOT NULL UNIQUE,
                    ip TEXT NOT NULL UNIQUE,
                    tipo TEXT NOT NULL,
                    estado TEXT NOT NULL DEFAULT 'activo'
                );
                CREATE TABLE IF NOT EXISTS incidentes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    id_dispositivo INTEGER NOT NULL REFERENCES dispositivos(id),
                    tipo TEXT NOT NULL,
                    descripcion TEXT NOT NULL,
                    fecha_hora TEXT NOT NULL,
                    abierto INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS reportes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nombre TEXT NOT NULL UNIQUE,
                    ruta_remota TEXT NOT NULL,
                    bytes_transferidos INTEGER NOT NULL,
                    sha256 TEXT,
                    id_incidente INTEGER REFERENCES incidentes(id),
                    fecha_hora TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS solicitudes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    id_dispositivo INTEGER NOT NULL REFERENCES dispositivos(id),
                    fecha_hora TEXT NOT NULL,
                    estado TEXT NOT NULL DEFAULT 'pendiente',
                    detalle TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS consultas_dns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dominio TEXT NOT NULL,
                    tipo TEXT NOT NULL,
                    resultado_json TEXT NOT NULL,
                    fecha_hora TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS notificaciones (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    id_incidente INTEGER NOT NULL REFERENCES incidentes(id),
                    destinatario TEXT NOT NULL,
                    estado TEXT NOT NULL,
                    detalle TEXT NOT NULL,
                    fecha_hora TEXT NOT NULL
                );
            """)

    @staticmethod
    def _fecha():
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _texto_obligatorio(valor, campo):
        if not isinstance(valor, str) or not valor.strip():
            raise ValueError(f"El campo '{campo}' debe ser un texto no vacio")
        return valor.strip()

    @staticmethod
    def _id(valor):
        if isinstance(valor, bool) or not isinstance(valor, int) or valor < 1:
            raise ValueError("El identificador debe ser un entero positivo")
        return valor

    @staticmethod
    def _incidente_publico(fila):
        if fila is None:
            return None
        objeto = dict(fila)
        objeto["abierto"] = bool(objeto["abierto"])
        return objeto

    @staticmethod
    def _dispositivo_campos():
        return "id, nombre, ip, tipo, estado"

    def registrar_dispositivo(self, nombre, ip, tipo):
        """Alta única por nombre (sin distinción de mayúsculas) y dirección IP."""
        nombre = self._texto_obligatorio(nombre, "nombre")
        tipo = self._texto_obligatorio(tipo, "tipo")
        ip = self._texto_obligatorio(ip, "ip")
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as error:
            raise ValueError(f"La ip '{ip}' no es una direccion IPv4 ni IPv6 valida") from error
        with self._lock, self._db:
            existente = self._db.execute(
                "SELECT id FROM dispositivos WHERE nombre_key=?", (nombre.casefold(),)
            ).fetchone()
            if existente:
                raise ValueError(f"Ya existe un dispositivo con el nombre '{nombre}'")
            existente = self._db.execute(
                "SELECT id FROM dispositivos WHERE ip=?", (ip,)
            ).fetchone()
            if existente:
                raise ValueError(f"Ya existe un dispositivo con la ip '{ip}'")
            cursor = self._db.execute(
                "INSERT INTO dispositivos(nombre,nombre_key,ip,tipo,estado) VALUES(?,?,?,?,?)",
                (nombre, nombre.casefold(), ip, tipo, "desconocido")
            )
            return self.obtener_dispositivo(cursor.lastrowid)

    def actualizar_dispositivo(self, nombre, ip, tipo):
        nombre = self._texto_obligatorio(nombre, "nombre")
        tipo = self._texto_obligatorio(tipo, "tipo")
        ip = self._texto_obligatorio(ip, "ip")

        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as error:
            raise ValueError(f"IP inválida: {ip}") from error

        with self._lock, self._db:
            existente = self._db.execute(
                "SELECT id FROM dispositivos WHERE nombre_key=?",
                (nombre.casefold(),)
            ).fetchone()

            if existente is None:
                return self.registrar_dispositivo(nombre, ip, tipo)

            conflicto = self._db.execute(
                "SELECT id FROM dispositivos WHERE ip=? AND id<>?",
                (ip, existente["id"])
            ).fetchone()

            if conflicto:
                raise ValueError(f"La IP {ip} ya pertenece a otro dispositivo")

            self._db.execute("""
                UPDATE dispositivos
                SET nombre=?, ip=?, tipo=?
                WHERE id=?
            """, (nombre, ip, tipo, existente["id"]))

            return self.obtener_dispositivo(existente["id"])
            
    def listar_dispositivos(self):
        with self._lock:
            filas = self._db.execute(
                f"SELECT {self._dispositivo_campos()} FROM dispositivos ORDER BY id"
            ).fetchall()
            return [dict(f) for f in filas]

    def obtener_dispositivo(self, id_dispositivo):
        id_dispositivo = self._id(id_dispositivo)
        with self._lock:
            fila = self._db.execute(
                f"SELECT {self._dispositivo_campos()} FROM dispositivos WHERE id=?",
                (id_dispositivo,)
            ).fetchone()
            return dict(fila) if fila else None

    def actualizar_estado(self, id_dispositivo, estado):
        """Modifica el estado; devuelve el dispositivo o None si no existe."""
        id_dispositivo = self._id(id_dispositivo)
        estado = self._texto_obligatorio(estado, "estado")
        if estado not in ("activo", "sin respuesta", "desconocido"):
            raise ValueError("Estado no permitido")
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE dispositivos SET estado=? WHERE id=?", (estado, id_dispositivo)
            )
            return self.obtener_dispositivo(id_dispositivo) if cur.rowcount else None

    def registrar_incidente(self, id_dispositivo, tipo, descripcion, abierto=True):
        """SNMP/gestor registran incidentes; el registro no envía SMTP."""
        id_dispositivo = self._id(id_dispositivo)
        tipo = self._texto_obligatorio(tipo, "tipo")
        descripcion = self._texto_obligatorio(descripcion, "descripcion")
        with self._lock, self._db:
            if self.obtener_dispositivo(id_dispositivo) is None:
                raise ValueError("Dispositivo no encontrado")
            cur = self._db.execute("""
                INSERT INTO incidentes(id_dispositivo,tipo,descripcion,fecha_hora,abierto)
                VALUES(?,?,?,?,?)
            """, (id_dispositivo, tipo, descripcion, self._fecha(), int(bool(abierto))))
            return self.obtener_incidente(cur.lastrowid)

    def obtener_incidente(self, id_incidente):
        id_incidente = self._id(id_incidente)
        with self._lock:
            fila = self._db.execute(
                "SELECT id,id_dispositivo,tipo,descripcion,fecha_hora,abierto "
                "FROM incidentes WHERE id=?", (id_incidente,)
            ).fetchone()
            return self._incidente_publico(fila)

    def listar_incidentes(self):
        with self._lock:
            filas = self._db.execute("""
                SELECT id,id_dispositivo,tipo,descripcion,fecha_hora,abierto
                FROM incidentes ORDER BY id DESC
            """).fetchall()
            return [self._incidente_publico(f) for f in filas]

    def resolver_incidente(self, id_incidente):
        id_incidente = self._id(id_incidente)
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE incidentes SET abierto=0 WHERE id=?", (id_incidente,)
            )
            return self.obtener_incidente(id_incidente) if cur.rowcount else None

    def registrar_resultado_monitoreo(self, id_dispositivo, disponible, descripcion=""):
        """Transición atómica de estado; abre/cierra un incidente si corresponde.

        Resultado: {"dispositivo": dict, "evento": "caido"|"recuperado"|None,
                    "incidente": dict|None}. El gestor decide acciones SMTP/FTP.
        """
        id_dispositivo = self._id(id_dispositivo)
        if not isinstance(disponible, bool):
            raise ValueError("disponible debe ser bool")
        if not isinstance(descripcion, str):
            raise ValueError("descripcion debe ser texto")
        with self._lock, self._db:
            dispositivo = self.obtener_dispositivo(id_dispositivo)
            if dispositivo is None:
                return None
            estado_nuevo = "activo" if disponible else "sin respuesta"
            evento = None
            incidente = None
            if dispositivo["estado"] != estado_nuevo:
                self._db.execute("UPDATE dispositivos SET estado=? WHERE id=?",
                                 (estado_nuevo, id_dispositivo))
                if disponible:
                    evento = "recuperado"
                    self._db.execute("""
                        UPDATE incidentes SET abierto=0
                        WHERE id_dispositivo=? AND tipo='sin respuesta' AND abierto=1
                    """, (id_dispositivo,))
                else:
                    evento = "caido"
                    cursor = self._db.execute("""
                        INSERT INTO incidentes(id_dispositivo,tipo,descripcion,fecha_hora,abierto)
                        VALUES(?,?,?,?,1)
                    """, (id_dispositivo, "sin respuesta",
                          descripcion.strip() or "El dispositivo no respondió al monitoreo",
                          self._fecha()))
                    incidente = self.obtener_incidente(cursor.lastrowid)
            return {"dispositivo": self.obtener_dispositivo(id_dispositivo),
                    "evento": evento, "incidente": incidente}

    def registrar_reporte(self, nombre, *, ruta_remota=None, bytes_transferidos=0,
                          sha256=None, id_incidente=None):
        """Se llama DESPUÉS de STOR y su respuesta 226/250; evita reportes ficticios."""
        nombre = self._texto_obligatorio(nombre, "nombre")
        ruta_remota = self._texto_obligatorio(ruta_remota or nombre, "ruta_remota")
        if not isinstance(bytes_transferidos, int) or bytes_transferidos < 0:
            raise ValueError("bytes_transferidos debe ser entero no negativo")
        if sha256 is not None and (not isinstance(sha256, str) or len(sha256) != 64
                                   or any(c not in "0123456789abcdefABCDEF" for c in sha256)):
            raise ValueError("SHA-256 no válido")
        if id_incidente is not None:
            id_incidente = self._id(id_incidente)
        with self._lock, self._db:
            if id_incidente is not None and self.obtener_incidente(id_incidente) is None:
                raise ValueError("Incidente no encontrado")
            self._db.execute("""
                INSERT INTO reportes(nombre,ruta_remota,bytes_transferidos,sha256,id_incidente,fecha_hora)
                VALUES(?,?,?,?,?,?) ON CONFLICT(nombre) DO UPDATE SET
                ruta_remota=excluded.ruta_remota,
                bytes_transferidos=excluded.bytes_transferidos,
                sha256=excluded.sha256,
                id_incidente=excluded.id_incidente,
                fecha_hora=excluded.fecha_hora
            """, (nombre, ruta_remota, bytes_transferidos, sha256, id_incidente, self._fecha()))
            return dict(self._db.execute("SELECT * FROM reportes WHERE nombre=?", (nombre,)).fetchone())

    def listar_reportes(self):
        """Contrato HTTP actual: devuelve nombres de archivos, no diccionarios."""
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT nombre FROM reportes ORDER BY id DESC"
            ).fetchall()]

    def listar_detalles_reportes(self):
        with self._lock:
            return [dict(f) for f in self._db.execute(
                "SELECT * FROM reportes ORDER BY id DESC"
            ).fetchall()]

    def anotar_solicitud(self, id_dispositivo):
        """Contrato HTTP: devuelve {id_dispositivo,fecha_hora} o None."""
        id_dispositivo = self._id(id_dispositivo)
        with self._lock, self._db:
            if self.obtener_dispositivo(id_dispositivo) is None:
                return None
            fecha = self._fecha()
            cur = self._db.execute(
                "INSERT INTO solicitudes(id_dispositivo,fecha_hora) VALUES(?,?)",
                (id_dispositivo, fecha)
            )
            return {"id": cur.lastrowid, "id_dispositivo": id_dispositivo,
                    "fecha_hora": fecha, "estado": "pendiente"}

    def listar_solicitudes(self, estado=None):
        with self._lock:
            if estado is None:
                filas = self._db.execute(
                    "SELECT * FROM solicitudes ORDER BY id"
                ).fetchall()
            else:
                filas = self._db.execute(
                    "SELECT * FROM solicitudes WHERE estado=? ORDER BY id", (estado,)
                ).fetchall()
            return [dict(f) for f in filas]

    def tomar_siguiente_solicitud(self):
        """SNMP reclama una solicitud pendiente (un solo trabajador por solicitud)."""
        with self._lock, self._db:
            fila = self._db.execute("""
                SELECT * FROM solicitudes WHERE estado='pendiente' ORDER BY id LIMIT 1
            """).fetchone()
            if fila is None:
                return None
            self._db.execute("UPDATE solicitudes SET estado='en proceso' WHERE id=?",
                             (fila["id"],))
            return dict(self._db.execute(
                "SELECT * FROM solicitudes WHERE id=?", (fila["id"],)
            ).fetchone())

    def finalizar_solicitud(self, id_solicitud, exitoso=True, detalle=""):
        id_solicitud = self._id(id_solicitud)
        if not isinstance(detalle, str):
            raise ValueError("detalle debe ser texto")
        with self._lock, self._db:
            cur = self._db.execute("""
                UPDATE solicitudes SET estado=?, detalle=? WHERE id=? AND estado='en proceso'
            """, ("completada" if exitoso else "fallida", detalle, id_solicitud))
            return bool(cur.rowcount)

    def registrar_consulta_dns(self, dominio, tipo, resultado):
        """Almacena historial de resolución; DNS puede seguir con su caché local."""
        dominio = self._texto_obligatorio(dominio, "dominio")
        tipo = self._texto_obligatorio(tipo, "tipo").upper()
        if tipo not in ("A", "AAAA", "MX"):
            raise ValueError("Tipo DNS no soportado")
        datos = json.dumps(resultado, ensure_ascii=False)
        with self._lock, self._db:
            cur = self._db.execute("""
                INSERT INTO consultas_dns(dominio,tipo,resultado_json,fecha_hora)
                VALUES(?,?,?,?)
            """, (dominio, tipo, datos, self._fecha()))
            return cur.lastrowid

    def listar_consultas_dns(self):
        with self._lock:
            filas = self._db.execute("SELECT * FROM consultas_dns ORDER BY id DESC").fetchall()
            return [{**dict(f), "resultado": json.loads(f["resultado_json"])} for f in filas]

    def registrar_notificacion(self, id_incidente, destinatario, estado, detalle=""):
        """SMTP registra el resultado REAL del envío (sin simular un correo)."""
        id_incidente = self._id(id_incidente)
        destinatario = self._texto_obligatorio(destinatario, "destinatario")
        estado = self._texto_obligatorio(estado, "estado")
        if estado not in ("enviado", "fallido"):
            raise ValueError("Estado de notificación no permitido")
        if not isinstance(detalle, str):
            raise ValueError("detalle debe ser texto")
        with self._lock, self._db:
            if self.obtener_incidente(id_incidente) is None:
                raise ValueError("Incidente no encontrado")
            cur = self._db.execute("""
                INSERT INTO notificaciones(id_incidente,destinatario,estado,detalle,fecha_hora)
                VALUES(?,?,?,?,?)
            """, (id_incidente, destinatario, estado, detalle, self._fecha()))
            return dict(self._db.execute(
                "SELECT * FROM notificaciones WHERE id=?", (cur.lastrowid,)
            ).fetchone())

    def listar_notificaciones(self):
        with self._lock:
            return [dict(f) for f in self._db.execute(
                "SELECT * FROM notificaciones ORDER BY id DESC"
            ).fetchall()]

    def obtener_resumen(self):
        """Lectura consistente para un panel futuro (una sección crítica)."""
        with self._lock:
            return {"dispositivos": self.listar_dispositivos(),
                    "incidentes": self.listar_incidentes(),
                    "reportes": self.listar_detalles_reportes(),
                    "solicitudes": self.listar_solicitudes()}

    def cerrar(self):
        with self._lock:
            self._db.close()
