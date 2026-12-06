from datetime import datetime

class RegistroEjemplo:
    """
    Simulación del registro central para desarrollar el servidor HTTP.

    Imita la interfaz del contrato del registro v1.0 (mismos nombres de
    método y misma forma de datos), pero con datos fijos escritos aquí.
    Cuando exista registro.py, se sustituye esta clase por Registro y no
    cambian los manejadores ni las plantillas.

    Métodos incluidos hasta ahora:
        listar_dispositivos(), obtener_dispositivo(), listar_incidentes(),
        listar_reportes(), anotar_solicitud()

    Limitaciones conocidas:
        - Los datos son fijos y viven en memoria.
        - Solo implementa lo que las páginas ya construidas necesitan.
        - No hay escritura, así que no hay zonas críticas todavía.
    """

    def __init__(self):
        self._dispositivos = [
            {"id": 1, "nombre": "Router principal", "ip": "192.168.1.1",
             "tipo": "router", "estado": "activo"},
            {"id": 2, "nombre": "Switch laboratorio", "ip": "192.168.1.2",
             "tipo": "switch", "estado": "activo"},
            {"id": 3, "nombre": "Cliente consola", "ip": "192.168.1.10",
             "tipo": "cliente_consola", "estado": "activo"},
            {"id": 4, "nombre": "App Python", "ip": "192.168.1.11",
             "tipo": "aplicacion_python", "estado": "sin respuesta"},
        ]
        self._incidentes = [
            {"id": 1, "id_dispositivo": 2, "tipo": "sin respuesta",
             "descripcion": "El dispositivo no respondió a la consulta SNMP",
             "fecha_hora": "2026-11-25 10:15:00", "abierto": False},
            {"id": 2, "id_dispositivo": 4, "tipo": "sin respuesta",
             "descripcion": "El dispositivo no respondió a la consulta SNMP",
             "fecha_hora": "2026-11-26 09:40:00", "abierto": True},
        ]
        self._reportes = ["incidente_001.txt", "incidente_002.txt"]
        self._solicitudes = []

    def listar_dispositivos(self):
        """
        Entrada: ninguna.
        Salida: lista de diccionarios (id, nombre, ip, tipo, estado).
                Son copias: modificarlas no cambia los datos internos.
        """
        return [dict(d) for d in self._dispositivos]
    
    def listar_incidentes(self):
        """
        Entrada: ninguna.
        Salida: lista de diccionarios (id, id_dispositivo, tipo, descripcion,
                fecha_hora, abierto). Son copias.
        """
        return [dict(i) for i in self._incidentes]

    def listar_reportes(self):
        """
        Entrada: ninguna.
        Salida: lista de nombres de archivo (str). Es una copia: modificarla
                no cambia los datos internos.
        """
        return list(self._reportes)

    def obtener_dispositivo(self, id_dispositivo):
        """
        Entrada: id_dispositivo (int).
        Salida: copia del dispositivo (dict), o None si no existe.
        """
        for d in self._dispositivos:
            if d["id"] == id_dispositivo:
                return dict(d)
        return None

    def anotar_solicitud(self, id_dispositivo):
        """
        Anota que se pidió un monitoreo del dispositivo.

        Entrada:
            id_dispositivo (int): número del dispositivo a monitorear.

        Salida:
            dict {"id_dispositivo", "fecha_hora"}: copia de la nota guardada.
            None si el dispositivo no existe (no se guarda nada).

        Zona crítica (solo se identifica el problema):
            - Dos hilos podrían agregar a la lista de solicitudes al mismo
              tiempo.
            - Validar que el dispositivo existe y guardar la nota no ocurren
              como una sola acción.
        """
        if self.obtener_dispositivo(id_dispositivo) is None:
            return None

        nota = {
            "id_dispositivo": id_dispositivo,
            "fecha_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._solicitudes.append(nota)
        return dict(nota)