"""
Servidor HTTP v2.0 (proyecto final de Aplicaciones para Comunicaciones en Red).

PROPÓSITO
    Servidor HTTP/1.1 hecho con sockets de Python. Sirve páginas HTML
    armadas con plantillas, archivos estáticos de www/ y un par de rutas
    de ejemplo (POST /saludo). Los datos de dispositivos e incidentes
    vienen del registro central (hoy simulado con RegistroEjemplo). También
    recibe solicitudes de monitoreo (POST /monitoreo) y las anota en el
    registro para ejecutarlas después.

VISTA GENERAL: el camino de una petición
    cliente ──► main ──► hilo ──► atender_cliente
                                      │
                    ┌─────────────────┘  (bucle, una vuelta por petición)
                    ▼
              leer_peticion ──► enrutar ──► manejador ──► construir_respuesta ──► sendall
                                   │             │
                                   │             └─► armar_pagina ► renderizar (plantillas/)
                                   └─► servir_archivo (www/)

    1. main() abre el socket de escucha y, por cada accept(), lanza un hilo
       daemon que ejecuta atender_cliente(socket_del_cliente).
    2. atender_cliente() atiende TODAS las peticiones de esa conexión
       (keep-alive) en un bucle:
         a. leer_peticion(): lee bytes hasta la cabecera completa, la parsea
            y completa el cuerpo según Content-Length. Lo que se leyó de más
            (sobrante) se reutiliza en la siguiente vuelta.
         b. enrutar(): decide qué manejador responde según (método, ruta).
         c. El manejador devuelve una tupla (estado, tipo, cuerpo).
         d. mantener_abierta() decide si la conexión sigue abierta.
         e. construir_respuesta() arma los bytes HTTP y sendall() los envía.
    3. El bucle termina cuando el cliente cierra, pide Connection: close,
       vence el timeout (TIMEOUT_CLIENTE) o hay un error. El socket siempre
       se cierra (finally).

ESTRUCTURA DEL ARCHIVO (de arriba hacia abajo)
    - Configuración: HOST, PORT, carpetas www/ y plantillas/, timeout.
    - Renderizado: renderizar() y armar_pagina() (plantillas con {{huecos}}).
    - Manejadores de rutas: servir_archivo(), manejar_index(),
      manejar_saludo(), manejar_dispositivos(), manejar_incidentes(),
      manejar_monitoreo_formulario(), manejar_monitoreo().
    - Bloques del servidor: leer_peticion(), construir_respuesta(),
      mantener_abierta(), TABLA_RUTAS, enrutar(), atender_cliente(), main().

CONTRATOS ENTRE PIEZAS (lo que hay que recordar)
    - Respuesta de un manejador: tupla (estado, tipo, cuerpo). El cuerpo
      puede ser str o bytes. Los manejadores NO tocan el socket; solo
      reciben datos y devuelven datos. Quien envía es atender_cliente.
    - Tabla de rutas: TABLA_RUTAS mapea (método, ruta) -> función. Para
      agregar una ruta nueva: escribir su manejador y añadir una línea
      a la tabla.
    - Petición: dict con metodo, ruta, version, encabezados (claves en
      minúsculas) y cuerpo (bytes). Lo crea leer_peticion y lo reciben
      enrutar y los manejadores. enrutar le agrega "parametros" (dict
      {clave: valor} del query string, {} si no hay); los manejadores
      lo leen con peticion["parametros"].get("clave"), que devuelve
      None si la clave no vino.

REGLAS DE ENRUTAMIENTO (orden en enrutar)
    0. Se separa la ruta del query string en el primer "?" y los
       parámetros se guardan en peticion["parametros"]. Todo el
       enrutamiento posterior usa la ruta ya sin query.
    1. (método, ruta) en TABLA_RUTAS -> se llama a su manejador.
    2. La ruta existe pero con otro método -> 405.
    3. Método GET -> se intenta servir como archivo de www/ (200 o 404).
    4. Cualquier otro caso -> 404.

CONEXIONES PERSISTENTES (keep-alive)
    - HTTP/1.1 permanece abierta salvo Connection: close.
    - HTTP/1.0 se cierra salvo Connection: keep-alive.
    - Tras un 400 o un 500 siempre se cierra, porque el flujo de bytes
      pudo quedar desalineado.

MAPA DE CÓDIGOS DE ESTADO
        200  Respuesta correcta.
    202  Solicitud de monitoreo aceptada; se ejecutará después
         (POST /monitoreo).
    400  Petición mal formada (ValueError al leerla), falta el campo
         nombre en POST /saludo, o datos inválidos en POST /monitoreo.
    404  Ruta o archivo inexistente, intento de salirse de www/, o
         dispositivo inexistente en POST /monitoreo.
    405  La ruta existe pero no con ese método.
    500  Error inesperado (hoy solo se imprime en consola).

SEGURIDAD Y REGLAS DEL EQUIPO
    - servir_archivo() usa realpath y verifica que el archivo quede dentro
      de www/ (evita rutas como "../algo").
    - renderizar() NO escapa. Quien arma los valores debe usar html.escape
      con todo dato que venga del registro o del cliente.
    - El nombre de la plantilla lo decide el código, nunca el cliente.

PENDIENTE / LIMITACIONES GLOBALES
    - Validación formal de peticiones (PeticionInvalida); hoy se asume
      una petición bien formada y los errores caen en ValueError.
    - Un cuerpo POST que no sea UTF-8 falla dentro del manejador y hoy
      responde 500 en lugar de 400.
    - Un hilo por conexión sin límite (un Semaphore lo resolverá).
    - Sin Event de cierre: al apagar, los hilos activos se cortan de golpe.
    - Registro de errores solo con print, sin log formal.
        - Query string simple: si una clave se repite (?id=1&id=2) solo se
      conserva el primer valor, y los parámetros sin valor (?id=) se
      descartan.
    - La comparación de rutas es exacta (/dispositivos/ o /DISPOSITIVOS
      dan 404).
    - Los filtros de /dispositivos e /incidentes ya pueden leer
      peticion["parametros"], pero esos manejadores aún no los usan.
    - Algunos manejadores (/incidentes) hacen varias consultas separadas al
      registro, así que los datos podrían no ser del mismo instante. Punto
      a analizar cuando se estudie la concurrencia; sin primitiva decidida.
    - Sustituir RegistroEjemplo por el Registro real (registro.py).
        - El monitoreo real depende del módulo SNMP; hoy POST /monitoreo solo
      anota la solicitud.
    - No hay página para consultar las solicitudes anotadas.

ZONAS CRÍTICAS (datos compartidos entre hilos, sin primitiva elegida)
    - anotar_solicitud: escribe en datos compartidos desde varios hilos.
    - Consultas separadas al registro en /incidentes (datos de distinto
      instante).
"""

import os
from urllib.parse import parse_qs
import socket
import threading
import time
from html import escape
from datos_ejemplo import RegistroEjemplo

# Simulación del registro central. Se sustituye por Registro (registro.py)
# registro = RegistroEjemplo()
# GestorPrincipal (lo asigna iniciar_plataforma.py). Aporta las estadísticas
# SNMP más recientes; si es None, /estadisticas solo muestra datos del registro.
gestor = None

HOST = "192.168.0.22"
#HOST = "0.0.0.0"
PORT = 8080

CARPETA_WWW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "www")
TIPO_TEXTO = "text/plain; charset=utf-8"
TIMEOUT_CLIENTE = 10  # segundos de inactividad antes de cerrar la conexión

TIMEOUT_ACCEPT = 1    # segundos que accept() espera antes de revisar el cierre
TIMEOUT_CIERRE = 15   # segundos máximos que main() espera a los hilos al apagar

CARPETA_PLANTILLAS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "plantillas")
TIPO_HTML = "text/html; charset=utf-8"

# -- RENDERIZADO /rutas --

def renderizar(nombre, valores):
    """
    Lee una plantilla de plantillas/ y sustituye sus huecos {{clave}}.

    Entrada:
        nombre (str): archivo de la plantilla, por ejemplo "base.html".
        valores (dict): clave -> texto con el que se reemplaza {{clave}}.

    Salida:
        str: el HTML con los huecos rellenos.

    Comportamiento:
        1. Lee el archivo de CARPETA_PLANTILLAS como texto UTF-8.
        2. Por cada pareja (clave, valor), reemplaza {{clave}} por el valor.
        3. Devuelve el resultado.

    Regla del equipo:
        - renderizar NO escapa: inserta el texto tal cual, porque a veces el
          valor ya es HTML (las filas de una tabla). Quien arma los valores
          debe escapar con html.escape todo dato que venga del registro.

    Limitaciones conocidas:
        - Sin ciclos ni condiciones dentro de la plantilla.
        - Un hueco sin valor queda visible como {{hueco}} (ayuda a detectar
          errores).
        - Si el archivo no existe, lanza FileNotFoundError y
          atender_cliente responde 500.
        - El nombre de la plantilla lo decide el código, nunca el cliente.
    """
    ruta = os.path.join(CARPETA_PLANTILLAS, nombre)
    with open(ruta, "r", encoding="utf-8") as archivo:
        texto = archivo.read()

    for clave, valor in valores.items():
        texto = texto.replace("{{" + clave + "}}", valor)

    return texto

def armar_pagina(titulo, plantilla, valores):
    """
    Arma una página completa: contenido de la página dentro de base.html.

    Entrada:
        titulo (str): título de la página (se escapa aquí).
        plantilla (str): plantilla del contenido, por ejemplo "inicio.html".
        valores (dict): valores de los huecos de esa plantilla.

    Salida:
        str: HTML completo, con el menú de base.html.

    Comportamiento:
        1. Rellena la plantilla de la página con sus valores.
        2. Mete ese contenido en el hueco {{contenido}} de base.html,
           junto con el título.
    """
    contenido = renderizar(plantilla, valores)
    return renderizar("base.html", {
        "titulo": escape(titulo),
        "contenido": contenido,
    })

# -- <MANEJADORES DE RUTAS> --

TIPOS_POR_EXTENSION = { # Tipos por extension para archivos html, css, txt
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".txt": TIPO_TEXTO,
}
def servir_archivo(nombre): 
    """
    Lee un archivo de la carpeta www/ y lo devuelve como respuesta.

    Entrada:
        nombre (str): ruta relativa dentro de www/, por ejemplo "index.html".

    Salida:
        tupla (estado, tipo, cuerpo):
            ("200 OK", tipo según extensión, bytes del archivo) si existe.
            ("404 Not Found", "text/plain", mensaje) si no existe o si la
            ruta intenta salirse de www/ (por ejemplo "../algo").

    Limitaciones conocidas:
        - Lee el archivo completo en memoria.
        - Extensiones no reconocidas se envían como application/octet-stream.
    """
    base = os.path.realpath(CARPETA_WWW)
    ruta = os.path.realpath(os.path.join(base, nombre))

    # Seguridad: el archivo debe quedar dentro de www/
    if not ruta.startswith(base + os.sep) or not os.path.isfile(ruta):
        return ("404 Not Found", TIPO_TEXTO, "Recurso no encontrado\n")

    with open(ruta, "rb") as archivo:
        contenido = archivo.read()

    extension = os.path.splitext(ruta)[1].lower()
    tipo = TIPOS_POR_EXTENSION.get(extension, "application/octet-stream")
    return ("200 OK", tipo, contenido)

def manejar_index(peticion):
    """Manejador de GET /. Entrega el menú de inicio (plantilla inicio.html)."""
    pagina = armar_pagina("Inicio", "inicio.html", {})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_saludo(peticion):
    """
    Manejador de POST /saludo.

    Entrada:
        peticion (dict): el diccionario de leer_peticion; usa "cuerpo",
        con formato application/x-www-form-urlencoded (nombre=value).

    Salida:
        ("200 OK", text/plain, "Hola, <nombre>") si viene el campo nombre.
        ("400 Bad Request", text/plain, mensaje) si falta o viene vacío.

    Limitaciones conocidas:
        - Si el cuerpo no es UTF-8 válido, decode lanza una excepción
          (se resolverá con la validación pendiente).
    """
    campos = parse_qs(peticion["cuerpo"].decode("utf-8"))
    nombre = campos.get("nombre", [""])[0].strip()

    if not nombre:
        return ("400 Bad Request", TIPO_TEXTO, "No se recibio nombre\n")
    return ("200 OK", TIPO_TEXTO, f"Hola, {nombre}!")

def manejar_dispositivos(peticion):
    """
    Manejador de GET /dispositivos. Tabla con los dispositivos del registro.

    Entrada:
        peticion (dict): el diccionario de leer_peticion (no se usa todavía).

    Salida:
        ("200 OK", text/html, página) con una fila por dispositivo.

    Comportamiento:
        1. Pide la lista al registro (listar_dispositivos).
        2. Con un ciclo, arma una fila <tr> por dispositivo.
        3. Cada dato se escapa con html.escape.
        4. El estado lleva una clase CSS (activo / sin-respuesta) para el color.
        5. Si no hay dispositivos, muestra una fila "No hay dispositivos".
        6. Entrega las filas al hueco {{filas}} de dispositivos.html.

    Limitaciones conocidas:
    - Muestra todos los dispositivos; sin filtros todavía. Los parámetros
      ya están disponibles en peticion["parametros"].
    """
    dispositivos = registro.listar_dispositivos()

    filas = ""
    for d in dispositivos:
        clase = "activo" if d["estado"] == "activo" else "sin-respuesta"
        filas += (
            "<tr>"
            f"<td>{escape(d['nombre'])}</td>"
            f"<td>{escape(d['ip'])}</td>"
            f"<td>{escape(d['tipo'])}</td>"
            f'<td class="{clase}">{escape(d["estado"])}</td>'
            f'<td><a href="/monitoreo?id={escape(str(d["id"]))}">'
            "Solicitar monitoreo</a></td>"
            "</tr>\n"
        )

    if not filas:
        filas = '<tr><td colspan="4">No hay dispositivos registrados</td></tr>'

    pagina = armar_pagina("Dispositivos", "dispositivos.html", {"filas": filas})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_incidentes(peticion):
    """
    Manejador de GET /incidentes. Tabla con el historial de incidentes.

    Entrada:
        peticion (dict): el diccionario de leer_peticion; usa "parametros" 
        para los filtros (<nombres de los parámetros>).

    Salida:
        ("200 OK", text/html, página) con una fila por incidente.

    Comportamiento:
        1. Pide la lista de dispositivos al registro, una sola vez, y arma
           un diccionario id -> nombre.
        2. Pide la lista de incidentes al registro, una sola vez.
        3. Con un ciclo, arma una fila <tr> por incidente. El nombre del
           dispositivo sale del diccionario ("desconocido" si no existe).
        4. Cada dato se escapa con html.escape.
        5. La situación se muestra como "Abierto" o "Resuelto", con una
           clase CSS para el color.
        6. Si no hay incidentes, muestra una fila "No hay incidentes".

    Decisión de diseño:
        - Solo 2 accesos al registro sin importar cuántos incidentes haya
          (uno a dispositivos y uno a incidentes). Antes se pensaba consultar
          el dispositivo por cada incidente (N+1 accesos); se cambió al
          diccionario id -> nombre para que escale con el historial.

    Casos especiales:
        - Si el id_dispositivo de un incidente no existe en el diccionario,
          el dispositivo se muestra como "desconocido".
        - Sin incidentes, aparece la fila "No hay incidentes registrados".

    Limitaciones conocidas:
        - Muestra todo el historial en una sola página; sin filtros ni
          paginación todavía. Los parámetros ya están disponibles en
          peticion["parametros"].
        - Las dos consultas al registro son separadas, así que los datos
          podrían no ser del mismo instante. Punto a analizar cuando se
          estudie la concurrencia; todavía no se decide ninguna primitiva.
        - RegistroEjemplo es temporal: se sustituye por Registro cuando
          esté listo.
    """
    # Por cada dispositivo d de la lista, guarda el nombre usando su id como clave
    nombres = {d["id"]: d["nombre"] for d in registro.listar_dispositivos()}
    incidentes = registro.listar_incidentes()

    filas = ""
    for i in incidentes:
        nombre = nombres.get(i["id_dispositivo"], "desconocido")
        if i["abierto"]:
            clase, situacion = "abierto", "Abierto"
        else:
            clase, situacion = "resuelto", "Resuelto"

        filas += (
            "<tr>"
            f"<td>{escape(nombre)}</td>"
            f"<td>{escape(i['tipo'])}</td>"
            f"<td>{escape(i['descripcion'])}</td>"
            f"<td>{escape(i['fecha_hora'])}</td>"
            f'<td class="{clase}">{situacion}</td>'
            "</tr>\n"
        )

    if not filas:
        filas = '<tr><td colspan="5">No hay incidentes registrados</td></tr>'

    pagina = armar_pagina("Incidentes", "incidentes.html", {"filas": filas})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_estado(peticion):
    """
    Manejador de GET /estado. Estado actual de cada dispositivo y cuántos
    incidentes abiertos tiene.

    Entrada:
        peticion (dict): el diccionario de leer_peticion (no se usa todavía).

    Salida:
        ("200 OK", text/html, página) con una fila por dispositivo.

    Comportamiento:
        1. Pide los incidentes al registro, una sola vez, y con un ciclo
           arma un diccionario id_dispositivo -> cantidad de incidentes
           abiertos.
        2. Pide los dispositivos al registro, una sola vez.
        3. Con un ciclo, arma una fila <tr> por dispositivo. La cantidad sale
           del diccionario (0 si el dispositivo no tiene incidentes abiertos).
        4. Cada dato se escapa con html.escape.
        5. Solo el estado lleva clase CSS para el color; el contador va
           como texto normal.
        6. Si no hay dispositivos, muestra una fila "No hay dispositivos".

    Accesos al registro: 2, sin importar cuántos datos haya.

    Limitaciones conocidas:
        - Muestra todos los dispositivos en una sola página; sin filtros
          (llegan con el query string).
        - Los incidentes y los dispositivos se piden en dos consultas
          separadas, así que podrían no ser del mismo instante.
        - Solo cuenta incidentes abiertos; los resueltos no aparecen.
    """
    abiertos = {}
    for i in registro.listar_incidentes():
        if i["abierto"]:
            id_dispositivo = i["id_dispositivo"]
            abiertos[id_dispositivo] = abiertos.get(id_dispositivo, 0) + 1

    filas = ""
    for d in registro.listar_dispositivos():
        clase_estado = "activo" if d["estado"] == "activo" else "sin-respuesta"
        cantidad = abiertos.get(d["id"], 0)
        filas += (
            "<tr>"
            f"<td>{escape(d['nombre'])}</td>"
            f'<td class="{clase_estado}">{escape(d["estado"])}</td>'
            f'<td>{cantidad}</td>'
            "</tr>\n"
        )

    if not filas:
        filas = '<tr><td colspan="3">No hay dispositivos registrados</td></tr>'

    pagina = armar_pagina("Estado", "estado.html", {"filas": filas})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_reportes(peticion):
    """
    Manejador de GET /reportes. Lista los nombres de los reportes disponibles.

    Entrada:
        peticion (dict): el diccionario de leer_peticion (no se usa todavía).

    Salida:
        ("200 OK", text/html, página) con una fila por reporte.

    Comportamiento:
        1. Pide la lista de nombres al registro (listar_reportes).
        2. Con un ciclo, arma una fila <tr> por reporte.
        3. Cada nombre se escapa con html.escape.
        4. Si no hay reportes, muestra una fila "No hay reportes disponibles".
        5. Entrega las filas al hueco {{filas}} de reportes.html.

    Accesos al registro: 1, sin importar cuántos reportes haya.

    Limitaciones conocidas:
        - Solo lista nombres; no hay descarga (depende de la integración
          con el módulo FTP).
        - Muestra todos los reportes en una sola página; sin filtros ni
          paginación.
    """
    filas = ""
    for nombre in registro.listar_reportes():
        filas += f"<tr><td>{escape(nombre)}</td></tr>\n"

    if not filas:
        filas = "<tr><td>No hay reportes disponibles</td></tr>"

    pagina = armar_pagina("Reportes", "reportes.html", {"filas": filas})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_estadisticas(peticion):
    """
    Manejador de GET /estadisticas. Estadísticas de monitoreo: resumen
    general del registro y última lectura SNMP (interfaces y tráfico) por
    dispositivo.

    Entrada:
        peticion (dict): no se usa.

    Salida:
        ("200 OK", text/html, página) con dos tablas.

    Comportamiento:
        1. Si el registro tiene obtener_resumen(), lo usa para leer
           dispositivos, incidentes, solicitudes y reportes en una sola
           sección crítica (lectura consistente).
        2. Cuenta dispositivos por estado, incidentes abiertos/totales y
           solicitudes por estado.
        3. Pide al gestor (si existe) las estadísticas SNMP guardadas y arma
           una fila por dispositivo: nombre SNMP, uptime, interfaces,
           octetos de entrada/salida y hora de la lectura.

    Limitaciones conocidas:
        - Las lecturas SNMP viven en memoria: se pierden al reiniciar y
          aparecen "sin lectura" hasta el primer sondeo del dispositivo.
    """
    if hasattr(registro, "obtener_resumen"):
        resumen = registro.obtener_resumen()
        dispositivos = resumen["dispositivos"]
        incidentes = resumen["incidentes"]
        solicitudes = resumen["solicitudes"]
        reportes = resumen["reportes"]
    else:
        dispositivos = registro.listar_dispositivos()
        incidentes = registro.listar_incidentes()
        solicitudes, reportes = [], registro.listar_reportes()

    activos = sum(1 for d in dispositivos if d["estado"] == "activo")
    abiertos = sum(1 for i in incidentes if i["abierto"])
    por_estado = {}
    for sol in solicitudes:
        por_estado[sol["estado"]] = por_estado.get(sol["estado"], 0) + 1
    texto_sol = ", ".join(f"{k}: {v}" for k, v in sorted(por_estado.items())) or "ninguna"

    resumen_filas = ""
    for etiqueta, valor in (
        ("Dispositivos registrados", len(dispositivos)),
        ("Dispositivos activos", activos),
        ("Dispositivos sin respuesta", len(dispositivos) - activos),
        ("Incidentes totales", len(incidentes)),
        ("Incidentes abiertos", abiertos),
        ("Solicitudes de monitoreo", texto_sol),
        ("Reportes almacenados", len(reportes)),
    ):
        resumen_filas += f"<tr><td>{escape(etiqueta)}</td><td>{escape(str(valor))}</td></tr>\n"

    lecturas = gestor.obtener_estadisticas_snmp() if gestor is not None else {}
    filas = ""
    for d in dispositivos:
        st = lecturas.get(d["id"])
        if st is None:
            filas += (
                f"<tr><td>{escape(d['nombre'])}</td>"
                '<td colspan="5">sin lectura SNMP todavía</td></tr>\n'
            )
            continue
        ifaces = ", ".join(
            f"{i['nombre']} ({i['estado']})" for i in st.get("interfaces", [])
        )
        filas += (
            "<tr>"
            f"<td>{escape(d['nombre'])}</td>"
            f"<td>{escape(str(st.get('sysUpTime', '')))}</td>"
            f"<td>{escape(ifaces)}</td>"
            f"<td>{escape(str(st.get('total_in_octets', 0)))}</td>"
            f"<td>{escape(str(st.get('total_out_octets', 0)))}</td>"
            f"<td>{escape(str(st.get('actualizado', '')))}</td>"
            "</tr>\n"
        )
    if not filas:
        filas = '<tr><td colspan="6">No hay dispositivos registrados</td></tr>'

    pagina = armar_pagina("Estadísticas", "estadisticas.html",
                          {"resumen": resumen_filas, "filas": filas})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_monitoreo_formulario(peticion):
    """
    Manejador de GET /monitoreo. Muestra el formulario para solicitar un
    monitoreo.

    Entrada:
        peticion (dict): usa peticion["parametros"]. Si trae "id" y es el
        número de un dispositivo, ese dispositivo aparece preseleccionado
        (por ejemplo /monitoreo?id=4).

    Salida:
        ("200 OK", text/html, página) con una lista desplegable de
        dispositivos.

    Comportamiento:
        1. Pide la lista de dispositivos al registro.
        2. Lee el parámetro "id"; si no es un número, se ignora.
        3. Con un ciclo, arma una <option> por dispositivo, escapando cada
           dato; marca "selected" la que coincide con el id.
        4. Si no hay dispositivos, muestra una opción "No hay dispositivos".

    Accesos al registro: 1.

    Limitaciones conocidas:
        - Un id inexistente en el query no da error: el formulario aparece
          sin selección.
    """
    try:
        preseleccionado = int(peticion["parametros"].get("id", ""))
    except ValueError:
        preseleccionado = None

    opciones = ""
    for d in registro.listar_dispositivos():
        marca = " selected" if d["id"] == preseleccionado else ""
        opciones += (
            f'<option value="{d["id"]}"{marca}>'
            f'{escape(d["nombre"])} ({escape(d["ip"])})'
            "</option>\n"
        )

    if not opciones:
        opciones = '<option value="">No hay dispositivos</option>'

    pagina = armar_pagina("Solicitar monitoreo", "monitoreo.html",
                          {"opciones": opciones})
    return ("200 OK", TIPO_HTML, pagina)

def manejar_monitoreo_solicitud(peticion):
    """
    Manejador de POST /monitoreo. Registra la solicitud de monitoreo de un
    dispositivo.

    Entrada:
        peticion (dict): usa "cuerpo", con formato urlencoded
        (id_dispositivo=4).

    Salida:
        ("202 Accepted", text/html, página de confirmación) si se anotó.
        ("400 Bad Request", text/plain, mensaje) si falta id_dispositivo,
            no es un número o el cuerpo no es UTF-8 válido.
        ("404 Not Found", text/plain, mensaje) si el dispositivo no existe.

    Comportamiento:
        1. Lee el cuerpo con parse_qs y saca id_dispositivo.
        2. Lo convierte a número (400 si falla).
        3. Llama a registro.anotar_solicitud (404 si devuelve None).
        4. Busca el nombre del dispositivo y arma la confirmación,
           escapando nombre y fecha.

    Limitaciones conocidas:
        - El monitoreo real no se ejecuta: solo se anota la solicitud
          (el módulo SNMP la leerá en una versión posterior).
        - Si el mismo dispositivo se solicita varias veces, cada solicitud
          se anota por separado.
        - Escribe en el registro: es la primera ruta que modifica datos
          compartidos (zona crítica descrita en anotar_solicitud).
    """
    try:
        campos = parse_qs(peticion["cuerpo"].decode("utf-8"))
        id_dispositivo = int(campos.get("id_dispositivo", [""])[0].strip())
    except ValueError:
        return ("400 Bad Request", TIPO_TEXTO,
                "Falta un id_dispositivo valido\n")

    nota = registro.anotar_solicitud(id_dispositivo)
    if nota is None:
        return ("404 Not Found", TIPO_TEXTO, "Dispositivo no encontrado\n")

    dispositivo = registro.obtener_dispositivo(id_dispositivo)
    nombre = dispositivo["nombre"] if dispositivo else "desconocido"

    pagina = armar_pagina("Solicitud registrada", "confirmacion.html", {
        "nombre": escape(nombre),
        "fecha": escape(nota["fecha_hora"]),
    })
    return ("202 Accepted", TIPO_HTML, pagina)

# -- BLOQUES DEL SERVIDOR HTTP --

def leer_peticion(sock, sobrante=b""):
    """
    Lee una petición HTTP completa desde el socket de comunicación de un cliente.

    Entrada:
        sock: socket de comunicación del cliente (el que devuelve accept()).
        sobrante (bytes): bytes que quedaron de la lectura anterior y que
            pertenecen a la siguiente petición (vacío en la primera vuelta).

    Salida:
        tupla (peticion, sobrante_nuevo):
            peticion: dict con metodo (str), ruta (str), version (str),
                encabezados (dict con claves en minúsculas) y cuerpo (bytes).
            sobrante_nuevo (bytes): lo que se leyó de más y pertenece a la
                siguiente petición.
        (None, b"") si el cliente cerró la conexión antes de completar
        la petición.

    Comportamiento:
        1. Empieza con el sobrante y hace recv hasta encontrar \\r\\n\\r\\n.
        2. Separa la cabecera del inicio del cuerpo.
        3. Parsea la línea de petición y los encabezados.
        4. Completa el cuerpo con más recv según Content-Length.
        5. Corta el cuerpo en exactamente Content-Length bytes; el exceso
           es el sobrante para la siguiente petición.

    Limitaciones conocidas:
        - Asume una petición bien formada; si no, lanza ValueError
          (la validación con PeticionInvalida queda pendiente).
        - El timeout lo maneja quien llama (atender_cliente).
    """
    datos = sobrante
    while b"\r\n\r\n" not in datos:
        bloque = sock.recv(4096)
        if not bloque:          # el cliente cerró la conexión
            return None, b""
        datos += bloque

    cabecera, resto = datos.split(b"\r\n\r\n", 1)
    lineas = cabecera.decode("utf-8").split("\r\n")

    metodo, ruta, version = lineas[0].split()

    encabezados = {}
    for linea in lineas[1:]:
        clave, valor = linea.split(":", 1)
        encabezados[clave.strip().lower()] = valor.strip()

    largo = int(encabezados.get("content-length", 0))
    while len(resto) < largo:
        bloque = sock.recv(4096)
        if not bloque:
            return None, b""
        resto += bloque

    cuerpo = resto[:largo]
    sobrante_nuevo = resto[largo:]

    peticion = {
        "metodo": metodo,
        "ruta": ruta,
        "version": version,
        "encabezados": encabezados,
        "cuerpo": cuerpo,
    }
    return peticion, sobrante_nuevo

def construir_respuesta(estado, tipo, cuerpo, mantener_abierta=False):
    """
    Arma una respuesta HTTP completa lista para enviarse por el socket.

    Entrada:
        estado (str): código y descripción, por ejemplo "200 OK".
        tipo (str): valor de Content-Type, por ejemplo "text/html; charset=utf-8".
        cuerpo (str o bytes): contenido de la respuesta.
        mantener_abierta (bool): True si la conexión sigue abierta después
            de esta respuesta (Connection: keep-alive); False si se cierra
            (Connection: close). Por defecto False.

    Salida:
        bytes: línea de estado + encabezados + línea en blanco + cuerpo.

    Comportamiento:
        1. Convierte el cuerpo a bytes si llegó como texto.
        2. Calcula Content-Length sobre esos bytes.
        3. Arma la línea de estado y los encabezados, separados por \\r\\n.
        4. Cierra los encabezados con una línea en blanco (\\r\\n\\r\\n).
        5. Concatena el cuerpo y devuelve todo en bytes.

    Limitaciones conocidas:
        - No agrega otros encabezados (Date, Server, etc.).
    """
    if isinstance(cuerpo, str):
        cuerpo = cuerpo.encode("utf-8")

    conexion = "keep-alive" if mantener_abierta else "close"

    cabecera = (
        f"HTTP/1.1 {estado}\r\n"
        f"Content-Type: {tipo}\r\n"
        f"Content-Length: {len(cuerpo)}\r\n"
        f"Connection: {conexion}\r\n"
        "\r\n"
    )

    return cabecera.encode("utf-8") + cuerpo

def mantener_abierta(peticion):
    """
    Decide si la conexión sigue abierta después de responder esta petición.

    Entrada:
        peticion (dict): el diccionario que devuelve leer_peticion.

    Salida:
        bool: True si la conexión se mantiene abierta, False si se cierra.

    Regla:
        - HTTP/1.1: abierta, salvo que el cliente mande Connection: close.
        - HTTP/1.0: cerrada, salvo que el cliente mande Connection: keep-alive.
    """
    conexion = peticion["encabezados"].get("connection", "").lower()
    if peticion["version"] == "HTTP/1.0":
        return conexion == "keep-alive"
    return conexion != "close"

TABLA_RUTAS = { # Tabla de rutas: (método, ruta) -> función manejadora
    ("GET", "/"): manejar_index,
    ("GET", "/dispositivos"): manejar_dispositivos,
    ("GET", "/incidentes"): manejar_incidentes,
    ("GET", "/estado"): manejar_estado,
    ("GET", "/reportes"): manejar_reportes,
    ("GET", "/estadisticas"): manejar_estadisticas,
    ("GET", "/monitoreo"): manejar_monitoreo_formulario,
    ("POST", "/monitoreo"): manejar_monitoreo_solicitud,
    ("POST", "/saludo"): manejar_saludo,
}
def enrutar(peticion):
    """
    Decide qué responder según el método y la ruta de la petición.

    Entrada:
        peticion (dict): el diccionario que devuelve leer_peticion.

    Salida:
        tupla (estado, tipo, cuerpo), lista para construir_respuesta.

    Comportamiento (en este orden):
        1. Separa la ruta del query string en el primer "?".
        2. Convierte el query en un diccionario simple {clave: valor} y lo
           guarda en peticion["parametros"] ({} si no hay query).
        3. Si (método, ruta) está en TABLA_RUTAS, llama a su manejador.
        4. Si la ruta existe con otro método, responde 405.
        5. Si el método es GET, intenta servir la ruta como archivo de www/
           (200 si existe, 404 si no).
        6. En cualquier otro caso, responde 404.

    Los manejadores leen los parámetros con peticion["parametros"].get("clave"),
    que devuelve None si la clave no vino.

    No toca sockets: solo recibe datos y devuelve datos.

    Limitaciones conocidas:
        - Si una clave se repite (?id=1&id=2), solo se conserva el primer valor.
        - Los parámetros sin valor (?id=) se descartan.
        - La comparación de rutas es exacta (/dispositivos/ o /DISPOSITIVOS
          dan 404).
        - Modifica el diccionario recibido: le agrega la clave "parametros".
        - Los errores de formato de la petición se validarán después con
          PeticionInvalida.
    """
    metodo = peticion["metodo"]
    ruta, _, query = peticion["ruta"].partition("?")

    peticion["parametros"] = {
        clave: valores[0] for clave, valores in parse_qs(query).items()
    }

    manejador = TABLA_RUTAS.get((metodo, ruta))
    if manejador:
        return manejador(peticion)

    if any(ruta == r for (_, r) in TABLA_RUTAS):
        return ("405 Method Not Allowed", TIPO_TEXTO, "Metodo no permitido\n")

    if metodo == "GET":
        return servir_archivo(ruta.lstrip("/"))

    return ("404 Not Found", TIPO_TEXTO, "Recurso no encontrado\n")

def atender_cliente(sock, cierre):
    """
    Atiende todas las peticiones de un cliente por una misma conexión.

    Entrada:
        sock: socket de comunicación del cliente (el que devuelve accept()).
        cierre (threading.Event): señal de cierre del servidor. La activa
            main(); aquí solo se consulta.

    Salida:
        Ninguna. Deja al cliente atendido y el socket cerrado.

    Comportamiento:
        1. Configura un timeout de inactividad (TIMEOUT_CLIENTE).
        2. En un bucle: leer_peticion (con el sobrante anterior) → enrutar →
           construir_respuesta → sendall.
        3. Después de cada respuesta decide si sigue: la conexión se cierra
           si el cliente lo pidió o si la señal de cierre está activa. En
           ese caso la respuesta lleva Connection: close.
        4. Sale del bucle si el cliente cerró (None), si se decidió cerrar,
           si vence el timeout o si ocurre un error.
        5. Cierra el socket siempre (finally).

    Cierre ordenado:
        - La señal se revisa solo entre peticiones: una petición que ya se
          empezó a atender siempre termina y se responde completa.

    Manejo mínimo de errores:
        - Timeout o desconexión (socket.timeout, ConnectionResetError,
          BrokenPipeError): no responde, solo cierra.
        - Petición mal formada al leerla (ValueError): responde 400 y cierra.
        - Cualquier otro error: lo imprime y responde 500 y cierra.

    Limitaciones conocidas:
        - Un cliente inactivo en keep-alive no nota la señal hasta que vence
          su timeout (TIMEOUT_CLIENTE), así que puede tardar hasta ese
          tiempo en terminar.
        - Desconexiones: solo se detectan cuando falla un recv o un sendall.
        - 400: solo cubre errores al leer la petición. Un cuerpo no UTF-8
          en una ruta que no lo valide responde 500.
        - 500: el error solo se imprime en consola, sin registro formal.
          Si el cliente ya se desconectó, el 500 no se entrega.
        - Tras un 400 o un 500 siempre cierra, porque el flujo de bytes
          pudo quedar desalineado.
    """
    sock.settimeout(TIMEOUT_CLIENTE)
    sobrante = b""

    try:
        while True:
            try:
                peticion, sobrante = leer_peticion(sock, sobrante)
            except ValueError:
                sock.sendall(construir_respuesta(
                    "400 Bad Request", TIPO_TEXTO, "Peticion mal formada\n"))
                return

            if peticion is None:        # el cliente cerró la conexión
                return

            estado, tipo, cuerpo = enrutar(peticion)
            abierta = mantener_abierta(peticion) and not cierre.is_set()
            sock.sendall(construir_respuesta(estado, tipo, cuerpo, abierta))

            if not abierta:
                return

    except socket.timeout:
        pass                            # cliente inactivo: solo cerrar

    except (ConnectionResetError, BrokenPipeError):
        pass                            # el cliente se fue: nada que responder

    except Exception as error:
        print("Error:", error)
        try:
            sock.sendall(construir_respuesta(
                "500 Internal Server Error", TIPO_TEXTO,
                "Error interno del servidor\n"))
        except OSError:
            pass
def main():
    """
    Arranca el servidor HTTP: acepta conexiones y lanza un hilo por cliente.
    Al apagarse, deja que los hilos terminen su petición en curso.

    Entrada:
        Ninguna. Usa HOST, PORT, TIMEOUT_ACCEPT y TIMEOUT_CIERRE.

    Salida:
        Ninguna. Corre hasta que se detiene con Ctrl+C.

    Comportamiento:
        1. Crea el Event de cierre y el socket de escucha (SO_REUSEADDR,
           bind, listen). El socket de escucha tiene timeout de
           TIMEOUT_ACCEPT para poder revisar la señal de cierre.
        2. Bucle mientras la señal no esté activa: accept(); si vence el
           timeout, vuelve a revisar. Con un cliente, lanza un hilo daemon
           que ejecuta atender_cliente(cliente, cierre) y lo anota en su
           lista de hilos. Antes de cada vuelta descarta los hilos ya
           terminados.
        3. Con Ctrl+C sale del bucle y, en el finally: activa la señal de
           cierre, cierra el socket de escucha (no acepta más conexiones) y
           espera con join a los hilos hasta TIMEOUT_CIERRE segundos en total.
        4. Avisa cuántos hilos no alcanzaron a terminar y que el servidor
           se apagó.

    Datos compartidos:
        - cierre (Event): main() lo activa una sola vez; los hilos solo lo
          consultan. No hay dato que dos hilos modifiquen, así que no
          necesita otra primitiva.
        - La lista de hilos solo la usa main(); no se comparte.

    Limitaciones conocidas:
        - Un hilo por conexión, sin límite de hilos.
        - Un hilo inactivo en keep-alive puede tardar hasta TIMEOUT_CLIENTE
          en notar el cierre. Los hilos que no terminen en TIMEOUT_CIERRE
          mueren junto con el programa (son daemon).
        - Si accept() falla por un error del sistema, el servidor se detiene.
    """
    cierre = threading.Event()
    hilos = []

    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    servidor.bind((HOST, PORT))
    servidor.listen()
    servidor.settimeout(TIMEOUT_ACCEPT)

    print("Servidor HTTP activo en el puerto", PORT)

    try:
        while not cierre.is_set():
            hilos = [h for h in hilos if h.is_alive()]

            try:
                cliente, direccion = servidor.accept()
            except socket.timeout:
                continue                # nadie llegó: revisar la señal

            print("Conexion de", direccion)

            hilo = threading.Thread(
                target=atender_cliente,
                args=(cliente, cierre),
                daemon=True
            )
            hilo.start()
            hilos.append(hilo)

    except KeyboardInterrupt:
        print("\nApagando servidor...")

    finally:
        cierre.set()                    # avisar a los hilos de clientes
        servidor.close()                # no aceptar más conexiones

        limite = time.monotonic() + TIMEOUT_CIERRE
        for hilo in hilos:
            hilo.join(max(0, limite - time.monotonic()))

        pendientes = sum(1 for h in hilos if h.is_alive())
        if pendientes:
            print(f"{pendientes} conexion(es) no terminaron a tiempo")
        print("Servidor apagado")

if __name__ == "__main__":
    main()