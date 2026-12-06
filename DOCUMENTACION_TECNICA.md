# Documentación Técnica, Arquitectura y Sincronización

## 1. Diagrama de arquitectura general

La plataforma centraliza en un solo proceso la coordinación de los cinco protocolos de capa de aplicación sobre una única instancia compartida de `Registro` (SQLite WAL) y `GestorPrincipal`.

```mermaid
flowchart TB
    Clientes["Clientes Web / CLI / Pruebas"] -->|"HTTP/1.1 TCP"| HTTP["Servidor HTTP\nModalidad A: server.py (hilos)\nModalidad B: server_select.py (select)"]
    Clientes -->|"DNS UDP/TCP"| DNS["ServidorDNS.py\n(zona_lab.json + Registro)"]

    HTTP <-->|"Lectura/Escritura (RLock)"| REG["Registro Central\n(registro.py / SQLite WAL)"]
    DNS -->|"Lectura dispositivos"| REG

    HTTP -->|"POST /monitoreo -> solicitud"| REG
    REG <-->|"tomar_siguiente_solicitud()"| SNMP["TrabajadorSNMP\n(ClienteSNMP.py - UDP)"]
    SNMP -->|"resultado_snmp()"| GESTOR["GestorPrincipal\n(gestor_principal.py)"]

    GESTOR -->|"cola_notificaciones (Queue)"| SMTP["TrabajadorSMTP\n(ClienteSMTP.py - TCP)"]
    GESTOR -->|"semaforo_ftp (BoundedSemaphore)"| FTP["ClienteFTP.py\n(Canal Control + PASV)"]

    SNMP <-->|"SNMPv2c UDP 161"| AGENTES["Agentes SNMP\n(Routers/Switches/Local)"]
    SMTP -->|"SMTP TCP 25/63212"| SRV_SMTP["Servidor SMTP"]
    FTP <-->|"FTP TCP 21/2121"| SRV_FTP["ServidorFTP.py"]
```

### Sockets bloqueantes vs. no bloqueantes

| Componente | Tipo de socket | Estrategia | Justificación |
| :--- | :--- | :--- | :--- |
| `server.py` (Modalidad A) | TCP bloqueante con `timeout` | 1 hilo daemon por conexión + `keep-alive` | Aísla peticiones largas de cada cliente; fácil de depurar. |
| `server_select.py` (Modalidad B) | TCP no bloqueante (`setblocking(False)`) | Multiplexación con `select.select()` en un hilo | Atiende decenas de conexiones sin overhead de hilos ni bloqueos por clientes lentos. |
| `ServidorFTP.py` / `ClienteFTP.py` | TCP bloqueante con `timeout` | Canal de control persistente + canal de datos `PASV` por transferencia | Cumple RFC 959 separando comandos de flujo binario. |
| `ClienteSNMP.py` | UDP bloqueante con `timeout` | Datagramas ASN.1/BER por consulta + `BoundedSemaphore` | SNMP opera sobre UDP sin estado; el timeout detecta nodos caídos. |
| `ClienteSMTP.py` | TCP bloqueante (`smtplib`) | Hilo trabajador consumiendo `queue.Queue` | Desacopla el envío de correo del hilo de monitoreo SNMP. |
| `ServidorDNS.py` / `ClienteDNS.py` | UDP + TCP bloqueante | Hilos con `BoundedSemaphore` y `Event` | Soporta consultas UDP rápidas y respaldo TCP ante truncamiento (`TC=1`). |

---

## 2. Flujo de atención de conexiones (Multiplexación y Demultiplexación)

```mermaid
flowchart LR
    S["Socket escucha\n(setblocking=False)"] -->|"select() lectura"| R{"¿Quién está listo?"}
    R -->|"Socket servidor"| ACC["accept() no bloqueante\nCrear buffers entrada/salida"]
    R -->|"Socket cliente"| RECV["recv(4096)\nAnexar a buffer entrada"]
    RECV -->|"bytes == 0 / error"| CLOSE["Cerrar socket y\nliberar buffers"]
    RECV -->|"Petición completa"| DEMUX["Demultiplexación\nenrutar(metodo, ruta)"]
    DEMUX -->|"Respuesta HTTP"| BUF_W["Encolar en buffer salida"]
    BUF_W -->|"select() escritura"| SEND["send() parcial/total\nKeep-alive o close"]
```

En **Modalidad B (`server_select.py`)**, el demultiplexador de eventos `select.select(lectura, escritura, [], 0.5)` observa simultáneamente el socket de escucha y todos los sockets de clientes activos. Cada conexión mantiene su propio `bytearray` de entrada y salida, evitando que una lectura incompleta o un cliente lento detenga a los demás.

---

## 3. Documento técnico de los cinco protocolos

### 3.1 HTTP/1.1 (`server.py` y `server_select.py`)
- **Transporte:** TCP.
- **Formato de solicitud:** `<MÉTODO> <RUTA> HTTP/1.1\r\n<Encabezados>\r\n\r\n<Cuerpo>`.
- **Métodos implementados:** `GET` (consulta de `/`, `/dispositivos`, `/estado`, `/incidentes`, `/estadisticas`, `/reportes`, archivos estáticos en `www/`) y `POST` (`/monitoreo` con `application/x-www-form-urlencoded` y `Content-Length`).
- **Encabezados y códigos:** Maneja `Host`, `Content-Type`, `Content-Length` y `Connection: keep-alive` / `close`. Devuelve `200 OK`, `202 Accepted`, `400 Bad Request`, `404 Not Found` y `500 Internal Server Error`.

### 3.2 FTP (`ServidorFTP.py` y `ClienteFTP.py`)
- **Transporte:** TCP en dos canales independientes: **canal de control** (comandos ASCII terminados en `\r\n`) y **canal de datos** en modo pasivo (`PASV`).
- **Comandos implementados:** `USER`, `PASS`, `TYPE I` (modo binario), `PWD`, `CWD`, `PASV` (el servidor abre un puerto efímero y responde `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`), `LIST`, `RETR` (descarga), `STOR` (carga atómica con archivo temporal) y `QUIT`.
- **Integridad:** `GestorPrincipal.subir_reporte_ftp()` calcula el hash SHA-256 del archivo local y solo registra el reporte en SQLite después de recibir el código `226` del servidor FTP.

### 3.3 SNMPv1 / SNMPv2c (`ClienteSNMP.py`)
- **Transporte:** UDP (puerto estándar 161, configurable para pruebas locales).
- **Estructura de mensajes:** Codificación **ASN.1 / BER** (Tag-Length-Value):
  - `SEQUENCE (0x30)` raíz: `INTEGER` versión (`0`=v1, `1`=v2c) + `OCTET STRING` comunidad + **PDU**.
  - **PDUs soportados:** `GetRequest-PDU (0xA0)`, `GetNextRequest-PDU (0xA1)` y `GetResponse-PDU (0xA2)` con `request-id`, `error-status`, `error-index` y `VarBindList`.
- **OIDs MIB-II consultados:**
  - `1.3.6.1.2.1.1.1.0` (`sysDescr`), `1.3.6.1.2.1.1.3.0` (`sysUpTime`), `1.3.6.1.2.1.1.5.0` (`sysName`).
  - `1.3.6.1.2.1.2.1.0` (`ifNumber`), `...2.2.1.2` (`ifDescr`), `...2.2.1.8` (`ifOperStatus`), `...2.2.1.10` (`ifInOctets`), `...2.2.1.16` (`ifOutOctets`).

### 3.4 SMTP (`ClienteSMTP.py`)
- **Transporte:** TCP (puertos 25, 587 o 63212 local).
- **Intercambio de comandos y respuestas:**
  1. Servidor envía `220 <dominio> ESMTP`.
  2. Cliente envía `EHLO <host>` -> Servidor responde `250`.
  3. (Opcional) `STARTTLS` / `AUTH LOGIN`.
  4. `MAIL FROM:<remitente>` -> `250 2.1.0 OK`.
  5. `RCPT TO:<destinatario>` -> `250 2.1.5 OK`.
  6. `DATA` -> `354`; envío de cabeceras MIME y cuerpo terminado en `\r\n.\r\n` -> `250 2.0.0 OK`.
  7. `QUIT` -> `221`.
- **Disparadores integrados:** Dispositivo sin respuesta (`caido`), recuperación (`recuperado`), condición anormal (`anomalia`) y generación de reporte (`reporte`).

### 3.5 DNS (`ProtocoloDNS.py`, `ServidorDNS.py`, `ClienteDNS.py`)
- **Transporte:** UDP (con respaldo TCP cuando el bit `TC=1` indica truncamiento).
- **Formato de mensaje (RFC 1035):** Cabecera fija de 12 bytes (`ID`, `Flags`, `QDCOUNT`, `ANCOUNT`, `NSCOUNT`, `ARCOUNT`) seguida de secciones `Question`, `Answer`, `Authority` y `Additional`, con compresión de nombres mediante punteros (`0xC0 | offset`).
- **Tipos de registros:** `A` (IPv4, 4 bytes), `AAAA` (IPv6, 16 bytes), `MX` (preferencia de 16 bits + intercambio), `NS` y `CNAME`.
- **Resolución y errores:** Consulta `zona_lab.json` y los dispositivos activos en `Registro`; devuelve `NXDOMAIN` (RCODE 3) para nombres inexistentes en zona y `REFUSED` (RCODE 5) fuera de zona autoritativa.

---

## 4. Mecanismos de concurrencia y sincronización

### Datos compartidos y secciones críticas
1. **Base de datos central (`registro_central.db` en `registro.py`):** Tablas `dispositivos`, `incidentes`, `reportes`, `solicitudes`, `consultas_dns`, `notificaciones`. Las transiciones de estado (`registrar_resultado_monitoreo`) y asignación de tareas (`tomar_siguiente_solicitud`) son secciones críticas.
2. **Cola de notificaciones (`gestor.cola_notificaciones`):** Compartida entre productores (`TrabajadorSNMP`, `GestorPrincipal`) y el consumidor (`TrabajadorSMTP`).
3. **Canales de transferencia FTP y consultas SNMP concurrentes:** Recursos de red finitos.
4. **Ciclo de vida de hilos y servidores (`gestor.cierre`):** Señal de apagado ordenado.
5. **Diccionario de conexiones (`self._conexiones` en `server_select.py`) y caché `_estadisticas_snmp`:** Estructuras en memoria compartidas o indexadas por descriptor.

### Justificación de primitivas implementadas (mínimo 3 requeridas; 4 implementadas)

| Primitiva | Ubicación | Problema que resuelve | Consecuencia si se elimina |
| :--- | :--- | :--- | :--- |
| `threading.RLock` (`self._lock`) | `registro.py` | Serializa lecturas/escrituras sobre la conexión SQLite compartida y garantiza atomicidad al reclamar solicitudes (`tomar_siguiente_solicitud`). | Condiciones de carrera, `sqlite3.ProgrammingError` por uso simultáneo de cursores, pérdida de incidentes o doble ejecución de una misma solicitud SNMP. |
| `threading.BoundedSemaphore` | `gestor_principal.py` (`semaforo_ftp`), `ClienteSNMP.py` (`semaforo_snmp`), `ServidorDNS.py` | Limita el número máximo de transferencias FTP (3) y sondeos SNMP (4) simultáneos para evitar saturación de sockets y descriptores. | Agotamiento de puertos/descriptores ante ráfagas de incidentes o peticiones simultáneas. |
| `queue.Queue` | `gestor_principal.py` (`cola_notificaciones`) | Desacopla de forma segura (thread-safe con bloqueo/espera interna) la generación de eventos SNMP/FTP del envío SMTP. | Pérdida de notificaciones por condiciones de carrera en listas no sincronizadas o bloqueo del hilo de monitoreo esperando al servidor SMTP. |
| `threading.Event` | `gestor_principal.py` (`cierre`), `server.py`, `server_select.py`, `ClienteSNMP.py` | Coordina el apagado ordenado de todos los bucles (`accept()`, `select()`, sondeo SNMP, consumidor SMTP) sin `sleep()` rígidos. | Hilos huérfanos bloqueados indefinidamente al cerrar el servidor con `Ctrl+C` y corrupción potencial de operaciones en curso. |

### Manejo de errores y desconexiones
- **HTTP:** Captura `socket.timeout`, `ConnectionResetError`, `BrokenPipeError` y lecturas vacías (`recv() == b""`). En `server_select.py`, un cliente que se desconecta abruptamente a mitad de una petición libera inmediatamente sus buffers sin afectar a los demás sockets en `select()`.
- **SNMP:** Los timeouts UDP se capturan como `SNMPTimeoutError`, marcando el dispositivo como `sin respuesta`, abriendo incidente y disparando alerta SMTP + reporte FTP sin detener el trabajador.
- **FTP / SMTP:** Errores de conexión o autenticación se capturan y registran con estado `fallido` en `Registro` sin abortar el proceso principal.
