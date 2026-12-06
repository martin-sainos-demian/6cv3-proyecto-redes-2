# Plataforma Distribuida de Monitoreo y Administración de Infraestructura de Red

Implementación completa del proyecto final de Redes de Computadoras II (`PROYECTO FINAL.pdf`). Integra en una arquitectura centralizada los protocolos **HTTP**, **FTP**, **SNMP**, **SMTP** y **DNS** usando Python 3 estándar (sin dependencias externas vía `pip`).

## Estructura del proyecto

- `registro.py`: Repositorio central persistente en SQLite (modo WAL) protegido con `threading.RLock`.
- `gestor_principal.py`: Coordinador central entre Registro, FTP, SNMP, SMTP y DNS.
- `iniciar_plataforma.py`: Punto de arranque unificado de toda la plataforma (Modalidad A o B).
- `server.py`: **Módulo 1 (Modalidad A)** — Servidor HTTP/1.1 con sockets bloqueantes, hilos por cliente y `keep-alive`.
- `server_select.py`: **Módulo 1 (Modalidad B)** — Servidor HTTP/1.1 con sockets no bloqueantes y multiplexación `select()`.
- `ServidorFTP.py` / `ClienteFTP.py`: **Módulo 2** — Servidor y cliente FTP sobre sockets TCP con modo pasivo (`PASV`).
- `ClienteSNMP.py`: **Módulo 3** — Cliente SNMPv1/v2c por UDP (codificación ASN.1/BER), `AgenteSNMPLocal` y `TrabajadorSNMP`.
- `ClienteSMTP.py`: **Módulo 4** — Cliente SMTP (`smtplib`), `TrabajadorSMTP` conectado a `cola_notificaciones` y `ServidorSMTPLocal`.
- `ProtocoloDNS.py` / `ServidorDNS.py` / `ClienteDNS.py`: **Módulo 5** — Servidor y cliente DNS (UDP/TCP) para registros `A`, `AAAA`, `MX`, `NS`, `CNAME`.
- `pruebas_escenarios.py`: Suite automatizada de los 10 escenarios de prueba obligatorios.
- `DOCUMENTACION_TECNICA.md`: Diagramas de arquitectura, flujo de multiplexación, especificación de los 5 protocolos y análisis de sincronización.

## Requisitos

- Python 3.8 o superior (probado en Python 3.11 en Ubuntu/Linux).
- No requiere instalación de paquetes externos (`pip`).

## Instalación y ejecución

1. Clonar o copiar los archivos en la raíz del proyecto junto a `server.py`, `ServidorDNS.py`, `ClienteDNS.py`, `ProtocoloDNS.py`, `ServidorFTP.py` y `ClienteFTP.py`.

2. **(Opcional) Iniciar el servidor FTP en una terminal:**
   ```bash
   python3 ServidorFTP.py
   ```

3. **Iniciar la plataforma unificada en modo demostración local** (incluye agente SNMP y servidor SMTP locales para pruebas inmediatas):
   ```bash
   export FTP_PASSWORD="tu_password_ftp"
   python3 iniciar_plataforma.py --modalidad A --servicios-locales \
     --dispositivo Router-1 0.0.0.0 router
   ```

4. **Iniciar la plataforma en Modalidad B (`select()` no bloqueante) apuntando a servicios reales de laboratorio:**
   ```bash
   export FTP_PASSWORD="tu_password_ftp"
   export SMTP_HOST="192.168.1.20"
   export SMTP_PORT="25"
   export SMTP_TO="admin@laboratorio.local"
   python3 iniciar_plataforma.py --modalidad B \
     --host-http 0.0.0.0 --puerto-http 8080 \
     --snmp-puerto 161 --snmp-comunidad public
   ```

5. Abrir la interfaz web en el navegador: `http://0.0.0.0:8080/`

## Ejecución de pruebas

- **Pruebas unitarias del registro central:**
  ```bash
  python3 pruebas_registro.py
  ```
- **Suite completa de los 10 escenarios obligatorios (genera `evidencias_escenarios.txt`):**
  ```bash
  python3 pruebas_escenarios.py
  ```
