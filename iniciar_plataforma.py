#!/usr/bin/env python3
"""Arranque unificado de la plataforma distribuida (HTTP + DNS + SNMP + SMTP + FTP).

Comparte una única instancia de Registro y GestorPrincipal entre todos los
módulos en el mismo proceso y permite elegir entre Modalidad A (sockets
bloqueantes con hilos) y Modalidad B (sockets no bloqueantes con select()).
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys

from registro import Registro
from gestor_principal import GestorPrincipal
from ServidorDNS import ServidorDNS
from ClienteSNMP import AgenteSNMPLocal, ClienteSNMP, TrabajadorSNMP
from ClienteSMTP import ClienteSMTP, ServidorSMTPLocal, TrabajadorSMTP
import server as http
from server_select import ServidorHTTPSelect


def main():
    parser = argparse.ArgumentParser(
        description="Plataforma unificada HTTP + DNS + SNMP + SMTP + FTP"
    )
    parser.add_argument("--db", default=str(Path(__file__).with_name("registro_central.db")))
    parser.add_argument("--modalidad", choices=("A", "B"), default="A",
                        help="A: sockets bloqueantes + hilos; B: no bloqueantes + select()")
    parser.add_argument("--host-http", default="0.0.0.0")
    parser.add_argument("--puerto-http", type=int, default=8080)
    parser.add_argument("--host-dns", default="0.0.0.0")
    parser.add_argument("--puerto-dns", type=int, default=5300)
    parser.add_argument("--sin-dns", action="store_true")

    # SNMP
    parser.add_argument("--snmp-puerto", type=int, default=int(os.getenv("SNMP_PORT", "161")))
    parser.add_argument("--snmp-comunidad", default=os.getenv("SNMP_COMMUNITY", "public"))
    parser.add_argument("--snmp-intervalo", type=float, default=15.0)
    parser.add_argument("--sin-snmp", action="store_true")

    # SMTP
    parser.add_argument("--smtp-host", default=os.getenv("SMTP_HOST", "0.0.0.0"))
    parser.add_argument("--smtp-puerto", type=int, default=int(os.getenv("SMTP_PORT", "25")))
    parser.add_argument("--smtp-destino", default=os.getenv("SMTP_TO", "admin@laboratorio.local"))
    parser.add_argument("--sin-smtp", action="store_true")

    # FTP
    parser.add_argument("--ftp-host", default="0.0.0.0")
    parser.add_argument("--ftp-puerto", type=int, default=2121)
    parser.add_argument("--ftp-usuario", default=os.getenv("FTP_USER", "alumno"))

    # Servicios locales de laboratorio para pruebas integradas
    parser.add_argument("--con-ftp", action="store_true",
                        help="Inicia también ServidorFTP.py en segundo plano")
    parser.add_argument("--servicios-locales", action="store_true",
                        help="Inicia ServidorFTP.py, AgenteSNMPLocal y ServidorSMTPLocal en segundo plano")

    parser.add_argument("--dispositivo", action="append", nargs=3,
                        metavar=("NOMBRE", "IP", "TIPO"), default=[],
                        help="Alta inicial (repetible)")
    parser.add_argument("--subir-reporte", action="append", default=[],
                        metavar="RUTA", help="Subir un archivo real via FTP al arrancar")
    args = parser.parse_args()

    registro = Registro(args.db)
    gestor = GestorPrincipal(registro)

    ftp_password = os.getenv("FTP_PASSWORD")
    if ftp_password:
        gestor.configurar_ftp(args.ftp_host, args.ftp_puerto, args.ftp_usuario, ftp_password)

    dns = None
    proceso_ftp = None
    agente_snmp_local = None
    servidor_smtp_local = None
    trabajador_snmp = None
    trabajador_smtp = None

    try:
        for nombre, ip, tipo in args.dispositivo:
            try:
                creado = registro.registrar_dispositivo(nombre, ip, tipo)
                creado = registro.actualizar_dispositivo(nombre, ip, tipo)
                print("Registrado:", creado, flush=True)
            except ValueError as exc:
                print("Aviso de alta:", exc, flush=True)

        if args.subir_reporte:
            if not ftp_password:
                raise SystemExit("Configure FTP_PASSWORD antes de usar --subir-reporte")
            for archivo in args.subir_reporte:
                resultado = gestor.subir_reporte_ftp(
                    archivo, args.ftp_host, args.ftp_puerto, args.ftp_usuario, ftp_password
                )
                print("Reporte FTP registrado:", resultado["nombre"], flush=True)

        if args.con_ftp:
            ruta_ftp = Path(__file__).with_name("ServidorFTP.py")

            if ruta_ftp.is_file():
                proceso_ftp = subprocess.Popen([
                    sys.executable,
                    str(ruta_ftp),
                    "--puerto", str(args.ftp_puerto)
                ])

                print(
                    f"ServidorFTP.py iniciado en puerto {args.ftp_puerto} "
                    f"(PID {proceso_ftp.pid})",
                    flush=True
                )

        if args.servicios_locales:
            puerto_snmp_uso = 1161 if args.snmp_puerto == 161 else args.snmp_puerto
            agente_snmp_local = AgenteSNMPLocal(
                host="0.0.0.0", puerto=puerto_snmp_uso, comunidad=args.snmp_comunidad
            )
            args.snmp_puerto = agente_snmp_local.iniciar()
            servidor_smtp_local = ServidorSMTPLocal(host="0.0.0.0", puerto=args.smtp_puerto)
            args.smtp_puerto = servidor_smtp_local.iniciar()
            print(f"Servicios locales: AgenteSNMP :{args.snmp_puerto}, ServidorSMTP :{args.smtp_puerto}",
                  flush=True)

        http.registro = registro
        http.gestor = gestor
        http.HOST = args.host_http
        http.PORT = args.puerto_http

        if not args.sin_dns:
            dns = ServidorDNS(host=args.host_dns, puerto=args.puerto_dns, registro=registro)
            dns.iniciar()
            print(f"DNS conectado al registro: {args.host_dns}:{args.puerto_dns}", flush=True)

        if not args.sin_snmp:
            cliente_snmp = ClienteSNMP(comunidad=args.snmp_comunidad, puerto=args.snmp_puerto)
            trabajador_snmp = TrabajadorSNMP(
                gestor, cliente_snmp=cliente_snmp, puerto_snmp=args.snmp_puerto,
                intervalo_sondeo=args.snmp_intervalo
            )
            trabajador_snmp.iniciar()
            print(f"Trabajador SNMP activo (puerto destino {args.snmp_puerto})", flush=True)

        if not args.sin_smtp:
            cliente_smtp = ClienteSMTP(host=args.smtp_host, puerto=args.smtp_puerto)
            trabajador_smtp = TrabajadorSMTP(
                gestor, cliente_smtp=cliente_smtp, destinatario=args.smtp_destino
            )
            trabajador_smtp.iniciar()
            print(f"Trabajador SMTP activo -> {args.smtp_host}:{args.smtp_puerto}", flush=True)

        print("Base de datos central:", args.db, flush=True)
        print(f"Iniciando HTTP en Modalidad {args.modalidad} ({args.host_http}:{args.puerto_http})",
              flush=True)

        if args.modalidad == "A":
            http.main()
        else:
            servidor_b = ServidorHTTPSelect(
                host=args.host_http, puerto=args.puerto_http, cierre=gestor.cierre
            )
            servidor_b.iniciar_socket()
            servidor_b.ejecutar()
    except KeyboardInterrupt:
        print("\nDeteniendo plataforma...", flush=True)
    finally:
        gestor.detener()
        if trabajador_snmp is not None:
            trabajador_snmp.detener()
        if trabajador_smtp is not None:
            trabajador_smtp.detener()
        if dns is not None:
            dns.cerrar()
        if agente_snmp_local is not None:
            agente_snmp_local.cerrar()
        if servidor_smtp_local is not None:
            servidor_smtp_local.cerrar()
        if proceso_ftp is not None and proceso_ftp.poll() is None:
            proceso_ftp.terminate()
            try:
                proceso_ftp.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proceso_ftp.kill()
        registro.cerrar()


if __name__ == "__main__":
    main()
