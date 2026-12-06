#!/usr/bin/env python3
"""Ejecuta HTTP y DNS en UN proceso y comparte la misma instancia Registro.

Archivo de arranque temporal: se ampliará cuando lleguen SNMP y SMTP.
Debe situarse junto a server.py, datos_ejemplo.py, ServidorDNS.py,
ProtocoloDNS.py, ClienteFTP.py, registro.py y gestor_principal.py.
"""

import argparse
import os
from pathlib import Path

from registro import Registro
from gestor_principal import GestorPrincipal
from ServidorDNS import ServidorDNS
import server as http


def main():
    parser = argparse.ArgumentParser(description="Plataforma unificada HTTP + DNS + registro")
    parser.add_argument("--db", default=str(Path(__file__).with_name("registro_central.db")))
    parser.add_argument("--host-http", default="127.0.0.1")
    parser.add_argument("--puerto-http", type=int, default=8080)
    parser.add_argument("--host-dns", default="127.0.0.1")
    parser.add_argument("--puerto-dns", type=int, default=5353)
    parser.add_argument("--sin-dns", action="store_true")
    parser.add_argument("--dispositivo", action="append", nargs=3,
                        metavar=("NOMBRE", "IP", "TIPO"), default=[],
                        help="Alta inicial (repetible)")
    parser.add_argument("--subir-reporte", action="append", default=[],
                        metavar="RUTA", help="Subir un archivo real vía FTP al arrancar")
    parser.add_argument("--ftp-host", default="127.0.0.1")
    parser.add_argument("--ftp-puerto", type=int, default=2121)
    parser.add_argument("--ftp-usuario", default=os.getenv("FTP_USER", "alumno"))
    args = parser.parse_args()

    registro = Registro(args.db)
    gestor = GestorPrincipal(registro)  # Compartir con SNMP/SMTP cuando se integren.
    dns = None
    try:
        for nombre, ip, tipo in args.dispositivo:
            try:
                creado = registro.registrar_dispositivo(nombre, ip, tipo)
                print("Registrado:", creado, flush=True)
            except ValueError as exc:
                print("Aviso de alta:", exc, flush=True)

        if args.subir_reporte:
            password = os.getenv("FTP_PASSWORD")
            if not password:
                raise SystemExit("Configure FTP_PASSWORD antes de usar --subir-reporte")
            for archivo in args.subir_reporte:
                resultado = gestor.subir_reporte_ftp(
                    archivo, args.ftp_host, args.ftp_puerto, args.ftp_usuario, password)
                print("Reporte FTP registrado:", resultado["nombre"], flush=True)

        # No se crea otro Registro. El módulo HTTP conserva sus handlers.
        http.registro = registro
        http.HOST = args.host_http
        http.PORT = args.puerto_http

        if not args.sin_dns:
            # DNS puede leer los mismos dispositivos que muestra HTTP.
            dns = ServidorDNS(host=args.host_dns, puerto=args.puerto_dns,
                              registro=registro)
            dns.iniciar()
            print(f"DNS conectado al registro: {args.host_dns}:{dns.puerto}", flush=True)
        print("Base de datos central:", args.db, flush=True)
        print("FTP: el servidor FTP funciona en su equipo; el gestor lo usará bajo demanda", flush=True)
        print("SNMP y SMTP: puntos de integración preparados, módulos pendientes", flush=True)
        http.main()  # HTTP tiene su propio bucle accept(); Ctrl+C detiene el programa.
    finally:
        gestor.detener()
        if dns is not None:
            dns.cerrar()
        registro.cerrar()


if __name__ == "__main__":
    main()
