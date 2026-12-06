#!/usr/bin/env python3
"""Pruebas de la interfaz que usarán HTTP, DNS, FTP, SNMP y SMTP.
Ejecutar: python3 pruebas_registro.py
"""

import os
import tempfile
import threading
import unittest
from pathlib import Path
from registro import Registro


class PruebasRegistro(unittest.TestCase):
    def setUp(self):
        self.registro = Registro(":memory:")
        self.dispositivo = self.registro.registrar_dispositivo("Router uno", "192.168.1.1", "router")

    def tearDown(self):
        self.registro.cerrar()

    def test_contrato_http(self):
        self.assertEqual(len(self.registro.listar_dispositivos()), 1)
        self.assertEqual(self.registro.listar_incidentes(), [])
        self.assertEqual(self.registro.listar_reportes(), [])
        self.assertIsNone(self.registro.anotar_solicitud(999))
        solicitud = self.registro.anotar_solicitud(self.dispositivo["id"])
        self.assertEqual(solicitud["estado"], "pendiente")
        self.assertIsNotNone(self.registro.obtener_dispositivo(solicitud["id_dispositivo"]))
        # Los valores expuestos son copias, no referencias internas.
        copia = self.registro.listar_dispositivos()[0]
        copia["nombre"] = "MODIFICADO"
        self.assertEqual(self.registro.listar_dispositivos()[0]["nombre"], "Router uno")

    def test_casos_duplicados(self):
        with self.assertRaises(ValueError):
            self.registro.registrar_dispositivo("router UNO", "192.168.1.2", "router")
        with self.assertRaises(ValueError):
            self.registro.registrar_dispositivo("Otro", "192.168.1.1", "router")
        with self.assertRaises(ValueError):
            self.registro.registrar_dispositivo("IP errónea", "IP inválida", "router")
        self.assertEqual(len(self.registro.listar_dispositivos()), 1)

    def test_transiciones_e_incidentes(self):
        idd = self.dispositivo["id"]
        primero = self.registro.registrar_resultado_monitoreo(idd, False)
        self.assertEqual(primero["evento"], "caido")
        self.assertTrue(primero["incidente"]["abierto"])
        self.assertEqual(self.registro.registrar_resultado_monitoreo(idd, False)["evento"], None)
        self.assertEqual(len(self.registro.listar_incidentes()), 1)
        self.assertEqual(self.registro.obtener_dispositivo(idd)["estado"], "sin respuesta")
        recuperado = self.registro.registrar_resultado_monitoreo(idd, True)
        self.assertEqual(recuperado["evento"], "recuperado")
        self.assertFalse(self.registro.listar_incidentes()[0]["abierto"])
        self.assertEqual(self.registro.obtener_dispositivo(idd)["estado"], "activo")

    def test_solicitudes_atendidas_una_vez(self):
        self.registro.anotar_solicitud(self.dispositivo["id"])
        item = self.registro.tomar_siguiente_solicitud()
        self.assertEqual(item["estado"], "en proceso")
        self.assertIsNone(self.registro.tomar_siguiente_solicitud())
        self.assertTrue(self.registro.finalizar_solicitud(item["id"], True))
        self.assertEqual(self.registro.listar_solicitudes()[0]["estado"], "completada")

    def test_reportes_dns_smtp(self):
        incidente = self.registro.registrar_incidente(self.dispositivo["id"], "temperatura", "Alerta")
        self.registro.registrar_reporte("reporte1.txt", bytes_transferidos=32,
                                       sha256="a" * 64, id_incidente=incidente["id"])
        self.assertEqual(self.registro.listar_reportes(), ["reporte1.txt"])
        self.registro.registrar_consulta_dns("router.lab", "A", ["192.168.1.1"])
        self.assertEqual(self.registro.listar_consultas_dns()[0]["resultado"], ["192.168.1.1"])
        self.registro.registrar_notificacion(incidente["id"], "laboratorio@example.invalid", "enviado")
        self.assertEqual(len(self.registro.listar_notificaciones()), 1)

    def test_concurrencia(self):
        errores = []
        barrera = threading.Barrier(20)

        def trabajo(n):
            try:
                barrera.wait(timeout=5)
                self.registro.registrar_dispositivo(f"nodo-{n}", f"10.0.0.{n+1}", "equipo")
            except Exception as error:
                errores.append(error)

        hilos = [threading.Thread(target=trabajo, args=(n,)) for n in range(20)]
        for hilo in hilos:
            hilo.start()
        for hilo in hilos:
            hilo.join(timeout=10)
        self.assertFalse(errores, repr(errores))
        ids = [x["id"] for x in self.registro.listar_dispositivos()]
        self.assertEqual(len(ids), 21)
        self.assertEqual(len(set(ids)), 21)

    def test_persistencia(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = str(Path(carpeta) / "central.db")
            a = Registro(ruta)
            a.registrar_dispositivo("Switch", "10.0.0.10", "switch")
            a.cerrar()
            b = Registro(ruta)
            self.assertEqual(b.listar_dispositivos()[0]["nombre"], "Switch")
            b.cerrar()


if __name__ == "__main__":
    unittest.main(verbosity=2)
