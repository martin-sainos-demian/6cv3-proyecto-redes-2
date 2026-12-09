from ClienteSMTP import ServidorSMTPLocal
from email import message_from_string, policy
import time

PORT = 2526

servidor = ServidorSMTPLocal(
    host="0.0.0.0",
    puerto=PORT
)

servidor.iniciar()
print("Servidor SMTP escuchando en el puerto", PORT)

contador = 0

try:
    while True:
        while contador < len(servidor.mensajes_recibidos):
            correo = servidor.mensajes_recibidos[contador]
            contador += 1

            mensaje = message_from_string(
                correo["data"], policy=policy.default
            )

            print("\n================================")
            print("CORREO RECIBIDO:", contador)
            print("Remitente:", correo["mail_from"])
            print("Destinatarios:", correo["rcpt_to"])
            print("Asunto:", mensaje["Subject"])
            print(mensaje.get_payload(decode=True).decode(
                mensaje.get_content_charset() or "utf-8"
            ))
            print("================================")

        time.sleep(0.5)

except KeyboardInterrupt:
    servidor.cerrar()