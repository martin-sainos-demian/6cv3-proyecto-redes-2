python3 - << PY
from ClienteSMTP import ClienteSMTP
import smtplib

cliente = ClienteSMTP(
    host="${1:-0.0.0.0}",
    puerto=${2:-2527}
)

dispositivo = {
    "nombre": "router1.lab",
    "ip": "192.168.0.103",
    "tipo": "router",
    "estado": "sin respuesta"
}

# Construccion del mensaje
mensaje = cliente.construir_mensaje(
    destinatario="admin@laboratorio.local",
    evento="caido",
    dispositivo=dispositivo,
    detalle_extra="Prueba manual de notificación SMTP."
)

# Codificacion explicita en UTF-8 y Base64
mensaje.set_content(
    mensaje.get_content(),
    charset="utf-8",
    cte="base64"
)

# Envio del mensaje mediante SMTP
with smtplib.SMTP(cliente.host, cliente.puerto) as smtp:
    smtp.set_debuglevel(1)
    smtp.ehlo()
    smtp.send_message(mensaje)

print("\nCorreo enviado correctamente")
print("Asunto:", mensaje["Subject"])
PY
