export FTP_PASSWORD='12345'
python3 iniciar_plataforma.py --host-http 0.0.0.0 --puerto-http 8080 \
  --host-dns 0.0.0.0 --puerto-dns 5300 \
  --dispositivo router1 192.168.1.1 router \
  --dispositivo switch1 192.168.1.2 switch \
  --ftp-host 0.0.0.0 --ftp-puerto 2121 \
  --ftp-usuario alumno --subir-reporte reporte_ftp.txt \
  --ftp-usuario alumno --subir-reporte server.py
  --snmp_comunidad lab --snmp_puerto 2525