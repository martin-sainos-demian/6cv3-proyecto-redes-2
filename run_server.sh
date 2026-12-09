#sudo fuser -k 5300/tcp 2121/tcp 2525/tcp

export FTP_PASSWORD='12345'
python3 iniciar_plataforma.py --host-http 0.0.0.0 --puerto-http 8080 \
  --host-dns 0.0.0.0 --puerto-dns 5300 \
  --dispositivo router1 127.0.0.1 router \
  --dispositivo router2 192.168.0.124 router \
  --dispositivo switch1 192.168.0.2 switch \
  --ftp-host 0.0.0.0 --ftp-puerto 2121 \
  --ftp-usuario alumno --subir-reporte reporte_ftp.txt \
  --ftp-usuario alumno --subir-reporte server.py \
  --snmp-comunidad lab --snmp-puerto 2525 \
  --smtp-host 0.0.0.0 --smtp-puerto 2526 \
  --servicios-locales