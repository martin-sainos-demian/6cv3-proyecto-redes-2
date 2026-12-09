sudo fuser -k 5300/tcp 2121/tcp 2525/tcp

python3 ServidorDNS.py --puerto 5300 &
python3 ServidorFTP.py --puerto 2121 &
python3 ServidorSMTP.py --puerto 2525 &
./run_ser.sh