sudo fuser -k 5300/tcp 2121/tcp 2525/tcp

python3 ServidorFTP.py --puerto 2121 &
./run_server.sh