#similar cu ce e in fisierul din curs cu acelasi nume
from flask import Flask
from threading import Thread
import subprocess

app = Flask(__name__)

def runDNS():
    subprocess.run(["python3", "DNSserver.py"])

if __name__ == '__main__':
    Thread(target=runDNS, daemon=True).start()
    app.run(host='0.0.0.0', port=8001)
