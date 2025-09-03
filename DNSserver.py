import socket
from scapy.all import DNS, DNSRR, IP, UDP, sr1

# Domenii blocate
def load_blocklist(filepath):
    blocklist = []
    with open(filepath, "r") as f:
        for line in f:
            domain = line.strip().lower().strip(".")  # strip whitespace and trailing dot
            if domain:
                blocklist.append(domain.encode() + b'.')  # DNS qname ends in dot
    return blocklist


BLOCKLIST = load_blocklist("blocklist.txt")  #mai multe domenii pot fi adaugate aici pentru prezentare

#raspuns blocat
BLOCK_IP = '0.0.0.0'
#DNS real pentru forward
REAL_DNS = '8.8.8.8'

# Socket DNS UDP
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("0.0.0.0", 53))

print("AdBlock DNS server activ pe portul 53...\n")

try:
    while True:
        request, adresa_sursa = server.recvfrom(65535)
        packet = DNS(request)

        if packet.opcode == 0 and packet.qr == 0:  # standard query
            domain = packet.qd.qname
            print(f"[QUERY] {domain.decode()} de la {adresa_sursa[0]}")

            if domain in BLOCKLIST:
                # construisete raspuns cu 0.0.0.0
                # parte luata din curs
                dns_answer = DNSRR(rrname=domain, ttl=60, type='A', rclass='IN', rdata=BLOCK_IP)
                response = DNS(
                    id=packet.id,
                    qr=1,
                    aa=1,
                    qd=packet.qd,
                    an=dns_answer
                )
                print(f"[BLOCKED] {domain.decode()} => {BLOCK_IP}")
            else:
                # Forward catre DNS real
                ip_layer = IP(dst=REAL_DNS)
                udp_layer = UDP(sport=33333, dport=53)
                forward_packet = ip_layer / udp_layer / packet
                reply = sr1(forward_packet, verbose=0, timeout=2)

                if reply and reply.haslayer(DNS):
                    response = reply[DNS]
                    answers = []
                    if response.an:
                        for i in range(response.ancount):
                            ans = response.an[i]
                            if hasattr(ans, "rdata"):  #daca nu am rdata nu functioneaza
                                answers.append(ans.rdata)

                    print(f"[FORWARDED] {domain.decode()} => {answers if answers else 'No Answer'}")
                else:
                    print(f"[TIMEOUT] Nu am primit raspuns de la DNS real pentru {domain.decode()}")
                    continue  # nu raspundem nimic daca DNS real nu raspunde

            server.sendto(bytes(response), adresa_sursa)
            print("[REPLY SENT]\n")
except KeyboardInterrupt:
    print("\nServer oprit manual.")
finally:
    server.close()
    print("\nServer inchis.")
