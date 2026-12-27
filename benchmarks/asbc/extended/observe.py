import re
import socket
import struct

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
print("READY", flush=True)
while True:
    packet = sock.recv(65535)
    if len(packet) < 42 or packet[12:14] != b"\x08\x00":
        continue
    ip = packet[14:]
    ihl = (ip[0] & 15) * 4
    if ihl < 20 or len(ip) < ihl + 8 or ip[9] != 17:
        continue
    if socket.inet_ntoa(ip[12:16]) != "172.30.197.10" or socket.inet_ntoa(ip[16:20]) != "172.30.197.11":
        continue
    udp = ip[ihl:]
    if struct.unpack("!H", udp[2:4])[0] != 5060:
        continue
    msg = udp[8:].decode("ascii", "replace")
    first = msg.split("\r\n", 1)[0]
    call = re.search(r"(?im)^call-id:\s*([^\r\n]+)", msg)
    branch = re.search(r"(?im)^via:.*?;branch=([^;\s]+)", msg)
    if call:
        print(f"REQUEST {call.group(1)} {first} BRANCH {branch.group(1) if branch else '-'}", flush=True)
