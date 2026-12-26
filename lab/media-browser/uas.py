"""Fixed synthetic PCMU SIP endpoint; no registration, routing or credentials."""
import json
import math
import re
import select
import socket
import struct
import time

HOST = "172.30.97.11"
KSIP = ("172.30.97.10", 5060)
REPORT = ("172.30.97.20", 19002)
RELAY = "172.30.97.12"


def headers(message, name):
    return re.findall(rf"(?im)^{re.escape(name)}:\s*([^\r\n]+)", message)


def one(message, name):
    values = headers(message, name)
    if len(values) != 1:
        raise ValueError("ambiguous SIP header")
    return values[0].strip()


def reply(request, status, extra=""):
    result = f"SIP/2.0 {status} OK\r\n"
    for name in ("Via", "From", "To", "Call-ID", "CSeq", "Record-Route"):
        values = headers(request, name)
        if name != "Record-Route" and not values:
            raise ValueError("missing SIP header")
        for value in values:
            if name == "To" and ";tag=" not in value:
                value += ";tag=synthetic-uas"
            result += f"{name}: {value}\r\n"
    return result + extra


def decode_pcmu(value):
    sample = (~value) & 0xff
    magnitude = (((sample & 15) << 3) + 0x84) << ((sample & 0x70) >> 4)
    return 0x84 - magnitude if sample & 0x80 else magnitude - 0x84


def payload(packet):
    if len(packet) < 12 or packet[0] >> 6 != 2 or packet[1] & 0x7f != 0:
        return None
    offset = 12 + (packet[0] & 15) * 4
    if packet[0] & 0x10:
        if len(packet) < offset + 4:
            return None
        extension_words = struct.unpack_from("!H", packet, offset + 2)[0]
        offset += 4 + 4 * extension_words
    if offset >= len(packet) or len(packet) - offset > 2048:
        return None
    return packet[offset:]


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as report:
        sip.bind((HOST, 5060))
        rtp.bind((HOST, 12000))
        call_id = None
        offered = None
        ack = False
        received = 0
        energy = 0.0
        sequence = 0
        deadline = time.monotonic() + 90
        next_ready = 0.0
        print("READY fixed synthetic PCMU endpoint", flush=True)
        while time.monotonic() < deadline:
            if time.monotonic() >= next_ready and call_id is None:
                report.sendto(b'{"ready":true}', REPORT)
                next_ready = time.monotonic() + .3
            ready, _, _ = select.select([sip, rtp], [], [], .2)
            if sip in ready:
                data, peer = sip.recvfrom(16385)
                if peer != KSIP or len(data) > 16384:
                    continue
                try:
                    message = data.decode("ascii")
                    start = message.split("\r\n", 1)[0]
                    current = one(message, "Call-ID")
                    cseq = one(message, "CSeq").split()
                    if len(cseq) != 2 or not cseq[0].isdigit():
                        continue
                    if start == "INVITE sip:100@asterisk-a.invalid SIP/2.0" and call_id is None:
                        body = message.split("\r\n\r\n", 1)[1]
                        address = re.search(r"(?m)^c=IN IP4 ([^\r\n ]+)", body)
                        media = re.search(r"(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)", body)
                        if not address or not media or address.group(1) != RELAY or not 30000 <= int(media.group(1)) <= 30100:
                            continue
                        call_id = current
                        offered = (RELAY, int(media.group(1)))
                        answer = (f"v=0\r\no=uas 1 1 IN IP4 {HOST}\r\ns=KSIP browser lab\r\n"
                                  f"c=IN IP4 {HOST}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\n"
                                  "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
                        extra = f"Contact: <sip:100@{HOST}:5060>\r\nContent-Type: application/sdp\r\nContent-Length: {len(answer)}\r\n\r\n{answer}"
                        sip.sendto(reply(message, 200, extra).encode(), peer)
                    elif current == call_id and start.startswith("ACK ") and cseq[1] == "ACK":
                        ack = True
                    elif current == call_id and start.startswith("BYE ") and cseq[1] == "BYE":
                        sip.sendto((reply(message, 200) + "Content-Length: 0\r\n\r\n").encode(), peer)
                        report.sendto(json.dumps({"ended": True, "received": received, "decoded_rms": energy, "ack": ack}).encode(), REPORT)
                except (ValueError, UnicodeError, IndexError):
                    continue
            if rtp in ready:
                data, peer = rtp.recvfrom(4096)
                if not ack or offered is None or peer[0] != RELAY or not 30000 <= peer[1] <= 30100:
                    continue
                content = payload(data)
                if not content:
                    continue
                samples = [decode_pcmu(value) for value in content]
                energy = max(energy, math.sqrt(sum(value * value for value in samples) / len(samples)))
                received += 1
                packet = struct.pack("!BBHII", 0x80, 0, sequence & 0xffff, sequence * 160, 0xabcde123) + content
                sequence += 1
                rtp.sendto(packet, peer)
                if received == 1 or received % 10 == 0:
                    report.sendto(json.dumps({"received": received, "decoded_rms": energy, "ack": ack}).encode(), REPORT)
        raise SystemExit("synthetic endpoint deadline")


if __name__ == "__main__":
    main()