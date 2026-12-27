"""Synthetic retransmit with sentinels, sent only after the raw PBX exporter is off."""
import socket

body = b"v=0\r\na=ice-pwd:PRIVATEPROBEice\r\na=crypto:1 inline:PRIVATEPROBEkey\r\n"
packet = (
    b"OPTIONS sip:health@localhost SIP/2.0\r\n"
    b"Via: SIP/2.0/UDP 172.29.198.20:5061;branch=z9hG4bKprivacy;rport\r\n"
    b"From: <sip:caller@localhost>;tag=sentinel\r\nTo: <sip:health@localhost>\r\n"
    b"Call-ID: privacy-1@lab.invalid\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 10\r\n"
    b"Contact: <sip:caller@localhost;pn-prid=PRIVATEPROBEuri>\r\n"
    b"Proxy-Authorization: Digest username=\"PRIVATEPROBEauth\",response=\"PRIVATEPROBEpassword\"\r\n"
    b"X-Lab-Secret: PRIVATEPROBEcustom\r\nX-Lab-Secret: PRIVATEPROBEagain\r\n"
    b"Content-Type: application/sdp\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
)
with socket.socket(type=socket.SOCK_DGRAM) as client:
    client.bind(("172.29.198.20", 5061))
    client.settimeout(3)
    for _ in range(2):
        client.sendto(packet, ("172.29.198.10", 5060))
        data, peer = client.recvfrom(4096)
        assert peer == ("172.29.198.10", 5060)
        assert data.startswith(b"SIP/2.0 200 ") and b"privacy-1@lab.invalid" in data
print("PASS two native OPTIONS responses")
