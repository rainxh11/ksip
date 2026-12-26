# Native WebSocket fixture

The certificate and private key in this directory are public, synthetic loopback
test fixtures. They are not credentials and must never be used outside tests.
The WSS unit test verifies the server using this certificate as its trust anchor.
The native WebSocket listener API is not connected to the KSIP server by this lab.
