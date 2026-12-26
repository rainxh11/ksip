// Synthetic Chromium audio offer shape for the isolated RTPengine lab.
// Never print ICE passwords, fingerprints, or raw private SIP data.
const { chromium } = require('/app/node_modules/playwright');
const http = require('node:http');
(async () => {
  const server = http.createServer((_, response) => response.end('synthetic lab'));
  await new Promise((resolve) => server.listen(3000, '127.0.0.1', resolve));
  const browser = await chromium.launch({
    args: ['--disable-features=WebRtcHideLocalIpsWithMdns', '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream']
  });
  try {
    const context = await browser.newContext({ permissions: ['microphone'] });
    const page = await context.newPage();
    await page.goto('http://127.0.0.1:3000');
    const result = await page.evaluate(async () => {
      const pc = new RTCPeerConnection({ iceServers: [] });
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      try {
        pc.addTrack(stream.getAudioTracks()[0], stream);
        const transceiver = pc.getTransceivers()[0];
        const codecs = RTCRtpSender.getCapabilities('audio').codecs.filter(
          (codec) => ['audio/PCMU', 'audio/PCMA'].includes(codec.mimeType)
        );
        if (codecs.length !== 2) throw new Error('PCMU and PCMA are required');
        transceiver.setCodecPreferences(codecs);
        await pc.setLocalDescription(await pc.createOffer());
        await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('ICE gathering deadline')), 5000);
          const done = () => {
            if (pc.iceGatheringState === 'complete') { clearTimeout(timer); resolve(); }
          };
          pc.addEventListener('icegatheringstatechange', done);
          done();
        });
        const sdp = pc.localDescription.sdp;
        if (!/^a=candidate:[^\r\n]+ 1 udp [0-9]+ 172\.30\.97\.20 [0-9]+ typ host(?: |\r?$)/im.test(sdp)) {
          throw new Error('approved numeric UDP candidate missing');
        }
        return sdp
          .replace(/^a=ice-ufrag:.*$/gm, 'a=ice-ufrag:<redacted>')
          .replace(/^a=ice-pwd:.*$/gm, 'a=ice-pwd:<redacted>')
          .replace(/^a=fingerprint:.*$/gm, 'a=fingerprint:sha-256 <redacted>');
      } finally { stream.getTracks().forEach((track) => track.stop()); pc.close(); }
    });
    process.stdout.write(result);
  } finally { await browser.close(); await new Promise((resolve) => server.close(resolve)); }
})().catch(() => { console.error('Synthetic offer generation failed'); process.exitCode = 1; });