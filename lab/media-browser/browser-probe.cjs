// Actual Chromium WebRTC endpoint for the isolated KSIP/RTPengine lab.
// SDP, ICE credentials, fingerprints and SIP headers stay in memory only.
const { chromium } = require('/app/node_modules/playwright');
const http = require('node:http');
const fs = require('node:fs');
const dgram = require('node:dgram');
const crypto = require('node:crypto');

const RATE = 48000;
const tonePath = '/tmp/ksip-media-browser-tone.wav';
const frames = RATE * 3;
const wav = Buffer.alloc(44 + frames * 2);
wav.write('RIFF', 0); wav.writeUInt32LE(wav.length - 8, 4); wav.write('WAVEfmt ', 8);
wav.writeUInt32LE(16, 16); wav.writeUInt16LE(1, 20); wav.writeUInt16LE(1, 22);
wav.writeUInt32LE(RATE, 24); wav.writeUInt32LE(RATE * 2, 28); wav.writeUInt16LE(2, 32);
wav.writeUInt16LE(16, 34); wav.write('data', 36); wav.writeUInt32LE(frames * 2, 40);
for (let i = 0; i < frames; i++) wav.writeInt16LE(Math.round(Math.sin(2 * Math.PI * 440 * i / RATE) * 12000), 44 + i * 2);
fs.writeFileSync(tonePath, wav, { mode: 0o600 });

function assert(value, message) { if (!value) throw new Error(message); }
function wait(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
async function query(callId) {
  const cookie = 'ksip-browser-' + crypto.randomBytes(16).toString('hex');
  const sock = dgram.createSocket('udp4');
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('relay query timeout')), 2000);
      sock.once('error', reject);
      sock.once('message', (data, peer) => {
        clearTimeout(timer);
        try {
          assert(peer.address === '172.30.97.12' && peer.port === 2223, 'unexpected relay peer');
          const text = data.toString('utf8');
          assert(text.startsWith(cookie + ' '), 'relay cookie mismatch');
          resolve(JSON.parse(text.slice(cookie.length + 1)));
        } catch (error) { reject(error); }
      });
      sock.send(Buffer.from(cookie + ' ' + JSON.stringify({ command: 'query', 'call-id': callId })), 2223, '172.30.97.12');
    });
  } finally { sock.close(); }
}

async function browserStats(page) {
  return page.evaluate(async () => {
    const lab = window.__ksipLab;
    const report = await lab.pc.getStats();
    const values = [...report.values()];
    const transport = values.find((v) => v.type === 'transport' && v.selectedCandidatePairId);
    const pair = transport && report.get(transport.selectedCandidatePairId);
    const remote = pair && report.get(pair.remoteCandidateId);
    const inbound = values.find((v) => v.type === 'inbound-rtp' && v.kind === 'audio');
    const outbound = values.find((v) => v.type === 'outbound-rtp' && v.kind === 'audio');
    const inboundCodec = inbound && report.get(inbound.codecId);
    const outboundCodec = outbound && report.get(outbound.codecId);
    return { state: lab.state, error: lab.error, connection: lab.pc.connectionState, ice: lab.pc.iceConnectionState,
      dtls: transport?.dtlsState, srtp: transport?.srtpCipher, remoteAddress: remote?.address || remote?.ip,
      sent: outbound?.packetsSent || 0, received: inbound?.packetsReceived || 0,
      decoded: inbound?.totalSamplesReceived || 0, rms: lab.level(),
      audioLevel: inbound?.audioLevel,
      concealed: inbound?.concealedSamples, jitterEmitted: inbound?.jitterBufferEmittedCount,
      trackState: lab.pc.getReceivers()[0]?.track?.readyState, trackMuted: lab.pc.getReceivers()[0]?.track?.muted,
      inboundCodec: inboundCodec?.mimeType, outboundCodec: outboundCodec?.mimeType, audioState: lab.audioContext?.state,
      audioPaused: lab.audioElement?.paused };
  });
}

(async () => {
  let browser;
  let server;
  const telemetry = dgram.createSocket('udp4');
  let uas = { received: 0, decoded_rms: 0, ack: false, ended: false };
  let uasReady = false;
  let tapReady = false;
  telemetry.on('message', (data, peer) => {
    if (!['172.30.97.11', '172.30.97.12'].includes(peer.address) || data.length > 1024) return;
    try {
      const value = JSON.parse(data.toString('utf8'));
      if (peer.address === '172.30.97.12' && value.tap_ready === true) { tapReady = true; return; }
      if (peer.address !== '172.30.97.11') return;
      if (value.ready === true) uasReady = true;
      if (Number.isSafeInteger(value.received) && value.received >= 0 && Number.isFinite(value.decoded_rms)) uas = value;
    } catch { /* reject malformed synthetic telemetry */ }
  });
  try {
    await new Promise((resolve, reject) => { telemetry.once('error', reject); telemetry.bind(19002, '172.30.97.20', resolve); });
    const readyDeadline = Date.now() + 10000;
    while ((!uasReady || !tapReady) && Date.now() < readyDeadline) await wait(100);
    assert(uasReady && tapReady, 'synthetic UAS or NG metadata tap unavailable');
    let relayReady = false;
    while (!relayReady && Date.now() < readyDeadline) {
      try { relayReady = (await query('ksip-readiness-only')).result === 'error'; } catch { await wait(100); }
    }
    assert(relayReady, 'RTPengine unavailable');
    server = http.createServer((_, response) => { response.writeHead(200, {'content-type': 'text/html'}); response.end('<!doctype html><title>KSIP synthetic media lab</title>'); });
    await new Promise((resolve) => server.listen(3000, '127.0.0.1', resolve));
    browser = await chromium.launch({ args: [
      '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream',
      `--use-file-for-fake-audio-capture=${tonePath}`, '--autoplay-policy=no-user-gesture-required',
      '--disable-features=WebRtcHideLocalIpsWithMdns'
    ] });
    const context = await browser.newContext({ permissions: ['microphone'] });
    const page = await context.newPage();
    await page.goto('http://127.0.0.1:3000');
    await page.evaluate(async () => {
      const random = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (v) => v.toString(16).padStart(2, '0')).join('');
      const callId = random() + '@browser.invalid';
      const from = `<sip:caller@sip.lab.invalid>;tag=${random()}`;
      const pc = new RTCPeerConnection({ iceServers: [] });
      const microphone = await navigator.mediaDevices.getUserMedia({ audio: true });
      pc.addTrack(microphone.getAudioTracks()[0], microphone);
      const transceiver = pc.getTransceivers()[0];
      const codecs = RTCRtpSender.getCapabilities('audio').codecs.filter((c) => ['audio/PCMU', 'audio/PCMA'].includes(c.mimeType));
      if (codecs.length !== 2) throw new Error('missing required browser codecs');
      transceiver.setCodecPreferences(codecs);
      let audioContext;
      const audioElement = document.createElement('audio');
      audioElement.autoplay = true;
      audioElement.muted = false;
      document.body.appendChild(audioElement);
      let level = 0;
      pc.addEventListener('track', (event) => {
        audioContext = new AudioContext();
        const analyser = audioContext.createAnalyser();
        const stream = new MediaStream([event.track]);
        const source = audioContext.createMediaStreamSource(stream);
        const silentGain = audioContext.createGain();
        silentGain.gain.value = 0;
        source.connect(analyser).connect(silentGain).connect(audioContext.destination);
        audioElement.srcObject = stream;
        void audioElement.play().catch(() => { lab.error = 'remote audio playback failed'; });
        Object.assign(lab, {audioContext, audioElement, stream, source, analyser, silentGain});
        void audioContext.resume();
        const samples = new Float32Array(analyser.fftSize);
        const timer = setInterval(() => {
          if (pc.connectionState === 'closed') { clearInterval(timer); return; }
          analyser.getFloatTimeDomainData(samples);
          level = Math.sqrt(samples.reduce((sum, value) => sum + value * value, 0) / samples.length);
        }, 100);
      });
      const ws = new WebSocket('ws://172.30.97.21:8080/ws', 'sip');
      await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('WS ingress unavailable')); });
      await pc.setLocalDescription(await pc.createOffer());
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ICE gathering timeout')), 8000);
        const done = () => { if (pc.iceGatheringState === 'complete') { clearTimeout(timer); resolve(); } };
        pc.addEventListener('icegatheringstatechange', done); done();
      });
      const sdp = pc.localDescription.sdp;
      if (!/^a=candidate:[^\r\n]+ 1 udp [0-9]+ 172\.30\.97\.20 [0-9]+ typ host(?: |\r?$)/im.test(sdp)) throw new Error('approved browser ICE candidate missing');
      const via = () => `SIP/2.0/WS browser.invalid;branch=z9hG4bK-${random()};rport`;
      const header = (text, name) => {
        const matches = [...text.matchAll(new RegExp(`^${name}:\\s*([^\\r\\n]+)`, 'gim'))];
        if (matches.length !== 1) throw new Error('invalid response header');
        return matches[0][1].trim();
      };
      const lab = { pc, microphone, ws, callId, state: 'inviting', stage: 'response', error: '', level: () => level, audioContext, audioElement };
      window.__ksipLab = lab;
      let finalResponse;
      const request = (method, uri, sequence, to, route = '') =>
        `${method} ${uri} SIP/2.0\r\nVia: ${via()}\r\nFrom: ${from}\r\nTo: ${to}\r\nCall-ID: ${callId}\r\nCSeq: ${sequence} ${method}\r\n${route}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n`;
      ws.onmessage = (event) => { void (async () => {
        try {
          const text = String(event.data);
          const [head, body] = text.split('\r\n\r\n');
          if (header(head, 'Call-ID') !== callId || Number(header(head, 'Content-Length')) !== new TextEncoder().encode(body || '').length) throw new Error('uncorrelated SIP response');
          const code = Number(/^SIP\/2\.0 ([0-9]{3}) /.exec(head)?.[1]);
          const seq = header(head, 'CSeq');
          if (code < 200) return;
          if (code !== 200) { lab.error = `SIP status ${code}`; return; }
          if (seq === '1 INVITE') {
            lab.stage = 'relay-sdp';
            if (!/^c=IN IP4 172\.30\.97\.12\r?$/m.test(body || '') || !/^a=candidate:[^\r\n]* 172\.30\.97\.12 /m.test(body || '')) throw new Error('relay SDP missing');
            lab.stage = 'remote-description';
            await pc.setRemoteDescription({ type: 'answer', sdp: body });
            lab.stage = 'dialog-target';
            const target = /<(sip:[^>]+)>/.exec(header(head, 'Contact'))?.[1];
            const route = header(head, 'Record-Route');
            if (target !== 'sip:100@172.30.97.11:5060' || route !== '<sip:172.30.97.10:5060;lr>') throw new Error('unexpected dialog target');
            finalResponse = { target, route, to: header(head, 'To') };
            ws.send(request('ACK', target, 1, finalResponse.to, `Route: ${route}\r\n`));
            lab.stage = 'answered';
            lab.state = 'answered';
          } else if (seq === '2 BYE') { lab.stage = 'ended'; lab.state = 'ended'; }
        } catch { lab.error = `SIP/SDP failure at ${lab.stage}`; }
      })(); };
      const target = '<sip:100@sip.lab.invalid>';
      ws.send(`INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: ${via()}\r\nFrom: ${from}\r\nTo: ${target}\r\nCall-ID: ${callId}\r\nCSeq: 1 INVITE\r\nContact: <sip:caller@browser.invalid;transport=ws>\r\nMax-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: ${new TextEncoder().encode(sdp).length}\r\n\r\n${sdp}`);
      lab.hangup = () => {
        if (!finalResponse) throw new Error('dialog unavailable');
        ws.send(request('BYE', finalResponse.target, 2, finalResponse.to, `Route: ${finalResponse.route}\r\n`));
      };
      lab.stop = () => { microphone.getTracks().forEach((track) => track.stop()); pc.close(); ws.close(); void audioContext?.close(); };
    });
    const end = Date.now() + 20000;
    let stats;
    while (Date.now() < end) {
      stats = await browserStats(page);
      if (stats.error) throw new Error(stats.error);
      if (stats.state === 'answered' && stats.connection === 'connected' && stats.dtls === 'connected' &&
          stats.remoteAddress === '172.30.97.12' && stats.sent >= 10 && stats.received >= 10 && stats.decoded > 0 && stats.rms > 0.005 &&
          uas.received >= 10 && uas.decoded_rms > 300 && uas.ack === true) break;
      await wait(100);
    }
    assert(stats && stats.state === 'answered' && stats.connection === 'connected' && stats.dtls === 'connected', 'browser ICE/DTLS did not connect');
    assert(stats.remoteAddress === '172.30.97.12', 'selected ICE peer is not RTPengine');
    assert(typeof stats.srtp === 'string' && stats.srtp.length > 0, 'browser did not report negotiated SRTP cipher');
    console.log(`MEDIA browser tx=${stats.sent} rx=${stats.received} decoded=${stats.decoded} rms=${stats.rms.toFixed(4)}; UAS rx=${uas.received} rms=${uas.decoded_rms.toFixed(1)} ack=${uas.ack}`);
    console.log('MEDIA_DIAGNOSTIC', JSON.stringify({audioLevel: stats.audioLevel,
      concealed: stats.concealed, jitterEmitted: stats.jitterEmitted, trackState: stats.trackState, trackMuted: stats.trackMuted,
      inboundCodec: stats.inboundCodec, outboundCodec: stats.outboundCodec, audioState: stats.audioState, audioPaused: stats.audioPaused}));
    assert(stats.inboundCodec === 'audio/PCMU' && stats.outboundCodec === 'audio/PCMU', 'browser did not negotiate PCMU in both directions');
    assert(stats.sent >= 10 && stats.received >= 10 && stats.decoded > 0 && stats.rms > 0.005, 'browser decoded audio or RTP missing');
    assert(uas.received >= 10 && uas.decoded_rms > 300 && uas.ack === true, 'synthetic UAS did not decode caller PCMU after ACK');
    const initialUasPackets = uas.received;
    await wait(1000);
    const later = await browserStats(page);
    assert(later.sent > stats.sent && later.received > stats.received && later.decoded > stats.decoded && uas.received > initialUasPackets,
      'bidirectional media counters stopped advancing');
    const callId = await page.evaluate(() => window.__ksipLab.callId);
    const live = await query(callId);
    assert(live.result === 'ok' && Object.keys(live.tags || {}).length >= 2, 'relay call not active');
    const relayPackets = {};
    for (const tag of Object.values(live.tags || {})) {
      for (const media of tag.medias || []) {
        for (const stream of media.streams || []) {
          const address = stream.endpoint?.address;
          if ((stream.flags || []).includes('RTP') && ['172.30.97.20', '172.30.97.11'].includes(address)) {
            relayPackets[address] = Math.max(relayPackets[address] || 0, stream.stats?.packets || 0);
          }
        }
      }
    }
    assert(relayPackets['172.30.97.20'] > 0 && relayPackets['172.30.97.11'] > 0, 'relay ingress missing on one side');
    console.log(`PASS ICE/DTLS/SRTP through relay; browser tx=${later.sent} rx=${later.received} decoded=${later.decoded}; UAS decoded=${uas.received}`);
    await page.evaluate(() => window.__ksipLab.hangup());
    const byeDeadline = Date.now() + 5000;
    while (Date.now() < byeDeadline && !(uas.ended && await page.evaluate(() => window.__ksipLab.state === 'ended'))) await wait(50);
    assert(uas.ended && uas.ack === true && await page.evaluate(() => window.__ksipLab.state === 'ended'), 'BYE/200 did not complete');
    const cleanupDeadline = Date.now() + 5000;
    let cleanup;
    do { cleanup = await query(callId); if (cleanup.result === 'error') break; await wait(100); } while (Date.now() < cleanupDeadline);
    assert(cleanup.result === 'error' && /unknown call-id/i.test(cleanup['error-reason'] || ''), 'relay call retained');
    await page.evaluate(() => window.__ksipLab.stop());
    await context.close();
    console.log('PASS BYE/200 and relay session cleanup');
  } finally {
    await browser?.close();
    if (server) await new Promise((resolve) => server.close(resolve));
    telemetry.close();
    try { fs.unlinkSync(tonePath); } catch { /* already removed */ }
  }
})().catch((error) => { console.error('FAIL', error.message); process.exitCode = 1; });
