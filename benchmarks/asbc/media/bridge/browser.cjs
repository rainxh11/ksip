// Chromium WebRTC endpoint. SDP and ICE/DTLS credentials stay in memory.
const { chromium } = require('/app/node_modules/playwright');
const net = require('node:net');

const HOST = process.env.BRIDGE_TRANSLATED === '1' ? '172.29.94.22' : '172.29.92.20';
const PORT = 19555;
const MAX_LINE = 128 * 1024;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const assert = (condition, message) => { if (!condition) throw new Error(message); };

async function connect() {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const socket = new net.Socket();
    const connected = await new Promise((resolve) => {
      const timer = setTimeout(() => { socket.destroy(); resolve(false); }, Math.min(1000, deadline - Date.now()));
      socket.once('error', () => { clearTimeout(timer); resolve(false); });
      socket.once('connect', () => { clearTimeout(timer); resolve(true); });
      socket.connect(PORT, HOST);
    });
    if (connected) return socket;
    await sleep(Math.min(200, Math.max(0, deadline - Date.now())));
  }
  throw new Error('driver connection timeout');
}

function channel(socket) {
  let buffer = Buffer.alloc(0);
  let waiting;
  let failure;
  const fail = () => {
    failure = new Error('driver channel failed');
    if (waiting) { const reject = waiting.reject; clearTimeout(waiting.timer); waiting = null; reject(failure); }
    socket.destroy();
  };
  socket.on('error', fail);
  socket.on('close', fail);
  socket.on('data', (chunk) => {
    if (!waiting || buffer.length + chunk.length > MAX_LINE) return fail();
    buffer = Buffer.concat([buffer, chunk]);
    const end = buffer.indexOf(10);
    if (end < 0) return;
    if (end !== buffer.length - 1) return fail();
    const current = waiting;
    waiting = null;
    clearTimeout(current.timer);
    try { current.resolve(JSON.parse(buffer.subarray(0, end).toString('utf8'))); }
    catch { current.reject(new Error('invalid driver response')); socket.destroy(); }
    buffer = Buffer.alloc(0);
  });
  return {
    exchange(value, timeout) {
      assert(!failure && !waiting && !socket.destroyed, 'driver channel unavailable');
      return new Promise((resolve, reject) => {
        const timer = setTimeout(fail, timeout);
        waiting = { resolve, reject, timer };
        // A failed or uncertain write is never retried.
        socket.write(JSON.stringify(value) + '\n', (error) => { if (error) fail(); });
      });
    },
  };
}

async function stats(page) {
  return page.evaluate(async (expected) => {
    const lab = window.lab;
    const report = await lab.pc.getStats();
    const values = [...report.values()];
    const transport = values.find((v) => v.type === 'transport' && v.selectedCandidatePairId);
    const pair = transport && report.get(transport.selectedCandidatePairId);
    const remote = pair && report.get(pair.remoteCandidateId);
    const inbound = values.find((v) => v.type === 'inbound-rtp' && v.kind === 'audio');
    const outbound = values.find((v) => v.type === 'outbound-rtp' && v.kind === 'audio');
    const samples = new Float32Array(lab.analyser?.fftSize || 0);
    if (lab.analyser) lab.analyser.getFloatTimeDomainData(samples);
    const rms = samples.length ? Math.sqrt(samples.reduce((sum, v) => sum + v * v, 0) / samples.length) : 0;
    return {
      connection: lab.pc.connectionState, ice: lab.pc.iceConnectionState, playbackFailed: !!lab.playbackFailed,
      dtls: transport?.dtlsState, srtp: !!transport?.srtpCipher,
      approvedPeer: (remote?.address || remote?.ip) === expected &&
        (expected === '172.29.94.22' ? remote.port === 19556 :
          expected === '172.29.92.12' ? remote.port >= 30000 && remote.port <= 30100 :
            remote.port >= 10000 && remote.port <= 10100),
      sent: outbound?.packetsSent || 0, received: inbound?.packetsReceived || 0,
      decoded: inbound?.totalSamplesReceived || 0, rms,
      inboundCodec: report.get(inbound?.codecId)?.mimeType,
      outboundCodec: report.get(outbound?.codecId)?.mimeType,
    };
  }, process.env.BRIDGE_RELAY === '1' ? '172.29.92.12' : HOST);
}

(async () => {
  let browser;
  let socket;
  let stage = 'browser startup';
  const watchdog = setTimeout(() => { console.error('FAIL endpoint deadline'); process.exit(1); }, 90000);
  try {
    browser = await chromium.launch({ args: ['--no-sandbox', '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream',
      '--autoplay-policy=no-user-gesture-required', '--disable-features=WebRtcHideLocalIpsWithMdns'] });
    const page = await browser.newPage({permissions: ['microphone']});
    await page.route('http://127.0.0.1/', (route) => route.fulfill({contentType: 'text/html', body: '<title>Media lab</title>'}));
    await page.goto('http://127.0.0.1/');
    stage = 'offer';
    const offer = await page.evaluate(async (translated) => {
      // A microphone grant lets Chromium gather candidates on an isolated
      // Docker interface without a default route. The sender uses the tone.
      const capture = await navigator.mediaDevices.getUserMedia({ audio: true });
      const pc = new RTCPeerConnection({ iceServers: translated ? [{ urls: 'stun:172.29.94.22:19558' }] : [] });
      const audio = new AudioContext();
      const oscillator = audio.createOscillator();
      const gain = audio.createGain();
      const destination = audio.createMediaStreamDestination();
      oscillator.frequency.value = 440;
      gain.gain.value = 0.3;
      oscillator.connect(gain).connect(destination);
      oscillator.start();
      await audio.resume();
      pc.addTrack(destination.stream.getAudioTracks()[0], destination.stream);
      const codecs = RTCRtpSender.getCapabilities('audio').codecs.filter((codec) => codec.mimeType.toLowerCase() === 'audio/pcmu');
      if (codecs.length !== 1) throw new Error('PCMU unavailable');
      pc.getTransceivers()[0].setCodecPreferences(codecs);
      const lab = { pc, audio, oscillator, destination, capture, gain, analyser: null };
      window.lab = lab;
      pc.addEventListener('track', (event) => {
        const stream = new MediaStream([event.track]);
        const player = document.createElement('audio');
        document.body.appendChild(player);
        player.srcObject = stream;
        void player.play().catch(() => { lab.playbackFailed = true; });
        const source = audio.createMediaStreamSource(stream);
        const analyser = audio.createAnalyser();
        const silent = audio.createGain();
        silent.gain.value = 0;
        source.connect(analyser).connect(silent).connect(audio.destination);
        Object.assign(lab, { stream, source, analyser, silent });
      });
      await pc.setLocalDescription(await pc.createOffer());
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ICE gathering timeout')), 8000);
        const done = () => { if (pc.iceGatheringState === 'complete') { clearTimeout(timer); pc.removeEventListener('icegatheringstatechange', done); resolve(); } };
        pc.addEventListener('icegatheringstatechange', done);
        done();
      });
      return pc.localDescription.sdp;
    }, process.env.BRIDGE_TRANSLATED === '1');
    assert(typeof offer === 'string' && offer.length <= MAX_LINE / 2, 'invalid local offer');
    console.log('OFFER ready');
    stage = 'driver connect';
    socket = await connect();
    const driver = channel(socket);
    stage = 'answer';
    const answer = await driver.exchange({ offer }, 30000);
    assert(answer && typeof answer.answer === 'string' && answer.answer.length > 0 && answer.answer.length <= MAX_LINE / 2, 'invalid answer');
    await page.evaluate((sdp) => window.lab.pc.setRemoteDescription({ type: 'answer', sdp }), answer.answer);
    stage = 'media';
    const deadline = Date.now() + 20000;
    let first;
    let last;
    let observed;
    while (Date.now() < deadline) {
      const current = await stats(page);
      observed = current;
      const ready = current.connection === 'connected' && ['connected', 'completed'].includes(current.ice) && current.dtls === 'connected' &&
        current.srtp && current.approvedPeer && current.inboundCodec === 'audio/PCMU' && current.outboundCodec === 'audio/PCMU' &&
        current.sent >= 10 && current.received >= 10 && current.decoded > 0 && current.rms > 0.005;
      if (ready && !first) first = current;
      if (ready && first && current.sent > first.sent && current.received > first.received && current.decoded > first.decoded) { last = current; break; }
      await sleep(200);
    }
    if (!last) console.error('Media counters', JSON.stringify(observed));
    assert(last && !last.playbackFailed, 'media verification failed');
    console.log(`PASS ICE DTLS SRTP PCMU tx=${last.sent} rx=${last.received} decoded=${last.decoded} rms=${last.rms.toFixed(4)}`);
    stage = 'mute and resume';
    // Vary the source after the answer so that comfort noise, a local tone
    // or a single early burst cannot pass the return-path check.
    for (const muted of [true, false]) {
      await page.evaluate((value) => { window.lab.gain.gain.value = value; }, muted ? 0 : 0.3);
      const until = Date.now() + 4500;
      let consecutive = 0;
      while (Date.now() < until) {
        await sleep(150);
        const current = await stats(page);
        const active = current.dtls === 'connected' && current.srtp && current.approvedPeer &&
          current.sent > last.sent && current.received > last.received && current.decoded > last.decoded;
        const expected = muted ? current.rms < 0.003 : current.rms > 0.05;
        consecutive = active && expected ? consecutive + 1 : 0;
        last = current;
        if (consecutive === 3) break;
      }
      assert(consecutive === 3, 'remote audio did not follow source');
    }
    console.log('PASS remote PCMU energy followed mute and resume');
    stage = 'completion';
    const done = await driver.exchange({ success: true }, 15000);
    assert(done && done.done === true, 'driver did not confirm completion');
    console.log('PASS driver completion');
  } catch {
    console.error(`FAIL browser endpoint at ${stage}`);
    process.exitCode = 1;
  } finally {
    socket?.destroy();
    if (browser) await browser.close().catch(() => {});
    clearTimeout(watchdog);
  }
})();
