import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Invitation,
  Inviter,
  Registerer,
  RegistererState,
  Session,
  SessionState,
  UserAgent,
  Web
} from "sip.js";
import "./style.css";

type Call = { id: string; session: Session; direction: "incoming" | "outgoing" };

function App() {
  const [username, setUsername] = useState("1001");
  const [password, setPassword] = useState("");
  const [domain, setDomain] = useState("sip.lab.invalid");
  const [token, setToken] = useState("");
  const [environment, setEnvironment] = useState("");
  const [server, setServer] = useState("ws://172.29.91.10:8080/ws");
  const [destination, setDestination] = useState("1002");
  const [registration, setRegistration] = useState("disconnected");
  const [calls, setCalls] = useState<Call[]>([]);
  const [selected, setSelected] = useState("");
  const [message, setMessage] = useState("Ready");
  const [dnd, setDnd] = useState(false);
  const [muted, setMuted] = useState(false);
  const [heldIds, setHeldIds] = useState<string[]>([]);
  const [remoteLevel, setRemoteLevel] = useState(0);
  const agent = useRef<UserAgent>();
  const registerer = useRef<Registerer>();
  const callMap = useRef(new Map<string, Call>());
  const counter = useRef(0);
  const dndRef = useRef(false);
  const audio = useRef<HTMLAudioElement>(null);
  const meter = useRef<{ context: AudioContext; timer: number }>();

  function refresh() {
    setCalls(Array.from(callMap.current.values()));
  }

  function clearMeter() {
    if (meter.current) {
      window.clearInterval(meter.current.timer);
      void meter.current.context.close();
      meter.current = undefined;
    }
    if (audio.current) audio.current.srcObject = null;
    setRemoteLevel(0);
  }

  function attachMedia(session: Session, attempts = 0) {
    const handler = session.sessionDescriptionHandler as Web.SessionDescriptionHandler | undefined;
    const connection = handler?.peerConnection;
    if (!connection) return;
    const tracks = connection.getReceivers().map((receiver) => receiver.track).filter((track) => track.kind === "audio");
    if (!tracks.length) {
      if (attempts < 15) window.setTimeout(() => {
        if (session.state === SessionState.Established) attachMedia(session, attempts + 1);
      }, 100);
      return;
    }
    clearMeter();
    const stream = new MediaStream(tracks);
    if (audio.current) {
      audio.current.srcObject = stream;
      void audio.current.play().catch(() => setMessage("Audio playback needs permission"));
    }
    const context = new AudioContext();
    const analyser = context.createAnalyser();
    analyser.fftSize = 1024;
    context.createMediaStreamSource(stream).connect(analyser);
    void context.resume();
    const samples = new Float32Array(analyser.fftSize);
    const timer = window.setInterval(() => {
      analyser.getFloatTimeDomainData(samples);
      const rms = Math.sqrt(samples.reduce((sum, sample) => sum + sample * sample, 0) / samples.length);
      setRemoteLevel(rms);
    }, 100);
    meter.current = { context, timer };
  }

  function track(session: Session, direction: Call["direction"]) {
    const id = String(++counter.current);
    callMap.current.set(id, { id, session, direction });
    setSelected(id);
    refresh();
    session.stateChange.addListener((state) => {
      if (state === SessionState.Established) attachMedia(session);
      if (state === SessionState.Terminated) {
        callMap.current.delete(id);
        setHeldIds((previous) => previous.filter((heldId) => heldId !== id));
        clearMeter();
        setMuted(false);
        setSelected((previous) => previous === id ? "" : previous);
      }
      refresh();
    });
  }

  async function connect() {
    try {
      if (agent.current) throw new Error("already connected");
      const uri = UserAgent.makeURI(`sip:${username}@${domain}`);
      if (!uri || !/^[a-zA-Z0-9_.-]{1,64}$/.test(username) || !/^[a-zA-Z0-9.-]{1,253}$/.test(domain) || !password || /[\r\n]/.test(token + environment)) throw new Error("invalid input");
      const reportedDiagnostics = new Set<string>();
      const ua = new UserAgent({
        uri,
        authorizationUsername: username,
        authorizationPassword: password,
        transportOptions: { server },
        sessionDescriptionHandlerFactoryOptions: { peerConnectionConfiguration: { iceServers: [] } },
        logBuiltinEnabled: false,
        logConfiguration: false,
        logLevel: "warn",
        logConnector(level, _category, _label, content) {
          if (level !== "warn" && level !== "error") return;
          // Only expose fixed classifications; SIP.js messages can contain SIP data.
          const message = String(content).toLowerCase();
          let code = level === "error" ? "SIP_ERROR" : "SIP_WARNING";
          if (message.includes("parse") || message.includes("malformed") || message.includes("crlf")) code = "SIP_PARSE";
          else if (message.includes("content type unsupported")) code = "SIP_UNSUPPORTED_CONTENT";
          else if (message.includes("mandatory header")) code = "SIP_MISSING_HEADER";
          else if (message.includes("body length") || message.includes("content-length")) code = "SIP_LENGTH";
          else if (message.includes("via sent-by")) code = "SIP_VIA_MISMATCH";
          else if (message.includes("transport")) code = "SIP_TRANSPORT";
          if (reportedDiagnostics.has(code)) return;
          reportedDiagnostics.add(code);
          window.dispatchEvent(new CustomEvent("ksip-diagnostic", { detail: code }));
        },
        delegate: {
          onInvite(invitation) {
            if (dndRef.current) {
              void invitation.reject({ statusCode: 486 });
              setMessage("Incoming call rejected: do not disturb");
            } else {
              track(invitation, "incoming");
              setMessage("Incoming call");
            }
          }
        }
      });
      agent.current = ua;
      const headers = token ? [`X-authorization-jwt: ${token}`, `X-environment: ${environment}`] : [];
      const registrationAgent = new Registerer(ua, token
        ? { logConfiguration: false, extraHeaders: headers, expires: 600, refreshFrequency: 50 }
        : { logConfiguration: false });
      registerer.current = registrationAgent;
      registrationAgent.stateChange.addListener((state) => {
        if (state === RegistererState.Registered) setRegistration("registered");
        else if (state === RegistererState.Unregistered || state === RegistererState.Terminated) setRegistration("unregistered");
      });
      setRegistration("connecting");
      await ua.start();
      await registrationAgent.register();
      setMessage("Registering");
      setPassword("");
    } catch {
      setRegistration("error");
      setMessage("Connection or registration failed");
    }
  }

  async function disconnect() {
    try {
      for (const call of callMap.current.values()) {
        if (call.session.state === SessionState.Established) await call.session.bye();
        else if (call.session instanceof Invitation) await call.session.reject();
        else if (call.session instanceof Inviter) await call.session.cancel();
      }
      // SIP.js does not carry the initial REGISTER headers into unregister.
      const extraHeaders = token ? [`X-authorization-jwt: ${token}`, `X-environment: ${environment}`] : [];
      await registerer.current?.unregister({ requestOptions: { extraHeaders } });
      await agent.current?.stop();
    } catch {
      setMessage("Disconnect incomplete");
    } finally {
      clearMeter();
      registerer.current = undefined;
      agent.current = undefined;
      callMap.current.clear();
      setHeldIds([]);
      setSelected("");
      refresh();
      setRegistration("disconnected");
    }
  }

  function active(): Call {
    const call = callMap.current.get(selected);
    if (!call) throw new Error("no selected call");
    return call;
  }

  async function startCall() {
    try {
      const target = UserAgent.makeURI(`sip:${destination}@${domain}`);
      if (!agent.current || !target || !/^[a-zA-Z0-9_.-]{1,64}$/.test(destination)) throw new Error("invalid target");
      const session = new Inviter(agent.current, target, {
        extraHeaders: token ? [`X-authorization-jwt: ${token}`, `X-environment: ${environment}`] : [],
        sessionDescriptionHandlerOptions: { constraints: { audio: true, video: false } }
      });
      track(session, "outgoing");
      await session.invite();
      setMessage("Calling");
    } catch {
      setMessage("Call could not start");
    }
  }

  async function answer() {
    try {
      const call = active();
      if (!(call.session instanceof Invitation)) throw new Error("not incoming");
      await call.session.accept({ sessionDescriptionHandlerOptions: { constraints: { audio: true, video: false } } });
      setMessage("Answered");
    } catch {
      setMessage("Call could not be answered");
    }
  }

  async function hangup() {
    try {
      const session = active().session;
      if (session.state === SessionState.Established) await session.bye();
      else if (session instanceof Invitation) await session.reject();
      else if (session instanceof Inviter) await session.cancel();
    } catch {
      setMessage("Call could not be ended");
    }
  }

  function toggleMute() {
    try {
      const handler = active().session.sessionDescriptionHandler as Web.SessionDescriptionHandler;
      const tracks = handler.peerConnection?.getSenders().map((sender) => sender.track).filter((track): track is MediaStreamTrack => !!track && track.kind === "audio") ?? [];
      if (!tracks.length) throw new Error("no audio track");
      const next = !muted;
      tracks.forEach((track) => { track.enabled = !next; });
      setMuted(next);
    } catch {
      setMessage("Microphone unavailable");
    }
  }

  async function transfer() {
    try {
      const uri = UserAgent.makeURI(`sip:${destination}@${domain}`);
      if (!uri || !/^[a-zA-Z0-9_.-]{1,64}$/.test(destination)) throw new Error("invalid destination");
      await active().session.refer(uri);
      setMessage("Transfer requested");
    } catch {
      setMessage("Transfer could not start");
    }
  }

  async function attendedTransfer() {
    try {
      const original = active();
      const others = Array.from(callMap.current.values()).filter((call) => call.id !== original.id && call.session.state === SessionState.Established);
      if (original.session.state !== SessionState.Established || others.length !== 1) throw new Error("two established calls required");
      await original.session.refer(others[0].session);
      setMessage("Attended transfer requested");
    } catch {
      setMessage("Attended transfer could not start");
    }
  }

  async function toggleHold() {
    try {
      const call = active();
      const next = !heldIds.includes(call.id);
      await call.session.invite({
        sessionDescriptionHandlerModifiers: next ? [Web.holdModifier] : [],
        requestDelegate: {
          onAccept: () => {
            setHeldIds((previous) => next ? [...previous, call.id] : previous.filter((id) => id !== call.id));
            setMessage(next ? "Call held" : "Call resumed");
          },
          onReject: () => setMessage("Hold change rejected")
        }
      });
      setMessage("Hold change requested");
    } catch {
      setMessage("Hold change could not start");
    }
  }

  useEffect(() => () => { void agent.current?.stop(); clearMeter(); }, []);

  return <main>
    <header><p>KSIP / ISOLATED LAB</p><h1>Browser phone</h1><span data-testid="registration">{registration}</span></header>
    <section aria-label="Account">
      <h2>Account</h2>
      <label>User <input aria-label="User" value={username} onChange={(event) => setUsername(event.target.value)} /></label>
      <label>Domain <input aria-label="Domain" value={domain} onChange={(event) => setDomain(event.target.value)} /></label>
      <label>JWT <input aria-label="JWT" type="password" value={token} onChange={(event) => setToken(event.target.value)} /></label>
      <label>Environment <input aria-label="Environment" value={environment} onChange={(event) => setEnvironment(event.target.value)} /></label>
      <label>Password <input aria-label="Password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} /></label>
      <label>WebSocket <input aria-label="WebSocket" value={server} onChange={(event) => setServer(event.target.value)} /></label>
      <div className="actions"><button onClick={() => void connect()}>Connect</button><button onClick={() => void disconnect()}>Disconnect</button></div>
    </section>
    <section aria-label="Calls">
      <h2>Calls</h2>
      <label>Destination <input aria-label="Destination" value={destination} onChange={(event) => setDestination(event.target.value)} /></label>
      <div className="actions"><button onClick={() => void startCall()}>Call</button><button onClick={() => void answer()}>Answer</button><button onClick={() => void hangup()}>Hang up</button><button onClick={toggleMute}>{muted ? "Unmute" : "Mute"}</button><button onClick={() => void toggleHold()}>{heldIds.includes(selected) ? "Resume" : "Hold"}</button><button onClick={() => void transfer()}>Transfer</button><button onClick={() => void attendedTransfer()}>Attended transfer</button></div>
      <label className="toggle"><input aria-label="Do not disturb" type="checkbox" checked={dnd} onChange={(event) => { dndRef.current = event.target.checked; setDnd(event.target.checked); }} /> Do not disturb</label>
      <ul>{calls.map((call) => <li key={call.id}><button data-testid={`call-${call.id}`} aria-pressed={selected === call.id} onClick={() => { setSelected(call.id); if (call.session.state === SessionState.Established) attachMedia(call.session); }}>{call.direction} · {call.session.state}</button></li>)}</ul>
      <p>Status: <span data-testid="message">{message}</span></p>
      <p>Remote audio level: <output data-testid="remote-level">{remoteLevel.toFixed(5)}</output></p>
      <audio ref={audio} autoPlay />
    </section>
  </main>;
}

createRoot(document.getElementById("root")!).render(<App />);
