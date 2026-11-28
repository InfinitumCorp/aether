// ÆTHER Voice™ push-to-talk in the browser: receive and play only. The page's
// Permissions-Policy keeps the microphone off, so this browser listens to the net but cannot
// key up. Frames are decoded by the Rust core, played through Web Audio as they arrive, and
// never stored.

const SILENCE_MS = 1500;

/**
 * `env`: { core, talk, nameOf(k), onTalking(convo, name | null) }.
 * Returns { onFrame(k, body), talkingIn(convo) }.
 */
export function createVoice(env) {
  let ctx = null;
  const bursts = new Map(); // "<sender>/<burst>" -> { convo, name, next, lastSeq, heard, timer }
  const talking = new Map(); // convo -> name

  function audio() {
    if (!ctx) {
      const AC = globalThis.AudioContext || globalThis.webkitAudioContext;
      if (!AC) return null;
      ctx = new AC();
    }
    if (ctx.state === 'suspended') ctx.resume().catch(() => {});
    return ctx;
  }

  function end(id) {
    const b = bursts.get(id);
    if (!b) return;
    clearTimeout(b.timer);
    bursts.delete(id);
    talking.delete(b.convo);
    env.onTalking(b.convo, null);
  }

  /** Same rules as posting: a current member of the group, and in a unit channel an admin. */
  function convoFor(k, f) {
    if (!f.groupId) return k;
    const g = env.talk.groups()[f.groupId];
    if (!g || g.left || !g.members.includes(k)) return null;
    if (g.channel && !(g.admins || []).includes(k)) return null;
    return 'g:' + g.id;
  }

  function onFrame(k, body) {
    let f;
    try { f = env.core.decodeVoice(body); } catch { return; }
    try {
      const convo = convoFor(k, f);
      if (!convo) return;
      const id = k + '/' + f.burstId;
      let b = bursts.get(id);
      if (!b) {
        if (f.last) return;
        // One talker per chat at a time; a second burst waits its turn (no mixing).
        for (const o of bursts.values()) if (o.convo === convo) return;
        b = { convo, name: env.nameOf(k), next: 0, lastSeq: -1, heard: 0, timer: 0 };
        bursts.set(id, b);
        talking.set(convo, b.name);
        env.onTalking(convo, b.name);
      }
      if (f.seq <= b.lastSeq) return;
      b.lastSeq = f.seq;
      b.heard = Date.now();
      clearTimeout(b.timer);
      b.timer = setTimeout(() => end(id), SILENCE_MS);
      if (f.pcm.length) play(b, f.pcm, f.sampleRate);
      if (f.last) setTimeout(() => end(id), 300);
    } finally {
      f.free?.();
    }
  }

  function play(b, pcm, rate) {
    const a = audio();
    if (!a) return;
    const n = pcm.length >> 1;
    const buf = a.createBuffer(1, n, rate);
    const ch = buf.getChannelData(0);
    const dv = new DataView(pcm.buffer, pcm.byteOffset, pcm.byteLength);
    for (let i = 0; i < n; i++) ch[i] = dv.getInt16(i * 2, true) / 32768;
    const src = a.createBufferSource();
    src.buffer = buf;
    src.connect(a.destination);
    // Queue back to back, with a little jitter room when the queue has run dry.
    const at = Math.max(b.next, a.currentTime + 0.08);
    src.start(at);
    b.next = at + buf.duration;
  }

  return { onFrame, talkingIn: (c) => talking.get(c) || null, unlock: () => audio() };
}
