import { connect } from 'cloudflare:sockets';

const DEFAULT_UUID = '50c7f080-763c-41af-991a-de3be93fb3c8';

export default {
  async fetch(request, env) {
    const userID = (env?.UUID || DEFAULT_UUID).trim().toLowerCase();
    const proxyIP = (env?.PROXYIP || '').trim();
    const url = new URL(request.url);

    if (request.headers.get('Upgrade') !== 'websocket') {
      if (url.pathname === `/${userID}`) {
        const host = url.hostname;
        const vless = `vless://${userID}@${host}:443?encryption=none&security=tls&sni=${host}&type=ws&host=${host}&path=%2F%3Fed%3D2048#Falcon-AE`;
        return new Response(vless, { headers: { 'content-type': 'text/plain; charset=utf-8' } });
      }
      return new Response('Falcon-AE OK', { status: 200 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
    handleSession(server, earlyDataHeader, userID, proxyIP).catch(() => {
      try { server.close(); } catch (_) {}
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};

async function openUpstream(host, port, proxyIP) {
  try {
    const sock = connect({ hostname: host, port });
    await sock.opened;
    return sock;
  } catch (err) {
    if (!proxyIP) throw err;
    const [pHost, pPort] = proxyIP.split(':');
    const sock = connect({ hostname: pHost, port: pPort ? Number(pPort) : port });
    await sock.opened;
    return sock;
  }
}

async function handleSession(ws, earlyDataHeader, userID, proxyIP) {
  let remoteWriter = null;
  let remoteClosed = false;
  const queue = [];
  let resolveNext = null;

  const pushChunk = (bytes) => {
    if (resolveNext) { const r = resolveNext; resolveNext = null; r(bytes); }
    else { queue.push(bytes); }
  };
  const nextChunk = () => (queue.length ? Promise.resolve(queue.shift()) : new Promise((r) => { resolveNext = r; }));

  if (earlyDataHeader) {
    try {
      let b64 = earlyDataHeader.replace(/-/g, '+').replace(/_/g, '/');
      while (b64.length % 4 !== 0) b64 += '=';
      const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      if (raw.byteLength > 0) pushChunk(raw);
    } catch (_) {}
  }

  ws.addEventListener('message', (ev) => {
    if (remoteClosed) return;
    const data = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : new Uint8Array(0);
    if (remoteWriter) remoteWriter.write(data).catch(() => {});
    else if (data.byteLength > 0) pushChunk(data);
  });
  ws.addEventListener('close', () => { remoteClosed = true; pushChunk(null); });
  ws.addEventListener('error', () => { remoteClosed = true; pushChunk(null); });

  const first = await nextChunk();
  if (!first || first.byteLength < 24) { ws.close(); return; }

  const ver = first[0];
  const hexUuid = [...first.slice(1, 17)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const uuid = `${hexUuid.slice(0,8)}-${hexUuid.slice(8,12)}-${hexUuid.slice(12,16)}-${hexUuid.slice(16,20)}-${hexUuid.slice(20)}`;
  if (uuid !== userID) { ws.close(); return; }

  const optLen = first[17];
  if (first[18 + optLen] !== 1) { ws.close(); return; }

  const portIdx = 19 + optLen;
  const port = (first[portIdx] << 8) | first[portIdx + 1];
  let addrIdx = portIdx + 2;
  const addrType = first[addrIdx++];
  let host = '';

  if (addrType === 1) {
    host = [...first.slice(addrIdx, addrIdx + 4)].join('.');
    addrIdx += 4;
  } else if (addrType === 2) {
    const len = first[addrIdx++];
    host = new TextDecoder().decode(first.slice(addrIdx, addrIdx + len));
    addrIdx += len;
  } else if (addrType === 3) {
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(((first[addrIdx + i] << 8) | first[addrIdx + i + 1]).toString(16));
    host = parts.join(':');
    addrIdx += 16;
  } else { ws.close(); return; }

  const tcp = await openUpstream(host, port, proxyIP);
  remoteWriter = tcp.writable.getWriter();

  const initialPayload = first.slice(addrIdx);
  if (initialPayload.byteLength > 0) await remoteWriter.write(initialPayload);
  while (queue.length > 0) {
    const extra = queue.shift();
    if (extra) await remoteWriter.write(extra);
  }

  let sentHeader = false;
  const reader = tcp.readable.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!sentHeader) {
        sentHeader = true;
        const out = new Uint8Array(2 + value.byteLength);
        out[0] = ver; out[1] = 0;
        out.set(value, 2);
        ws.send(out);
      } else { ws.send(value); }
    }
  } finally {
    remoteClosed = true;
    try { ws.close(); } catch (_) {}
  }
}
