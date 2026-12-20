// A minimal WebSocket server (RFC 6455), enough for Twilio ConversationRelay:
// text messages, fragmentation, ping/pong and close. No dependencies.
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_MESSAGE = 256 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });

export function acceptKey(key) {
  return createHash('sha1').update(key + GUID).digest('base64');
}

/** Finish the handshake for an HTTP 'upgrade' request. Returns a connection, or null if refused. */
export function accept(req, socket, head) {
  const key = req.headers['sec-websocket-key'];
  if (String(req.headers.upgrade).toLowerCase() !== 'websocket' || !key || req.headers['sec-websocket-version'] !== '13') {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    return null;
  }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${acceptKey(key)}\r\n\r\n`,
  );
  return new Connection(socket, head);
}

export function refuse(socket, status = 403) {
  socket.end(`HTTP/1.1 ${status} ${status === 403 ? 'Forbidden' : 'Error'}\r\nConnection: close\r\n\r\n`);
}

function frame(op, payload) {
  const len = payload.length;
  const head = len < 126 ? Buffer.alloc(2) : len < 65536 ? Buffer.alloc(4) : Buffer.alloc(10);
  head[0] = 0x80 | op;
  if (len < 126) head[1] = len;
  else if (len < 65536) { head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, payload]);
}

// Returns null when more bytes are needed, {error: code} for a protocol error, or a frame.
function parse(b) {
  if (b.length < 2) return null;
  const fin = (b[0] & 0x80) !== 0;
  const op = b[0] & 0x0f;
  if (b[0] & 0x70) return { error: 1002 };
  if (!(b[1] & 0x80)) return { error: 1002 }; // frames from a client must be masked
  let len = b[1] & 0x7f;
  let off = 2;
  if (len === 126) {
    if (b.length < 4) return null;
    len = b.readUInt16BE(2);
    off = 4;
  } else if (len === 127) {
    if (b.length < 10) return null;
    const big = b.readBigUInt64BE(2);
    if (big > BigInt(MAX_MESSAGE)) return { error: 1009 };
    len = Number(big);
    off = 10;
  }
  if (len > MAX_MESSAGE) return { error: 1009 };
  if (op >= 8 && (len > 125 || !fin)) return { error: 1002 };
  if (b.length < off + 4 + len) return null;
  const mask = b.subarray(off, off + 4);
  const payload = Buffer.from(b.subarray(off + 4, off + 4 + len));
  for (let i = 0; i < len; i++) payload[i] ^= mask[i & 3];
  return { fin, op, payload, size: off + 4 + len };
}

export class Connection extends EventEmitter {
  #socket;
  #buf = Buffer.alloc(0);
  #parts = null;
  #partsLen = 0;
  open = true;

  constructor(socket, head) {
    super();
    this.#socket = socket;
    socket.setNoDelay?.(true);
    socket.on('data', (d) => this.#data(d));
    socket.on('close', () => this.#gone(1006));
    socket.on('error', () => {}); // 'close' follows
    if (head?.length) queueMicrotask(() => this.#data(head));
  }

  send(text) {
    if (this.open) this.#socket.write(frame(0x1, Buffer.from(String(text), 'utf8')));
  }

  close(code = 1000, reason = '') {
    if (!this.open) return;
    const r = Buffer.from(reason, 'utf8').subarray(0, 120);
    const p = Buffer.alloc(2 + r.length);
    p.writeUInt16BE(code, 0);
    r.copy(p, 2);
    this.#socket.write(frame(0x8, p));
    this.#socket.end();
    setTimeout(() => this.#socket.destroy(), 2000).unref();
    this.#gone(code);
  }

  #gone(code) {
    if (!this.open) return;
    this.open = false;
    this.emit('close', code);
  }

  #data(d) {
    this.#buf = this.#buf.length ? Buffer.concat([this.#buf, d]) : d;
    while (this.open) {
      const f = parse(this.#buf);
      if (!f) return;
      if (f.error) return this.close(f.error);
      this.#buf = this.#buf.subarray(f.size);
      this.#frame(f);
    }
  }

  #frame({ fin, op, payload }) {
    if (op === 0x8) return this.close(payload.length >= 2 ? payload.readUInt16BE(0) : 1000);
    if (op === 0x9) return void (this.open && this.#socket.write(frame(0xa, payload)));
    if (op === 0xa) return;
    if (op === 0x1 || op === 0x2) {
      if (this.#parts) return this.close(1002);
      this.#parts = { op, list: [] };
      this.#partsLen = 0;
    } else if (op !== 0x0 || !this.#parts) {
      return this.close(1002);
    }
    this.#parts.list.push(payload);
    this.#partsLen += payload.length;
    if (this.#partsLen > MAX_MESSAGE) return this.close(1009);
    if (!fin) return;
    const { op: kind, list } = this.#parts;
    this.#parts = null;
    if (kind !== 0x1) return; // binary messages are not part of the protocol; ignore them
    let text;
    try {
      text = utf8.decode(Buffer.concat(list));
    } catch {
      return this.close(1007);
    }
    this.emit('message', text);
  }
}
