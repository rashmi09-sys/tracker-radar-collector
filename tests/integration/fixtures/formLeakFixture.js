/**
 * Controlled Leak Lab-style fixture for FormLeakCollector integration tests.
 *
 * Serves test pages on *.localhost (Chrome resolves these to loopback without DNS) and
 * acts as an INDEPENDENT receiver-side oracle: it records every request that reaches a
 * receiver path, learns each run's synthetic identity from the plaintext cases, and checks
 * the content of every other case with Node's crypto, not with the collector's matcher.
 *
 * Synthetic data only. Listens on 127.0.0.1.
 */
const http = require('http');
const crypto = require('crypto');

const PAGE_SCRIPT = String.raw`
const RUN = new URLSearchParams(location.search).get('run') || 'x';
const P = location.port ? ':' + location.port : '';
const H = (sub) => 'http://' + sub + P;
const hex = async (alg, s) => [...new Uint8Array(await crypto.subtle.digest(alg, new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, '0')).join('');
const b64 = (s) => btoa(s);
const r = (c) => '/r/' + c + '?run=' + RUN;
const email = document.querySelector('#email');
const phone = document.querySelector('#phone');
email && email.addEventListener('blur', async () => {
  const v = email.value; const n = v.trim().toLowerCase();
  fetch(H('tracker.localhost') + r('L1'), { method: 'POST', body: JSON.stringify({ e: v }), mode: 'no-cors' });
  navigator.sendBeacon(H('collect.shop.localhost') + r('L2'), await hex('SHA-256', n));
  new Image().src = H('shop.localhost') + r('L3') + '&em=' + await hex('SHA-256', n);
  new Image().src = H('pixel.localhost') + '/tr?run=' + RUN + '&c=L4&ud%5Bem%5D=' + await hex('SHA-256', n);
  new Image().src = H('tracker.localhost') + r('L5') + '&d=' + encodeURIComponent(b64(v));
  const x = new XMLHttpRequest(); x.open('POST', H('tracker.localhost') + r('L6')); x.send('h=' + await hex('SHA-1', n));
  const ws = new WebSocket('ws://ws.tracker.localhost' + P + '/ws?c=L7&run=' + RUN); ws.onopen = () => ws.send(JSON.stringify({ e: v }));
  fetch(H('shop.localhost') + '/validate?c=N1&run=' + RUN + '&field=email&valid=1');
  fetch(H('tracker.localhost') + r('N2'), { method: 'POST', body: 'event=blur&field=email', mode: 'no-cors' });
});
phone && phone.addEventListener('blur', async () => {
  const v = phone.value; const d = v.replace(/\D/g, ''); const intl = d.length === 10 ? '1' + d : d;
  fetch(H('tracker.localhost') + r('P1'), { method: 'POST', body: 'p=' + encodeURIComponent(v), mode: 'no-cors' });
  navigator.sendBeacon(H('collect.shop.localhost') + r('P2'), await hex('SHA-256', '+' + intl));
});
document.querySelector('form') && document.querySelector('form').addEventListener('submit', () => {
  navigator.sendBeacon(H('tracker.localhost') + r('SUBMIT'), email.value);
});
`;

const FRAME_SCRIPT = String.raw`
const RUN = new URLSearchParams(location.search).get('run') || 'x';
const e = document.querySelector('#femail');
e.addEventListener('blur', () => { fetch('/r/F1?run=' + RUN, { method: 'POST', body: 'email=' + encodeURIComponent(e.value) }); });
`;

/**
 * @param {string} body
 */
function page(body) {
    return `<!doctype html><html><head><meta charset="utf-8"><title>Form leak fixture</title></head><body>${body}</body></html>`;
}

class FormLeakFixture {
    constructor() {
        /** @type {Arrival[]} */
        this.arrivals = [];
        this.server = http.createServer((req, res) => this._handle(req, res));
        this.server.on('upgrade', (req, socket) => this._ws(req, socket));
        /** @type {Set<import('net').Socket>} */
        this.sockets = new Set();
        this.server.on('connection', (sock) => {
            this.sockets.add(sock);
            sock.on('close', () => this.sockets.delete(sock));
        });
        this.port = 0;
    }

    async start() {
        await new Promise((resolve) => {
            this.server.listen(0, '127.0.0.1', () => resolve(null));
        });
        // @ts-ignore AddressInfo
        this.port = this.server.address().port;
        return this;
    }

    stop() {
        // destroy every socket, including upgraded WebSocket ones and stalled /hang requests
        for (const sock of this.sockets) {
            sock.destroy();
        }
        return new Promise((resolve) => {
            this.server.close(() => resolve(null));
        });
    }

    /**
     * @param {string} host
     * @param {string} path
     */
    url(host, path) {
        return `http://${host}:${this.port}${path}`;
    }

    /**
     * @param {http.IncomingMessage} req
     * @param {http.ServerResponse} res
     */
    _handle(req, res) {
        const host = String(req.headers.host || '').replace(/:\d+$/, '');
        const u = new URL(req.url || '/', 'http://x');
        const chunks = /** @type {Buffer[]} */ ([]);
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const body = Buffer.concat(chunks).toString('utf8');
            const cors = { 'access-control-allow-origin': '*' };
            if (u.pathname === '/hang') {
                return; // never answers: navigation timeout test
            }
            if (u.pathname === '/leak' || u.pathname === '/plain' || u.pathname === '/slow') {
                const leaky = u.pathname !== '/plain';
                const frame =
                    u.pathname === '/leak'
                        ? `<iframe src="${this.url('forms.vendor.localhost', '/frame' + u.search)}" width="400" height="80"></iframe>`
                        : '';
                res.writeHead(200, { 'content-type': 'text/html' });
                return res.end(
                    page(
                        `<form action="/subscribe${u.search}" method="post"><label>Email <input id="email" name="email" type="email"></label>
<label>Phone <input id="phone" name="phone" type="tel"></label><button>Subscribe</button></form>${frame}
${leaky ? `<script>${PAGE_SCRIPT}</script>` : ''}${u.pathname === '/slow' ? '<img src="/hang">' : ''}`,
                    ),
                );
            }
            if (u.pathname === '/frame') {
                res.writeHead(200, { 'content-type': 'text/html' });
                return res.end(page(`<label>Card email <input id="femail" type="email"></label><script>${FRAME_SCRIPT}</script>`));
            }
            if (u.pathname.startsWith('/r/') || u.pathname === '/tr' || u.pathname === '/validate' || u.pathname === '/subscribe') {
                const c = u.pathname.startsWith('/r/') ? u.pathname.slice(3) : u.searchParams.get('c') || u.pathname.slice(1).toUpperCase();
                this.arrivals.push({ run: u.searchParams.get('run') || '', caseId: c, host, url: req.url || '', body, transport: 'http' });
                res.writeHead(204, cors);
                return res.end();
            }
            res.writeHead(404, cors);
            res.end();
        });
    }

    /**
     * Minimal WebSocket receiver (RFC 6455 handshake, masked text frames from the client).
     * @param {http.IncomingMessage} req
     * @param {import('stream').Duplex} socket
     */
    _ws(req, socket) {
        const key = String(req.headers['sec-websocket-key'] || '');
        const accept = crypto
            .createHash('sha1')
            .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
            .digest('base64');
        socket.write(
            `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        const u = new URL(req.url || '/', 'http://x');
        const host = String(req.headers.host || '').replace(/:\d+$/, '');
        socket.on('data', (buf) => {
            const opcode = buf[0] & 0x0f;
            if (opcode !== 1) {
                return;
            }
            let len = buf[1] & 0x7f;
            let off = 2;
            if (len === 126) {
                len = buf.readUInt16BE(2);
                off = 4;
            }
            const mask = buf.subarray(off, off + 4);
            const data = Buffer.from(buf.subarray(off + 4, off + 4 + len).map((b, i) => b ^ mask[i % 4]));
            this.arrivals.push({
                run: u.searchParams.get('run') || '',
                caseId: u.searchParams.get('c') || 'WS',
                host,
                url: req.url || '',
                body: data.toString('utf8'),
                transport: 'websocket',
            });
        });
        socket.on('error', () => {});
    }

    /**
     * Ground truth for one run, computed only from what the receivers got.
     * Identity is learned from the plaintext cases (L1: email JSON, P1: phone form field).
     * @param {string} run
     * @returns {{email: string|null, phone: string|null, verified: Set<string>, arrived: Set<string>}}
     */
    groundTruth(run) {
        const A = this.arrivals.filter((a) => a.run === run);
        const l1 = A.find((a) => a.caseId === 'L1');
        const p1 = A.find((a) => a.caseId === 'P1');
        const email = l1 ? JSON.parse(l1.body).e : null;
        const phone = p1 ? decodeURIComponent(p1.body.replace(/^p=/, '').replace(/\+/g, ' ')) : null;
        const H = (/** @type {string} */ alg, /** @type {string} */ s) => crypto.createHash(alg).update(s).digest('hex');
        const n = email ? email.trim().toLowerCase() : '';
        const digits = phone ? phone.replace(/\D/g, '') : '';
        const intl = digits.length === 10 ? '1' + digits : digits;
        /** @type {Object<string, function(Arrival): boolean>} */
        const check = {
            L1: (a) => Boolean(email) && a.body.includes(email),
            L2: (a) => Boolean(email) && a.body === H('sha256', n),
            L3: (a) => Boolean(email) && a.url.includes(H('sha256', n)),
            L4: (a) => Boolean(email) && a.url.includes(H('sha256', n)),
            L5: (a) => Boolean(email) && decodeURIComponent(a.url).includes(Buffer.from(email).toString('base64')),
            L6: (a) => Boolean(email) && a.body === 'h=' + H('sha1', n),
            L7: (a) => Boolean(email) && a.body.includes(email),
            F1: (a) => Boolean(email) && decodeURIComponent(a.body).includes(email),
            P1: (a) => Boolean(phone) && decodeURIComponent(a.body.replace(/\+/g, ' ')).includes(phone),
            P2: (a) => Boolean(phone) && a.body === H('sha256', '+' + intl),
        };
        const verified = new Set(A.filter((a) => check[a.caseId] && check[a.caseId](a)).map((a) => a.caseId));
        return { email, phone, verified, arrived: new Set(A.map((a) => a.caseId)) };
    }
}

module.exports = FormLeakFixture;

/**
 * @typedef Arrival
 * @property {string} run
 * @property {string} caseId
 * @property {string} host
 * @property {string} url
 * @property {string} body
 * @property {'http'|'websocket'} transport
 */
