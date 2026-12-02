const FormLeakCollector = require('../../collectors/FormLeakCollector');
const assert = require('assert');
const crypto = require('crypto');

const PAGE_URL = 'http://shop.localhost:8080/signup';

/**
 * Fake CDP session in the style of RequestCollector.test.js, extended with the
 * few methods FormLeakCollector sends during postLoad.
 * @param {{fields?: string[], frameUrl?: string, postData?: Object<string, string|null>}} opts
 */
function createFakeCDP({ fields = ['email', 'phone'], frameUrl = PAGE_URL, postData = {} } = {}) {
    /** @type {Array<{name: string, callback: function}>} */
    const listeners = [];
    /** @type {Array<{method: string, params: any}>} */
    const sent = [];
    const session = {
        send: (/** @type {string} */ method, /** @type {any} */ params) => {
            sent.push({ method, params });
            switch (method) {
                case 'Page.getFrameTree':
                    return Promise.resolve({ frameTree: { frame: { id: 'F1', url: frameUrl }, childFrames: [] } });
                case 'Page.createIsolatedWorld':
                    return Promise.resolve({ executionContextId: 7 });
                case 'Runtime.evaluate':
                    if (String(params.expression).includes('__trcFormLeakFields = ')) {
                        return Promise.resolve({ result: { value: JSON.stringify(fields) } });
                    }
                    if (String(params.expression).includes('document.activeElement === el')) {
                        return Promise.resolve({ result: { value: true } });
                    }
                    return Promise.resolve({ result: { value: 0 } });
                case 'Network.getRequestPostData':
                    if (postData[params.requestId] === null) {
                        return Promise.reject(new Error('No post data available for the request'));
                    }
                    return Promise.resolve({ postData: postData[params.requestId] });
                default:
                    return Promise.resolve();
            }
        },
        on: (/** @type {string} */ name, /** @type {function} */ callback) => {
            listeners.push({ name, callback });
        },
    };
    const emit = (/** @type {string} */ name, /** @type {any} */ ev) =>
        listeners.filter((l) => l.name === name).forEach((l) => l.callback(ev));
    return { session, sent, listeners, emit };
}

let nextId = 1;
/**
 * @param {string} url
 * @param {{method?: string, postData?: string, hasPostData?: boolean, headers?: Object<string,string>, type?: string}} o
 */
function request(url, o = {}) {
    return {
        requestId: String(nextId++),
        type: o.type || 'Fetch',
        request: { url, method: o.method || 'GET', headers: o.headers || {}, postData: o.postData, hasPostData: o.hasPostData },
    };
}
const sha256 = (/** @type {string} */ s) => crypto.createHash('sha256').update(s).digest('hex');

async function testDisabledByDefault() {
    const c = new FormLeakCollector();
    // @ts-ignore partial options
    c.init({ log: () => {}, collectorFlags: {} });
    const { session, listeners, sent } = createFakeCDP();
    // @ts-ignore fake session
    await c.addTarget(session, { type: 'page', url: PAGE_URL });
    await c.postLoad();
    assert.strictEqual(listeners.length, 0, 'no listeners when not opted in');
    assert.strictEqual(sent.length, 0, 'no CDP commands when not opted in');
    assert.deepStrictEqual(await c.getData({ finalUrl: PAGE_URL }), { status: 'disabled' });
}

async function testUnauthorisedHost() {
    const c = new FormLeakCollector();
    // @ts-ignore partial options
    c.init({ log: () => {}, collectorFlags: { formLeak: { enabled: true, allowedHosts: ['other.localhost'], settleMs: 0 } } });
    const { session, sent } = createFakeCDP();
    // @ts-ignore fake session
    await c.addTarget(session, { type: 'page', url: PAGE_URL });
    await c.postLoad();
    const data = await c.getData({ finalUrl: PAGE_URL });
    assert.strictEqual(data.status, 'unauthorised-host');
    assert.strictEqual(sent.filter((s) => s.method === 'Input.dispatchKeyEvent').length, 0, 'nothing typed on an unauthorised host');
    assert.strictEqual(sent.filter((s) => s.method === 'Page.createIsolatedWorld').length, 0, 'no script run on an unauthorised host');
}

async function testDetectionClassificationAndPrivacy() {
    const c = new FormLeakCollector();
    // @ts-ignore partial options
    c.init({ log: () => {}, collectorFlags: { formLeak: { enabled: true, settleMs: 0, trackerDomains: ['pixel.localhost'] } } });
    const fake = createFakeCDP({ postData: { 'pd-ok': '', 'pd-missing': null } });
    // @ts-ignore fake session
    await c.addTarget(fake.session, { type: 'page', url: PAGE_URL });

    const before = request('http://tracker.localhost:8080/r/early', { method: 'POST', postData: '{"t":1}' });
    fake.emit('Network.requestWillBeSent', before);
    await c.postLoad();

    // The collector's own synthetic identity (in-memory; read here only to build test traffic).
    // @ts-ignore private field
    const { email, phone } = c._identity;
    const norm = email.toLowerCase();
    const digits = '1' + phone.replace(/\D/g, '');

    // typed with trusted key events, never Enter, never a click
    const keys = fake.sent.filter((s) => s.method === 'Input.dispatchKeyEvent');
    assert.strictEqual(keys.filter((k) => k.params.type === 'keyDown').length, email.length + phone.length, 'one keyDown per character');
    assert(!keys.some((k) => k.params.key === 'Enter'), 'never presses Enter');
    assert(!fake.sent.some((s) => s.method === 'Input.dispatchMouseEvent'), 'never clicks');
    assert(!fake.sent.some((s) => /submit\(\)|requestSubmit/.test(String(s.params && s.params.expression))), 'never submits');

    const R = (/** @type {any} */ r) => fake.emit('Network.requestWillBeSent', r);
    R(request('http://tracker.localhost:8080/r/S1', { method: 'POST', postData: JSON.stringify({ e: email }) })); // cross-site plaintext
    R(request(`http://collect.shop.localhost:8080/r/S2?h=${sha256(norm)}&session=abc`)); // same-site hashed
    R(request(`http://shop.localhost:8080/r/S3?em=${sha256(norm)}`, { type: 'Image' })); // same-origin hashed
    R(request(`http://pixel.localhost:8080/tr?ud%5Bem%5D=${sha256(norm)}`, { type: 'Image' })); // listed tracker
    R(request(`http://tracker.localhost:8080/p/${Buffer.from(email).toString('base64url')}`)); // identifier in path
    R(request('http://tracker.localhost:8080/r/S8', { method: 'POST', postData: `p=${digits}` })); // phone
    const ok = request('http://tracker.localhost:8080/r/big', { method: 'POST', hasPostData: true });
    ok.requestId = 'pd-ok';
    R(ok); // body fetched lazily (empty)
    const missing = request('http://tracker.localhost:8080/r/blob', { method: 'POST', hasPostData: true });
    missing.requestId = 'pd-missing';
    R(missing); // body unavailable
    R(request('http://shop.localhost:8080/validate?field=email&valid=1')); // control without the value
    R(request('http://unrelated.localhost:8080/r/x', { method: 'POST', postData: 'e=someone.else%40example.com' })); // negative control

    fake.emit('Network.webSocketCreated', { requestId: 'ws1', url: 'ws://ws.tracker.localhost:8080/s' });
    fake.emit('Network.webSocketFrameSent', { requestId: 'ws1', response: { opcode: 1, payloadData: JSON.stringify({ p: phone }) } });
    fake.emit('Network.webSocketFrameSent', { requestId: 'ws1', response: { opcode: 2, payloadData: 'AAEC' } });

    const data = await c.getData({ finalUrl: PAGE_URL });
    assert.strictEqual(data.status, 'completed');
    assert.deepStrictEqual(data.fieldsFilled, { email: 1, phone: 1 });
    const F = /** @type {import('../../collectors/FormLeakCollector').FormLeakFinding[]} */ (data.findings);
    const at = (/** @type {string} */ part) => F.filter((f) => f.receiver.includes(part));

    assert.strictEqual(F.length, 7, `7 findings expected, got ${F.length}: ${JSON.stringify(F.map((f) => f.receiver))}`);
    assert.strictEqual(at('tracker.localhost:8080/r/S1')[0].relation, 'cross-site');
    assert.strictEqual(at('collect.shop.localhost')[0].relation, 'same-site');
    assert.strictEqual(at('collect.shop.localhost')[0].queryRemoved, true);
    assert.strictEqual(at('//shop.localhost:8080/r/S3')[0].relation, 'same-origin');
    assert.deepStrictEqual(at('//shop.localhost:8080/r/S3')[0].transforms, ['sha256-hex(norm)']);
    assert.strictEqual(at('pixel.localhost')[0].knownTracker, true);
    assert.strictEqual(at('tracker.localhost:8080/r/S1')[0].knownTracker, false);
    assert.strictEqual(at('/[redacted]').length, 1, 'path carrying the identifier is redacted');
    assert.strictEqual(at('/r/S8')[0].identifier, 'phone');
    const ws = F.filter((f) => f.transport === 'websocket');
    assert.strictEqual(ws.length, 1);
    assert.strictEqual(ws[0].relation, 'cross-site');
    assert(F.every((f) => f.phase === 'after-fill' && f.evidence === 'identifier-transmitted'));
    assert(
        !F.some((f) => f.receiver.includes('validate') || f.receiver.includes('unrelated') || f.receiver.includes('early')),
        'no false positives',
    );
    assert.strictEqual(data.requestBodiesUnavailable, 1, 'missing post data is reported, not ignored');
    assert.deepStrictEqual(data.unsupported, ['websocket-binary-frame']);

    // privacy: no identifier, normal form, hash or encoding in the output
    const out = JSON.stringify(data).toLowerCase();
    for (const needle of [
        norm,
        encodeURIComponent(norm),
        digits,
        phone.toLowerCase(),
        sha256(norm),
        Buffer.from(email).toString('base64url').toLowerCase(),
        'session=abc',
    ]) {
        assert(!out.includes(needle.toLowerCase()), `output does not contain ${needle.slice(0, 6)}…`);
    }
}

async function testConcurrentInstancesAreIsolated() {
    const make = () => {
        const c = new FormLeakCollector();
        // @ts-ignore partial options
        c.init({ log: () => {}, collectorFlags: { formLeak: { enabled: true, settleMs: 0 } } });
        return c;
    };
    const a = make();
    const b = make();
    const fa = createFakeCDP();
    const fb = createFakeCDP();
    // @ts-ignore fake session
    await Promise.all([a.addTarget(fa.session, { type: 'page', url: PAGE_URL }), b.addTarget(fb.session, { type: 'page', url: PAGE_URL })]);
    await Promise.all([a.postLoad(), b.postLoad()]);
    // @ts-ignore private field
    assert.notStrictEqual(a._identity.email, b._identity.email, 'each crawl has its own identity');
    // @ts-ignore private field
    const aEmail = a._identity.email;
    // A's value appears in B's traffic (e.g. a shared receiver echoing it): B must not report it as its own.
    fb.emit('Network.requestWillBeSent', request('http://tracker.localhost:8080/r/x', { method: 'POST', postData: aEmail }));
    fa.emit('Network.requestWillBeSent', request('http://tracker.localhost:8080/r/x', { method: 'POST', postData: aEmail }));
    const [da, db] = await Promise.all([a.getData({ finalUrl: PAGE_URL }), b.getData({ finalUrl: PAGE_URL })]);
    assert.strictEqual(da.findings?.length, 1);
    assert.strictEqual(db.findings?.length, 0);
}

async function testRecordLimit() {
    const c = new FormLeakCollector();
    // @ts-ignore partial options
    c.init({ log: () => {}, collectorFlags: { formLeak: { enabled: true, settleMs: 0 } } });
    const fake = createFakeCDP({ fields: [] });
    // @ts-ignore fake session
    await c.addTarget(fake.session, { type: 'page', url: PAGE_URL });
    for (let i = 0; i < 5005; i++) {
        fake.emit('Network.requestWillBeSent', request(`http://shop.localhost:8080/a/${i}`));
    }
    await c.postLoad();
    const data = await c.getData({ finalUrl: PAGE_URL });
    assert.strictEqual(data.status, 'no-fields');
    assert.strictEqual(data.requestsObserved, 5000);
    assert.strictEqual(data.requestsDropped, 5);
    assert(data.unsupported?.includes('record-limit-reached'), 'overflow is reported as a failure state');
}

async function main() {
    await testDisabledByDefault();
    await testUnauthorisedHost();
    await testDetectionClassificationAndPrivacy();
    await testConcurrentInstancesAreIsolated();
    await testRecordLimit();
}

main();
