const assert = require('assert');
const crypto = require('crypto');
const { protect, buildIndex, scan, isProtectable } = require('../../collectors/FormLeak/matcher');
const { classifyReceiver, hostAllowed } = require('../../collectors/FormLeak/receivers');
const { createSyntheticIdentity } = require('../../collectors/FormLeak/synthetic');

const EMAIL = 'Trc.FormLeak+a1b2c3@Example.com';
const PHONE = '(415) 555-0142';
const sha = (/** @type {string} */ alg, /** @type {string} */ s) => crypto.createHash(alg).update(s).digest('hex');
const b64 = (/** @type {string} */ s) => Buffer.from(s).toString('base64');

const entries = /** @type {import('../../collectors/FormLeak/matcher').ProtectedEntry[]} */ ([
    protect('email', EMAIL, 'email'),
    protect('phone', PHONE, 'phone'),
]);
const idx = buildIndex(entries);
const kinds = (/** @type {import('../../collectors/FormLeak/matcher').RequestView} */ req) =>
    [...new Set(scan(req, idx).map((m) => m.kind))].sort().join(',');

// positive cases: [description, request, expected kinds]
/** @type {Array<[string, import('../../collectors/FormLeak/matcher').RequestView, string]>} */
const positives = [
    ['plain email in query', { url: `https://t.example/c?e=${encodeURIComponent(EMAIL)}` }, 'email'],
    ['lower-cased email in JSON body', { url: 'https://t.example/c', body: JSON.stringify({ e: EMAIL.toLowerCase() }) }, 'email'],
    ['base64 email in body', { url: 'https://t.example/c', body: `d=${b64(EMAIL)}` }, 'email'],
    ['sha256 hex of normalised email', { url: `https://t.example/c?h=${sha('sha256', EMAIL.toLowerCase())}` }, 'email'],
    ['sha256 hex upper case', { url: `https://t.example/c?h=${sha('sha256', EMAIL.toLowerCase()).toUpperCase()}` }, 'email'],
    ['sha1 hex of normalised email', { url: 'https://t.example/c', body: sha('sha1', EMAIL.toLowerCase()) }, 'email'],
    ['md5 hex of normalised email', { url: 'https://t.example/c', body: `m=${sha('md5', EMAIL.toLowerCase())}` }, 'email'],
    ['Meta-style ud[em]', { url: `https://t.example/tr?ud%5Bem%5D=${sha('sha256', EMAIL.toLowerCase())}` }, 'email'],
    ['email in a custom header', { url: 'https://t.example/c', headers: { 'x-user': EMAIL } }, 'email'],
    ['phone digits with country code', { url: 'https://t.example/c?p=14155550142' }, 'phone'],
    ['phone E.164 url-encoded', { url: `https://t.example/c?p=${encodeURIComponent('+14155550142')}` }, 'phone'],
    ['phone as typed', { url: 'https://t.example/c', body: JSON.stringify({ p: PHONE }) }, 'phone'],
    ['phone sha256 of digits', { url: `https://t.example/c?ph=${sha('sha256', '14155550142')}` }, 'phone'],
    ['phone sha256 of E.164', { url: `https://t.example/c?ph=${sha('sha256', '+14155550142')}` }, 'phone'],
    ['both in one request', { url: `https://t.example/c?e=${encodeURIComponent(EMAIL)}&p=14155550142` }, 'email,phone'],
];
for (const [desc, req, want] of positives) {
    assert.strictEqual(kinds(req), want, `detects: ${desc}`);
}

// negative controls and documented out-of-scope transformations
/** @type {Array<[string, import('../../collectors/FormLeak/matcher').RequestView]>} */
const negatives = [
    ['different email', { url: 'https://t.example/c?e=someone.else%40example.com' }],
    ['unrelated sha256', { url: `https://t.example/c?h=${sha('sha256', 'unrelated')}` }],
    ['prefix of the email (partial keystrokes)', { url: 'https://t.example/c?e=trc.formleak' }],
    ['short digit run', { url: 'https://t.example/c?n=555014' }],
    ['salted sha256 (out of scope)', { url: `https://t.example/c?h=${sha('sha256', 'salt' + EMAIL.toLowerCase())}` }],
    ['rot13 (out of scope)', { url: 'https://t.example/c?e=gep.sbezyrnx%2Bn1o2p3%40rknzcyr.pbz' }],
    ['browser-controlled header ignored', { url: 'https://t.example/c', headers: { 'user-agent': EMAIL } }],
    ['validation ping without the value', { url: 'https://shop.example/validate?field=email&valid=1' }],
];
for (const [desc, req] of negatives) {
    assert.strictEqual(kinds(req), '', `no match: ${desc}`);
}

// matches never carry the identifier or any variant of it
const all = scan({ url: `https://t.example/c?e=${encodeURIComponent(EMAIL)}&h=${sha('sha256', EMAIL.toLowerCase())}&p=14155550142` }, idx);
const serialised = JSON.stringify(all);
for (const e of entries) {
    for (const v of e.variants) {
        assert(!serialised.toLowerCase().includes(v.needle.toLowerCase()), `match output does not contain variant ${v.transform}`);
    }
}

assert(!isProtectable('not-an-email', 'email'), 'non-email rejected');
assert(!isProtectable('12345', 'phone'), 'too-short phone rejected');

// receiver classification (public suffix list via tldts)
const page = 'https://shop.example.co.uk/signup';
assert.strictEqual(classifyReceiver(page, 'https://shop.example.co.uk/api', null)?.relation, 'same-origin');
assert.strictEqual(classifyReceiver(page, 'https://collect.example.co.uk/c', null)?.relation, 'same-site');
assert.strictEqual(
    classifyReceiver(page, 'https://shop.example.co.uk:8443/c', null)?.relation,
    'same-site',
    'different port = different origin',
);
assert.strictEqual(classifyReceiver(page, 'https://other.co.uk/c', null)?.relation, 'cross-site', 'co.uk is a public suffix');
assert.strictEqual(classifyReceiver(page, 'wss://shop.example.co.uk/ws', null)?.relation, 'same-origin', 'wss on the same host:port');
assert.strictEqual(classifyReceiver(page, 'https://px.tracker.example/c', null)?.knownTracker, null, 'unknown without a list');
assert.strictEqual(classifyReceiver(page, 'https://px.tracker.example/c', ['tracker.example'])?.knownTracker, true);
assert.strictEqual(
    classifyReceiver(page, 'https://nottracker.example/c', ['tracker.example'])?.knownTracker,
    false,
    'suffix match is label-aligned',
);
assert.strictEqual(classifyReceiver('not a url', 'https://x.example/', null), null);

assert(hostAllowed('shop.localhost', ['*.localhost']));
assert(!hostAllowed('localhost.evil.example', ['*.localhost']), 'wildcard anchored at the end');
assert(!hostAllowed('example.com', ['localhost', '*.localhost', '*.test']));

// synthetic identities: reserved ranges, unique per call
const ids = new Set();
for (let i = 0; i < 200; i++) {
    const id = createSyntheticIdentity();
    assert(/^trc\.formleak\+[0-9a-f]{12}@example\.com$/.test(id.email), 'reserved example.com address');
    assert(/^\([2-9]\d\d\) 555-01\d\d$/.test(id.phone), 'fictional 555-01xx number');
    ids.add(id.email);
}
assert.strictEqual(ids.size, 200, 'identities are unique');
