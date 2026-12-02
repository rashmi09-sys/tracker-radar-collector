/**
 * @fileoverview Identifier matcher for FormLeakCollector.
 *
 * Ported from the Form Guard research prototype (packages/matcher, Apache-2.0,
 * https://github.com/rashmi09-sys/form-guard). Given a synthetic email address or
 * phone number, it builds a finite, published set of recognised transformations
 * (plain, URL-encoded, base64/base64url, sha256/sha1/md5 as hex/base64) and scans
 * outgoing request data for any of them, also after URL-decoding and base64-decoding.
 *
 * Privacy rule: nothing returned by this module contains an identifier or a
 * variant of one. Matches carry only the field kind, the transformation name and
 * the location (url/body/header) where it was found.
 *
 * Coverage note: Leaky Forms (Senol et al., USENIX Security 2022) detects a broader
 * set of transformations (e.g. sha3, sha512, salted hashes, rot13, zlib, lzstring,
 * custom maps, up to three nested layers). This matcher is deliberately narrower.
 */
const crypto = require('crypto');

const MIN_PHONE_DIGITS = 7;
const HASHES = ['sha256', 'sha1', 'md5'];

/**
 * @param {string} value
 * @param {IdentifierKind} kind
 * @returns {boolean}
 */
function isProtectable(value, kind) {
    const v = value.trim();
    if (kind === 'email') {
        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
    }
    return v.replace(/\D/g, '').length >= MIN_PHONE_DIGITS;
}

/**
 * Normal forms of a value. Keys are stable names used in transform labels.
 * @param {string} value
 * @param {IdentifierKind} kind
 * @param {string} defaultCountry
 * @returns {Object<string, string>}
 */
function normalise(value, kind, defaultCountry = '1') {
    /** @type {Object<string, string>} */
    const out = { raw: value };
    const t = value.trim();
    if (kind === 'email') {
        out.trim = t;
        out.norm = t.toLowerCase();
    } else {
        const digits = t.replace(/\D/g, '');
        out.digits = digits;
        const intl =
            t.startsWith('+') || t.startsWith('00') ? digits.replace(/^00/, '') : digits.length === 10 ? defaultCountry + digits : digits;
        out.norm = intl;
        out.e164 = '+' + intl;
        out.national = intl.length > 10 ? intl.slice(-10) : digits;
    }
    return out;
}

/**
 * @param {string|Buffer} s
 */
function b64(s) {
    return Buffer.from(s).toString('base64');
}
/**
 * @param {string|Buffer} s
 */
function b64url(s) {
    return Buffer.from(s).toString('base64url');
}

/**
 * The published, finite list of recognised transformations of one value.
 * @param {string} value
 * @param {IdentifierKind} kind
 * @param {string} defaultCountry
 * @returns {Variant[]}
 */
function variants(value, kind, defaultCountry = '1') {
    const forms = normalise(value, kind, defaultCountry);
    /** @type {Map<string, Variant>} */
    const seen = new Map();
    /**
     * @param {string} needle
     * @param {string} transform
     * @param {boolean} caseInsensitive
     */
    const add = (needle, transform, caseInsensitive) => {
        if (!needle || needle.length < 6) {
            return;
        }
        const key = (caseInsensitive ? needle.toLowerCase() : needle) + '\u0000' + caseInsensitive;
        if (!seen.has(key)) {
            seen.set(key, { needle: caseInsensitive ? needle.toLowerCase() : needle, transform, caseInsensitive });
        }
    };
    for (const [name, s] of Object.entries(forms)) {
        if (kind === 'phone' && name === 'raw') {
            continue;
        }
        add(s, `plain(${name})`, kind === 'email');
        add(encodeURIComponent(s), `url(${name})`, kind === 'email');
        add(b64(s), `base64(${name})`, false);
        add(b64url(s), `base64url(${name})`, false);
    }
    if (kind === 'phone') {
        add(forms.raw.trim(), 'plain(raw)', false);
        add(encodeURIComponent(forms.raw.trim()), 'url(raw)', false);
    }
    /** @type {Object<string, string>} */
    const hashInputs = kind === 'email' ? { norm: forms.norm } : { norm: forms.norm, e164: forms.e164 };
    for (const [name, s] of Object.entries(hashInputs)) {
        for (const h of HASHES) {
            const d = crypto.createHash(h).update(s).digest();
            add(d.toString('hex'), `${h}-hex(${name})`, true);
            add(d.toString('base64'), `${h}-base64(${name})`, false);
            add(d.toString('base64url'), `${h}-base64url(${name})`, false);
            add(encodeURIComponent(d.toString('base64')), `${h}-base64-url(${name})`, false);
            add(b64(d.toString('hex')), `base64(${h}-hex(${name}))`, false);
        }
    }
    return [...seen.values()];
}

/**
 * @param {string} fieldId
 * @param {string} value
 * @param {IdentifierKind} kind
 * @param {string} defaultCountry
 * @returns {ProtectedEntry|null}
 */
function protect(fieldId, value, kind, defaultCountry = '1') {
    if (!isProtectable(value, kind)) {
        return null;
    }
    return { fieldId, kind, variants: variants(value, kind, defaultCountry) };
}

/**
 * @param {string} s
 */
function safeDecodeURI(s) {
    try {
        return decodeURIComponent(s.replace(/\+/g, ' '));
    } catch {
        return s;
    }
}

/**
 * Builds a lookup index for a set of entries. Indexes are owned by the caller
 * (one per collector instance), so concurrent crawls never share state.
 * @param {ProtectedEntry[]} entries
 * @returns {MatcherIndex}
 */
function buildIndex(entries) {
    /** @type {MatcherIndex} */
    const idx = { ci: new Map(), cs: new Map(), phone: new Map(), hexLens: new Set(), csLens: new Set() };
    /**
     * @param {Map<string, Hit[]>} m
     * @param {string} k
     * @param {Hit} h
     */
    const push = (m, k, h) => {
        const a = m.get(k);
        if (a) {
            a.push(h);
        } else {
            m.set(k, [h]);
        }
    };
    for (const e of entries) {
        for (const v of e.variants) {
            const h = { fieldId: e.fieldId, kind: e.kind, transform: v.transform };
            if (v.caseInsensitive) {
                push(idx.ci, v.needle, h);
                if (/^[0-9a-f]+$/.test(v.needle)) {
                    idx.hexLens.add(v.needle.length);
                }
            } else {
                push(idx.cs, v.needle, h);
                const np = v.needle.replace(/=+$/, '');
                push(idx.cs, np, h);
                idx.csLens.add(v.needle.length);
                idx.csLens.add(np.length);
            }
        }
        if (e.kind === 'phone') {
            for (const v of e.variants) {
                if (/^\+?\d+$/.test(v.needle)) {
                    push(idx.phone, v.needle.replace(/\D/g, ''), { fieldId: e.fieldId, kind: 'phone', transform: v.transform });
                }
            }
        }
    }
    return idx;
}

const LOCAL_CH = /[A-Za-z0-9._%+-]/;
const DOMAIN_CH = /[A-Za-z0-9.-]/;
/**
 * Email candidates, found from each '@' outwards (linear time).
 * @param {string} text
 * @returns {string[]}
 */
function emailCandidates(text) {
    const out = [];
    let at = text.indexOf('@');
    while (at !== -1) {
        let a = at;
        while (a > 0 && at - a < 128 && LOCAL_CH.test(text[a - 1])) {
            a--;
        }
        let b = at + 1;
        while (b < text.length && b - at < 256 && DOMAIN_CH.test(text[b])) {
            b++;
        }
        if (a < at && b > at + 3) {
            out.push(text.slice(a, b).replace(/\.+$/, ''));
        }
        at = text.indexOf('@', at + 1);
    }
    return out;
}

const HEX = new Uint8Array(128);
const DIG = new Uint8Array(128);
const PHONE_SEP = new Uint8Array(128);
const B64 = new Uint8Array(128);
for (const c of '0123456789abcdefABCDEF') {
    HEX[c.charCodeAt(0)] = 1;
}
for (const c of '0123456789') {
    DIG[c.charCodeAt(0)] = 1;
}
for (const c of ' ().-') {
    PHONE_SEP[c.charCodeAt(0)] = 1;
}
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-') {
    B64[c.charCodeAt(0)] = 1;
}

/**
 * Maximal runs of characters in `table` with length >= min (single pass, no backtracking).
 * @param {string} text
 * @param {Uint8Array} bytes
 * @param {Uint8Array} table
 * @param {number} min
 * @param {boolean} pad include up to two trailing '='
 * @returns {string[]}
 */
function runs(text, bytes, table, min, pad = false) {
    const out = [];
    const n = bytes.length;
    let i = 0;
    while (i < n) {
        if (bytes[i] < 128 && table[bytes[i]] === 1) {
            let j = i + 1;
            while (j < n && bytes[j] < 128 && table[bytes[j]] === 1) {
                j++;
            }
            let e = j;
            if (pad && e < n && bytes[e] === 61) {
                e++;
                if (e < n && bytes[e] === 61) {
                    e++;
                }
            }
            if (j - i >= min) {
                out.push(text.slice(i, e));
            }
            i = j + 1;
        } else {
            i++;
        }
    }
    return out;
}

/**
 * Phone-shaped runs (digits with optional " ().-" separators); returns digits only.
 * @param {string} text
 * @param {Uint8Array} bytes
 * @returns {string[]}
 */
function phoneRuns(text, bytes) {
    const out = [];
    const n = bytes.length;
    let i = 0;
    while (i < n) {
        const c = bytes[i];
        if (c < 128 && DIG[c]) {
            let j = i;
            let count = 0;
            let lastDigit = i;
            while (j < n) {
                const d = bytes[j];
                if (d < 128 && DIG[d]) {
                    count++;
                    lastDigit = j;
                    j++;
                } else if (d < 128 && PHONE_SEP[d] && j - lastDigit <= 2) {
                    j++;
                } else {
                    break;
                }
            }
            if (count >= 7 && count <= 15) {
                out.push(text.slice(i, lastDigit + 1).replace(/\D/g, ''));
            }
            i = lastDigit + 1;
        } else {
            i++;
        }
    }
    return out;
}

const MAX_DECODE = 8192;
const MAX_LAYERS = 10;
const BROWSER_HEADERS =
    /^(accept|accept-language|accept-encoding|user-agent|sec-[a-z-]+|content-type|content-length|origin|host|upgrade-insecure-requests|cache-control|pragma|connection|priority|dnt)$/i;

/**
 * @param {string} text
 * @param {MatchLocation} location
 * @param {DecodedLayer} decodedLayer
 * @param {MatcherIndex} idx
 * @param {Map<string, Match>} out
 * @param {string[]=} decodedOut
 */
function scanLayer(text, location, decodedLayer, idx, out, decodedOut) {
    /**
     * @param {Hit[]|undefined} hits
     */
    const add = (hits) => {
        if (!hits) {
            return;
        }
        for (const h of hits) {
            const k = `${h.fieldId}|${h.transform}|${location}`;
            if (!out.has(k)) {
                out.set(k, { fieldId: h.fieldId, kind: h.kind, transform: h.transform, location, decodedLayer });
            }
        }
    };
    if (idx.ci.size) {
        for (const cand of emailCandidates(text)) {
            const t = cand.toLowerCase();
            add(idx.ci.get(t));
            const at = t.indexOf('@');
            for (let i = t.length - 1; i > at + 3; i--) {
                if (t[i] === '.') {
                    add(idx.ci.get(t.slice(0, i)));
                }
            }
            const lp = t.slice(0, at);
            for (let i = 0; i < lp.length; i++) {
                if ('._%+-'.includes(lp[i])) {
                    add(idx.ci.get(t.slice(i + 1)));
                }
            }
        }
    }
    const bytes = Buffer.from(text, 'latin1');
    for (const tok of runs(text, bytes, B64, 8, true)) {
        if (idx.ci.size && tok.length >= 32) {
            let i = 0;
            while (i < tok.length) {
                const c = tok.charCodeAt(i);
                if (c < 128 && HEX[c]) {
                    let j = i + 1;
                    while (j < tok.length) {
                        const d = tok.charCodeAt(j);
                        if (d < 128 && HEX[d]) {
                            j++;
                        } else {
                            break;
                        }
                    }
                    if (j - i >= 32) {
                        const t = tok.slice(i, j).toLowerCase();
                        if (idx.hexLens.has(t.length)) {
                            add(idx.ci.get(t));
                        } else if (t.length <= 4096) {
                            for (const L of idx.hexLens) {
                                for (let k = 0; k + L <= t.length; k++) {
                                    add(idx.ci.get(t.slice(k, k + L)));
                                }
                            }
                        }
                    }
                    i = j;
                } else {
                    i++;
                }
            }
        }
        if (idx.cs.size) {
            const L = idx.csLens;
            const n = tok.length;
            const pad = tok.charCodeAt(n - 1) === 61 ? (tok.charCodeAt(n - 2) === 61 ? 2 : 1) : 0;
            if (L.has(n)) {
                add(idx.cs.get(tok));
            }
            if (pad && L.has(n - pad)) {
                add(idx.cs.get(tok.slice(0, n - pad)));
            }
            for (let i = 0; i < n; i++) {
                const c = tok.charCodeAt(i);
                if (c === 47 || c === 95 || c === 45) {
                    const m = n - i - 1;
                    if (L.has(m)) {
                        add(idx.cs.get(tok.slice(i + 1)));
                    }
                    if (pad && L.has(m - pad)) {
                        add(idx.cs.get(tok.slice(i + 1, n - pad)));
                    }
                }
            }
        }
        if (decodedOut && tok.length >= 16 && tok.length <= MAX_DECODE) {
            const dec = Buffer.from(tok.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
            if (dec.length >= 6 && /^[\x20-\x7e\s]+$/.test(dec)) {
                decodedOut.push(dec);
            }
        }
    }
    if (idx.phone.size) {
        for (const d of phoneRuns(text, bytes)) {
            add(idx.phone.get(d));
            if (d.length > 10) {
                add(idx.phone.get(d.slice(-10)));
            }
        }
    }
}

/**
 * Scans one request against an index. Pure and synchronous. Returns every match.
 * @param {RequestView} req
 * @param {MatcherIndex} idx
 * @returns {Match[]}
 */
function scan(req, idx) {
    /** @type {Map<string, Match>} */
    const out = new Map();
    /**
     * @param {string|null|undefined} text
     * @param {MatchLocation} location
     */
    const doLayers = (text, location) => {
        if (!text) {
            return;
        }
        const seen = new Set();
        /** @type {Array<{t: string, layer: DecodedLayer, b64: boolean}>} */
        const queue = [{ t: text, layer: 'none', b64: true }];
        while (queue.length && seen.size < MAX_LAYERS) {
            const item = queue.shift();
            if (!item || seen.has(item.t)) {
                continue;
            }
            seen.add(item.t);
            /** @type {string[]} */
            const decoded = [];
            scanLayer(item.t, location, item.layer, idx, out, item.b64 ? decoded : undefined);
            if (item.t.includes('%') || item.t.includes('+')) {
                const u = safeDecodeURI(item.t);
                let u2 = item.t;
                try {
                    u2 = decodeURIComponent(item.t);
                } catch {
                    // malformed escape sequence
                }
                for (const x of [u2, u]) {
                    if (x !== item.t && !seen.has(x)) {
                        queue.push({ t: x, layer: item.layer === 'base64' ? 'base64' : 'url', b64: item.b64 });
                    }
                }
            }
            for (const d of decoded) {
                if (!seen.has(d)) {
                    queue.push({ t: d, layer: 'base64', b64: false });
                }
            }
        }
    };
    doLayers(req.url, 'url');
    doLayers(req.body, 'body');
    if (req.headers) {
        for (const [k, v] of Object.entries(req.headers)) {
            if (!BROWSER_HEADERS.test(k)) {
                doLayers(String(v), 'header');
            }
        }
    }
    return [...out.values()];
}

module.exports = {
    isProtectable,
    normalise,
    variants,
    protect,
    buildIndex,
    scan,
};

/**
 * @typedef {'email'|'phone'} IdentifierKind
 * @typedef {'url'|'body'|'header'} MatchLocation
 * @typedef {'none'|'url'|'base64'} DecodedLayer
 */
/**
 * @typedef Variant
 * @property {string} needle string searched for (never logged or returned)
 * @property {string} transform e.g. "sha256-hex(norm)"
 * @property {boolean} caseInsensitive
 */
/**
 * @typedef ProtectedEntry
 * @property {string} fieldId
 * @property {IdentifierKind} kind
 * @property {Variant[]} variants
 */
/**
 * @typedef Match
 * @property {string} fieldId
 * @property {IdentifierKind} kind
 * @property {string} transform
 * @property {MatchLocation} location
 * @property {DecodedLayer} decodedLayer
 */
/**
 * @typedef Hit
 * @property {string} fieldId
 * @property {IdentifierKind} kind
 * @property {string} transform
 */
/**
 * @typedef MatcherIndex
 * @property {Map<string, Hit[]>} ci
 * @property {Map<string, Hit[]>} cs
 * @property {Map<string, Hit[]>} phone
 * @property {Set<number>} hexLens
 * @property {Set<number>} csLens
 */
/**
 * @typedef RequestView
 * @property {string} url
 * @property {string=} body
 * @property {Object<string, string>=} headers
 */
