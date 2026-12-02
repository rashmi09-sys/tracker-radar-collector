const BaseCollector = require('./BaseCollector');
const { protect, buildIndex, scan } = require('./FormLeak/matcher');
const { classifyReceiver, hostAllowed } = require('./FormLeak/receivers');
const { createSyntheticIdentity } = require('./FormLeak/synthetic');

/**
 * FormLeakCollector: detects disclosure of typed email addresses and phone numbers
 * BEFORE a form is submitted.
 *
 * Active interaction is opt-in and gated:
 *   - nothing is typed unless collectorFlags.formLeak.enabled === true, and
 *   - only into frames whose host matches collectorFlags.formLeak.allowedHosts
 *     (default: loopback test hosts only).
 * Values are unique synthetic identities generated per collector instance.
 * The collector never submits a form, never presses Enter and never clicks.
 *
 * Request bodies and identifier variants are processed in memory only. Output never
 * contains identifiers, their hashes, request bodies or query strings.
 *
 * Prior work: Senol et al., "Leaky Forms", USENIX Security 2022 (a fork of an older
 * version of this crawler). See docs in the fork for what differs.
 */

const WORLD_NAME = 'trc-form-leak';
const DEFAULT_ALLOWED_HOSTS = ['localhost', '*.localhost', '127.0.0.1', '[::1]', '*.test'];
const MAX_RECORDS = 5000;
const MAX_BODY_CHARS = 256 * 1024;
const MAX_TOTAL_BODY_CHARS = 32 * 1024 * 1024;
const MAX_FIELDS_PER_FRAME = 10;
const POST_DATA_TIMEOUT_MS = 2000;
const KEY_DELAY_MS = 15;
const MAX_SETTLE_MS = 10000;
const MAX_EXTRA_TIME_MS = MAX_SETTLE_MS + 5000;

/**
 * Runs in an isolated world. Finds visible, editable email/phone inputs and keeps
 * references in the isolated world only (page scripts cannot see them).
 */
const FIND_FIELDS_SCRIPT = `(() => {
    const MAX = ${MAX_FIELDS_PER_FRAME};
    const kindOf = (el) => {
        const type = (el.getAttribute('type') || 'text').toLowerCase();
        if (['hidden', 'password', 'checkbox', 'radio', 'submit', 'button', 'file', 'image', 'reset', 'range', 'color', 'date'].includes(type)) return null;
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        const hint = [el.name, el.id, el.getAttribute('placeholder'), el.getAttribute('aria-label')].join(' ');
        if (type === 'email' || /\\bemail\\b/.test(ac) || (type === 'text' && /e-?mail/i.test(hint))) return 'email';
        if (type === 'tel' || /\\btel\\b/.test(ac) || (type === 'text' && /phone|mobile|\\btel\\b/i.test(hint))) return 'phone';
        return null;
    };
    const visible = (el) => {
        const r = el.getBoundingClientRect();
        const s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
    };
    const fields = [];
    for (const el of document.querySelectorAll('input')) {
        if (fields.length >= MAX) break;
        if (el.disabled || el.readOnly) continue;
        const kind = kindOf(el);
        if (kind && visible(el)) fields.push({ el, kind });
    }
    globalThis.__trcFormLeakFields = fields.map((f) => f.el);
    if (!globalThis.__trcFormLeakSubmitAt) {
        globalThis.__trcFormLeakSubmitAt = 0;
        document.addEventListener('submit', () => { if (!globalThis.__trcFormLeakSubmitAt) globalThis.__trcFormLeakSubmitAt = Date.now(); }, true);
    }
    return JSON.stringify(fields.map((f) => f.kind));
})()`;

class FormLeakCollector extends BaseCollector {
    // The crawler reads this BEFORE init() to size the total crawl timeout, so it must be a class field
    // (as in CookiePopupsCollector). It is an upper bound: typing + settle + submit-event check.
    collectorExtraTimeMs = MAX_EXTRA_TIME_MS;

    id() {
        return 'formLeak';
    }

    /**
     * @param {import('./BaseCollector').CollectorInitOptions} options
     */
    init({ log, collectorFlags }) {
        this._log = log;
        const flags = (collectorFlags && collectorFlags.formLeak) || {};
        this._enabled = flags.enabled === true;
        this._allowedHosts = Array.isArray(flags.allowedHosts) && flags.allowedHosts.length ? flags.allowedHosts : DEFAULT_ALLOWED_HOSTS;
        this._trackerDomains = Array.isArray(flags.trackerDomains) ? flags.trackerDomains : null;
        const settle = typeof flags.settleMs === 'number' ? flags.settleMs : collectorFlags && collectorFlags.shortTimeouts ? 500 : 3000;
        this._settleMs = Math.max(0, Math.min(settle, MAX_SETTLE_MS));

        /** @type {import('./FormLeak/synthetic').SyntheticIdentity} */
        this._identity = createSyntheticIdentity();

        /** @type {Array<{session: import('puppeteer-core').CDPSession, type: string}>} */
        this._pageSessions = [];
        /** @type {Map<string, RequestRecord>} */
        this._records = new Map();
        /** @type {Promise<void>[]} */
        this._pending = [];
        /** @type {Map<string, string>} websocket requestId -> url */
        this._wsUrls = new Map();
        this._bodyChars = 0;
        this._dropped = 0;
        this._fillStartedAt = 0;
        this._fillEndedAt = 0;
        this._submitEventAt = 0;
        this._seq = 0;
        /** @type {{email: number, phone: number}} */
        this._filled = { email: 0, phone: 0 };
        this._framesSkippedUnauthorised = 0;
        /** @type {string|null} top-level URL at the time of typing (receivers are classified against it) */
        this._topUrl = null;
        /** @type {Set<string>} frames already handled (a frame can appear in several sessions' trees) */
        this._framesDone = new Set();
        /** @type {Set<string>} fixed error codes only, never exception messages */
        this._errors = new Set();
        /** @type {Set<string>} */
        this._unsupported = new Set();
        /** @type {Status} */
        this._status = this._enabled ? 'pending' : 'disabled';
    }

    /**
     * @param {import('puppeteer-core').CDPSession} session
     * @param {import('devtools-protocol/types/protocol').Protocol.Target.TargetInfo} targetInfo
     */
    async addTarget(session, targetInfo) {
        if (!this._enabled) {
            return;
        }
        const frameType = targetInfo.type;
        if (frameType === 'page' || frameType === 'iframe') {
            this._pageSessions.push({ session, type: frameType });
        }
        session.on('Network.requestWillBeSent', (e) => this._onRequest(session, frameType, e));
        session.on('Network.webSocketCreated', (e) => this._wsUrls.set(e.requestId, e.url));
        session.on('Network.webSocketFrameSent', (e) => this._onWebSocketFrame(frameType, e));
        try {
            await session.send('Network.enable');
        } catch {
            this._errors.add('network-enable-failed');
        }
    }

    /**
     * @param {string} text
     * @returns {{text: string, truncated: boolean}|null}
     */
    _boundBody(text) {
        if (this._bodyChars >= MAX_TOTAL_BODY_CHARS) {
            this._unsupported.add('body-budget-exhausted');
            return null;
        }
        const truncated = text.length > MAX_BODY_CHARS;
        const t = truncated ? text.slice(0, MAX_BODY_CHARS) : text;
        this._bodyChars += t.length;
        return { text: t, truncated };
    }

    /**
     * @param {RequestRecord} rec
     */
    _store(rec) {
        if (this._records.size >= MAX_RECORDS) {
            this._dropped++;
            return false;
        }
        this._records.set(rec.key, rec);
        return true;
    }

    /**
     * @param {import('puppeteer-core').CDPSession} session
     * @param {string} frameType
     * @param {import('devtools-protocol/types/protocol').Protocol.Network.RequestWillBeSentEvent} e
     */
    _onRequest(session, frameType, e) {
        const req = e.request;
        if (!/^(https?|wss?):/.test(req.url)) {
            return;
        }
        /** @type {RequestRecord} */
        const rec = {
            key: `${frameType}:${e.requestId}:${this._seq++}`,
            url: req.url,
            method: req.method,
            resourceType: e.type || 'Other',
            transport: 'http',
            frameType,
            t: Date.now(),
            headers: req.headers || {},
            body: null,
            bodyState: 'none',
        };
        if (typeof req.postData === 'string') {
            const b = this._boundBody(req.postData);
            rec.body = b ? b.text : null;
            rec.bodyState = b ? (b.truncated ? 'truncated' : 'inline') : 'unavailable';
        } else if (req.hasPostData) {
            rec.bodyState = 'pending';
            const p = Promise.race([
                session.send('Network.getRequestPostData', { requestId: e.requestId }),
                new Promise((_resolve, reject) => {
                    setTimeout(() => reject(new Error('timeout')), POST_DATA_TIMEOUT_MS);
                }),
            ]).then(
                (/** @type {{postData: string}} */ r) => {
                    const b = this._boundBody(r.postData);
                    rec.body = b ? b.text : null;
                    rec.bodyState = b ? (b.truncated ? 'truncated' : 'fetched') : 'unavailable';
                },
                () => {
                    rec.bodyState = 'unavailable';
                },
            );
            this._pending.push(p);
        }
        this._store(rec);
    }

    /**
     * @param {string} frameType
     * @param {import('devtools-protocol/types/protocol').Protocol.Network.WebSocketFrameSentEvent} e
     */
    _onWebSocketFrame(frameType, e) {
        const url = this._wsUrls.get(e.requestId);
        if (!url) {
            this._unsupported.add('websocket-frame-without-handshake');
            return;
        }
        if (e.response.opcode !== 1) {
            // binary frames (payload is base64 of arbitrary bytes) are not decoded
            this._unsupported.add('websocket-binary-frame');
            return;
        }
        const b = this._boundBody(e.response.payloadData);
        this._store({
            key: `${frameType}:ws:${e.requestId}:${this._seq++}`,
            url,
            method: 'WS',
            resourceType: 'WebSocket',
            transport: 'websocket',
            frameType,
            t: Date.now(),
            headers: {},
            body: b ? b.text : null,
            bodyState: b ? (b.truncated ? 'truncated' : 'inline') : 'unavailable',
        });
    }

    /**
     * Types one character at a time with trusted key events, as a person would.
     * @param {import('puppeteer-core').CDPSession} session
     * @param {string} text
     */
    async _type(session, text) {
        for (const ch of text) {
            await session.send('Input.dispatchKeyEvent', { type: 'keyDown', key: ch, text: ch, unmodifiedText: ch });
            await session.send('Input.dispatchKeyEvent', { type: 'keyUp', key: ch });
            await new Promise((resolve) => {
                setTimeout(resolve, KEY_DELAY_MS);
            });
        }
    }

    /**
     * @param {import('puppeteer-core').CDPSession} session
     * @param {string} frameId
     * @param {string} frameUrl
     */
    async _fillFrame(session, frameId, frameUrl) {
        let host;
        try {
            const u = new URL(frameUrl);
            if (u.protocol !== 'http:' && u.protocol !== 'https:') {
                return; // about:blank or not yet committed: decide later (e.g. through the frame's own target)
            }
            host = u.hostname;
        } catch {
            return;
        }
        if (this._framesDone.has(frameId)) {
            return;
        }
        if (!hostAllowed(host, this._allowedHosts)) {
            this._framesDone.add(frameId);
            this._framesSkippedUnauthorised++;
            return;
        }
        let executionContextId;
        try {
            ({ executionContextId } = await session.send('Page.createIsolatedWorld', { frameId, worldName: WORLD_NAME }));
        } catch {
            this._log(`formLeak: frame on ${host} not reachable from this session (out-of-process); left to its own target`);
            return;
        }
        this._framesDone.add(frameId);
        const found = await session.send('Runtime.evaluate', {
            expression: FIND_FIELDS_SCRIPT,
            contextId: executionContextId,
            returnByValue: true,
        });
        /** @type {Array<'email'|'phone'>} */
        const kinds = JSON.parse(found.result.value || '[]');
        this._log(`formLeak: ${kinds.length} supported field(s) in a frame on ${host}`);
        for (let i = 0; i < kinds.length; i++) {
            const kind = kinds[i];
            const value = kind === 'email' ? this._identity.email : this._identity.phone;
            const focus = await session.send('Runtime.evaluate', {
                expression: `(() => { const el = globalThis.__trcFormLeakFields[${i}]; el.focus(); return document.activeElement === el; })()`,
                contextId: executionContextId,
                returnByValue: true,
            });
            if (!focus.result.value) {
                this._log(`formLeak: could not focus a ${kind} field on ${host}`);
                this._unsupported.add('field-not-focusable');
                continue;
            }
            await this._type(session, value);
            // blur by moving focus away; no Enter, no click, no submit
            await session.send('Runtime.evaluate', {
                expression: `globalThis.__trcFormLeakFields[${i}].blur()`,
                contextId: executionContextId,
            });
            this._filled[kind]++;
        }
    }

    /**
     * @param {import('puppeteer-core').CDPSession} session
     */
    async _readSubmitEvent(session) {
        let tree;
        try {
            tree = await session.send('Page.getFrameTree');
        } catch {
            return; // target went away
        }
        /** @type {any[]} */
        const stack = [tree.frameTree];
        while (stack.length) {
            const node = stack.pop();
            for (const c of node.childFrames || []) {
                stack.push(c);
            }
            try {
                const { executionContextId } = await session.send('Page.createIsolatedWorld', {
                    frameId: node.frame.id,
                    worldName: WORLD_NAME,
                });
                const r = await session.send('Runtime.evaluate', {
                    expression: 'globalThis.__trcFormLeakSubmitAt || 0',
                    contextId: executionContextId,
                    returnByValue: true,
                });
                if (r.result.value && (!this._submitEventAt || r.result.value < this._submitEventAt)) {
                    this._submitEventAt = r.result.value;
                }
            } catch {
                // out-of-process or detached frame
            }
        }
    }

    async postLoad() {
        if (!this._enabled) {
            return;
        }
        this._fillStartedAt = Date.now();
        try {
            for (const { session, type } of this._pageSessions) {
                let tree;
                try {
                    tree = await session.send('Page.getFrameTree');
                } catch {
                    this._log(`formLeak: frame tree unavailable for a ${type} target`);
                    continue; // target closed
                }
                if (!this._topUrl && !tree.frameTree.frame.parentId) {
                    this._topUrl = tree.frameTree.frame.url;
                }
                /** @type {any[]} */
                const stack = [tree.frameTree];
                while (stack.length) {
                    const node = stack.pop();
                    try {
                        await this._fillFrame(session, node.frame.id, node.frame.url);
                    } catch {
                        this._errors.add('fill-frame-failed');
                    }
                    for (const c of node.childFrames || []) {
                        stack.push(c);
                    }
                }
            }
        } finally {
            this._fillEndedAt = Date.now();
        }
        if (this._filled.email + this._filled.phone === 0) {
            this._status = this._framesSkippedUnauthorised ? 'unauthorised-host' : 'no-fields';
            return;
        }
        await new Promise((resolve) => {
            setTimeout(resolve, this._settleMs);
        });
        for (const { session } of this._pageSessions) {
            await this._readSubmitEvent(session);
        }
        this._status = 'completed';
    }

    /**
     * Redacts a URL for output: origin and path only; the path is replaced when it
     * itself carries an identifier.
     * @param {string} url
     * @param {import('./FormLeak/matcher').MatcherIndex} idx
     */
    _safeUrl(url, idx) {
        try {
            const u = new URL(url);
            const pathHit = scan({ url: u.pathname }, idx).length > 0;
            return {
                receiver: `${u.protocol}//${u.host}${pathHit ? '/[redacted]' : u.pathname}`,
                queryRemoved: u.search.length > 0,
            };
        } catch {
            return { receiver: '[unparseable]', queryRemoved: false };
        }
    }

    /**
     * @param {{finalUrl: string, urlFilter?: function(string):boolean}} options
     * @returns {Promise<FormLeakReport>}
     */
    async getData({ finalUrl }) {
        if (!this._enabled) {
            return { status: 'disabled' };
        }
        await Promise.allSettled(this._pending);

        const entries = [protect('email', this._identity.email, 'email'), protect('phone', this._identity.phone, 'phone')].filter(
            (e) => e !== null,
        );
        const idx = buildIndex(/** @type {import('./FormLeak/matcher').ProtectedEntry[]} */ (entries));

        /** @type {FormLeakFinding[]} */
        const findings = [];
        let observed = 0;
        let bodyUnavailable = 0;
        for (const rec of this._records.values()) {
            observed++;
            if (rec.bodyState === 'unavailable' || rec.bodyState === 'pending') {
                bodyUnavailable++;
            }
            const matches = scan({ url: rec.url, body: rec.body || undefined, headers: rec.headers }, idx);
            rec.body = null; // release bodies as soon as they are scanned
            if (!matches.length) {
                continue;
            }
            const cls = classifyReceiver(this._topUrl || finalUrl, rec.url, this._trackerDomains);
            const { receiver, queryRemoved } = this._safeUrl(rec.url, idx);
            /** @type {Phase} */
            let phase = 'after-fill';
            if (!this._fillStartedAt || rec.t < this._fillStartedAt) {
                phase = 'before-fill'; // cannot normally match: values are typed only during fill
            } else if (this._submitEventAt && rec.t >= this._submitEventAt) {
                phase = 'after-submit-event';
            }
            for (const kind of /** @type {Array<'email'|'phone'>} */ (['email', 'phone'])) {
                const m = matches.filter((x) => x.kind === kind);
                if (!m.length) {
                    continue;
                }
                findings.push({
                    identifier: kind,
                    receiver,
                    queryRemoved,
                    relation: cls ? cls.relation : 'unknown',
                    receiverSite: cls ? cls.receiverSite : null,
                    knownTracker: cls ? cls.knownTracker : null,
                    transport: rec.transport,
                    method: rec.method,
                    resourceType: rec.resourceType,
                    frameType: rec.frameType,
                    phase,
                    transforms: [...new Set(m.map((x) => x.transform))].sort(),
                    locations: [...new Set(m.map((x) => x.location))].sort(),
                    decodedLayers: [...new Set(m.map((x) => x.decodedLayer))].sort(),
                    evidence: 'identifier-transmitted',
                });
            }
        }
        this._records.clear();

        if (this._dropped) {
            this._unsupported.add('record-limit-reached');
        }
        return {
            status: this._status,
            fieldsFilled: { ...this._filled },
            framesSkippedUnauthorised: this._framesSkippedUnauthorised,
            submitEventObserved: this._submitEventAt > 0,
            requestsObserved: observed,
            requestsDropped: this._dropped,
            requestBodiesUnavailable: bodyUnavailable,
            findings,
            unsupported: [...this._unsupported].sort(),
            errors: [...this._errors].sort(),
        };
    }
}

module.exports = FormLeakCollector;

/**
 * @typedef {'disabled'|'pending'|'unauthorised-host'|'no-fields'|'completed'} Status
 * @typedef {'before-fill'|'after-fill'|'after-submit-event'} Phase
 */
/**
 * @typedef RequestRecord
 * @property {string} key
 * @property {string} url
 * @property {string} method
 * @property {string} resourceType
 * @property {'http'|'websocket'} transport
 * @property {string} frameType
 * @property {number} t
 * @property {Object<string, string>} headers
 * @property {string|null} body
 * @property {'none'|'inline'|'fetched'|'truncated'|'pending'|'unavailable'} bodyState
 */
/**
 * @typedef FormLeakFinding
 * @property {'email'|'phone'} identifier which kind of synthetic identifier was observed (never the value)
 * @property {string} receiver origin + path, query removed, path redacted if it carried the identifier
 * @property {boolean} queryRemoved
 * @property {'same-origin'|'same-site'|'cross-site'|'unknown'} relation receiver relative to the top-level page
 * @property {string|null} receiverSite
 * @property {boolean|null} knownTracker null when no tracker list was supplied
 * @property {'http'|'websocket'} transport
 * @property {string} method
 * @property {string} resourceType
 * @property {string} frameType target type that sent it (page, iframe, worker, ...)
 * @property {Phase} phase
 * @property {string[]} transforms recognised transformations, e.g. "sha256-hex(norm)"
 * @property {string[]} locations url, body or header
 * @property {string[]} decodedLayers none, url or base64
 * @property {'identifier-transmitted'} evidence observed transmission; says nothing about purpose
 */
/**
 * @typedef FormLeakReport
 * @property {Status} status
 * @property {{email: number, phone: number}=} fieldsFilled
 * @property {number=} framesSkippedUnauthorised
 * @property {boolean=} submitEventObserved
 * @property {number=} requestsObserved
 * @property {number=} requestsDropped
 * @property {number=} requestBodiesUnavailable
 * @property {FormLeakFinding[]=} findings
 * @property {string[]=} unsupported
 * @property {string[]=} errors
 */
/**
 * @typedef FormLeakFlags
 * @property {boolean=} enabled opt-in for synthetic form filling (default false)
 * @property {string[]=} allowedHosts hosts where typing is authorised (default loopback test hosts)
 * @property {string[]=} trackerDomains optional known-tracker domain list for classification
 * @property {number=} settleMs wait after typing before collection
 */
