/**
 * @fileoverview Classifies the receiver of a request relative to the page that sent it.
 *
 * - same-origin: scheme, host and port all equal the page's
 * - same-site:   different origin, same registrable domain (eTLD+1, public suffix list via tldts)
 * - cross-site:  different registrable domain
 *
 * Whether the receiver is a *known tracker* is only answered from a list supplied by
 * the caller (e.g. domains taken from Tracker Radar / TDS). Without a list the answer
 * is `null` (unknown), never `false`.
 */
const tldts = require('tldts');

/**
 * @param {string} hostname
 * @returns {string}
 */
function siteOf(hostname) {
    // IP addresses and single-label hosts have no registrable domain; the host itself is the site.
    return tldts.getDomain(hostname) || hostname;
}

/**
 * @param {string} hostname
 * @param {string[]} domains
 * @returns {boolean}
 */
function hostMatchesList(hostname, domains) {
    return domains.some((d) => hostname === d || hostname.endsWith('.' + d));
}

/**
 * @param {string} pageUrl
 * @param {string} requestUrl
 * @param {string[]|null} trackerDomains
 * @returns {ReceiverClassification|null} null when either URL cannot be parsed
 */
function classifyReceiver(pageUrl, requestUrl, trackerDomains) {
    let page;
    let req;
    try {
        page = new URL(pageUrl);
        req = new URL(requestUrl);
    } catch {
        return null;
    }
    // ws(s) and http(s) to the same host:port are treated as the same origin for this purpose
    const scheme = (/** @type {string} */ p) => p.replace(/^wss:$/, 'https:').replace(/^ws:$/, 'http:');
    const sameOrigin = scheme(page.protocol) === scheme(req.protocol) && page.host === req.host;
    const pageSite = siteOf(page.hostname);
    const reqSite = siteOf(req.hostname);
    /** @type {ReceiverRelation} */
    let relation = 'cross-site';
    if (sameOrigin) {
        relation = 'same-origin';
    } else if (pageSite === reqSite) {
        relation = 'same-site';
    }
    return {
        relation,
        receiverSite: reqSite,
        knownTracker: trackerDomains ? hostMatchesList(req.hostname, trackerDomains) : null,
    };
}

/**
 * Host allowlist used to authorise active form interaction.
 * Patterns: exact host ("shop.localhost") or wildcard suffix ("*.localhost").
 * @param {string} hostname
 * @param {string[]} patterns
 * @returns {boolean}
 */
function hostAllowed(hostname, patterns) {
    return patterns.some((p) => (p.startsWith('*.') ? hostname.endsWith(p.slice(1)) : hostname === p));
}

module.exports = {
    classifyReceiver,
    hostAllowed,
    siteOf,
};

/**
 * @typedef {'same-origin'|'same-site'|'cross-site'} ReceiverRelation
 */
/**
 * @typedef ReceiverClassification
 * @property {ReceiverRelation} relation
 * @property {string} receiverSite registrable domain of the receiver
 * @property {boolean|null} knownTracker true/false against the supplied list, null when no list was supplied
 */
