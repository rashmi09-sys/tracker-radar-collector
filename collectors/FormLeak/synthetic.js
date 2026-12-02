/**
 * @fileoverview Generates unique synthetic identities for one crawl.
 *
 * Email: a random local part at example.com (RFC 2606 reserved for documentation).
 * Phone: North American 555-0100..555-0199 range, reserved for fictional use, with a
 * random area code. Each collector instance gets its own identity, so concurrent
 * crawls cannot attribute each other's traffic.
 */
const crypto = require('crypto');

/**
 * @returns {SyntheticIdentity}
 */
function createSyntheticIdentity() {
    const tag = crypto.randomBytes(6).toString('hex');
    const area = 200 + crypto.randomInt(0, 800); // 200-999
    const line = String(100 + crypto.randomInt(0, 100)).padStart(4, '0'); // 0100-0199
    return {
        email: `trc.formleak+${tag}@example.com`,
        phone: `(${area}) 555-${line}`,
    };
}

module.exports = {
    createSyntheticIdentity,
};

/**
 * @typedef SyntheticIdentity
 * @property {string} email
 * @property {string} phone
 */
