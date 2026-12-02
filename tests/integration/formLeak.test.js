/**
 * FormLeakCollector end-to-end: real Chromium through crawler(), controlled fixture on *.localhost,
 * independent receiver-side oracle (tests/integration/fixtures/formLeakFixture.js).
 * Set FORM_LEAK_REPORT=<file> to save the measured precision/recall and timings as JSON.
 */
const { crawler, FormLeakCollector, RequestCollector } = require('../../main.js');
const FormLeakFixture = require('./fixtures/formLeakFixture');
const assert = require('assert');
const fs = require('fs');

const EXPECTED = {
    L1: { relation: 'cross-site', identifier: 'email' },
    L2: { relation: 'same-site', identifier: 'email' },
    L3: { relation: 'same-origin', identifier: 'email' },
    L4: { relation: 'cross-site', identifier: 'email', knownTracker: true },
    L5: { relation: 'cross-site', identifier: 'email' },
    L6: { relation: 'cross-site', identifier: 'email' },
    L7: { relation: 'cross-site', identifier: 'email', transport: 'websocket' },
    F1: { relation: 'cross-site', identifier: 'email', frameType: 'iframe' },
    P1: { relation: 'cross-site', identifier: 'phone' },
    P2: { relation: 'same-site', identifier: 'phone' },
};
const NEGATIVE = ['N1', 'N2'];

/**
 * @param {import('../../collectors/FormLeakCollector').FormLeakFinding} f
 */
function caseOf(f) {
    if (f.transport === 'websocket') {
        return 'L7';
    }
    if (f.receiver.includes('pixel.localhost')) {
        return 'L4';
    }
    if (f.receiver.includes('/validate')) {
        return 'N1';
    }
    const m = f.receiver.match(/\/r\/([A-Z0-9]+)$/);
    return m ? m[1] : 'UNMAPPED';
}

/**
 * @param {FormLeakFixture} fx
 * @param {string} path
 * @param {any} formLeak
 * @param {Object} [extra]
 */
function crawl(fx, path, formLeak, extra = {}) {
    return crawler(new URL(fx.url('shop.localhost', path)), {
        log: () => {},
        collectors: [new FormLeakCollector(), new RequestCollector()],
        collectorFlags: formLeak ? { formLeak } : {},
        executablePath: process.env.CHROME_PATH,
        maxLoadTimeMs: 15000,
        extraExecutionTimeMs: 500,
        ...extra,
    });
}

async function main() {
    const fx = await new FormLeakFixture().start();
    const step = (/** @type {string} */ m) => process.env.FORM_LEAK_DEBUG && console.error('[formLeak.test] ' + m);
    const flags = { enabled: true, allowedHosts: ['*.localhost'], trackerDomains: ['pixel.localhost'], settleMs: 2500 };
    const report = /** @type {any} */ ({ runs: [] });
    try {
        // 1+2. two concurrent crawls of the leak page, each with its own synthetic identity
        const [a, b] = await Promise.all([crawl(fx, '/leak?run=A', flags), crawl(fx, '/leak?run=B', flags)]);
        let tp = 0;
        let fp = 0;
        let fn = 0;
        for (const [run, res] of /** @type {Array<[string, any]>} */ ([
            ['A', a],
            ['B', b],
        ])) {
            const d = res.data.formLeak;
            const truth = fx.groundTruth(run);
            assert.strictEqual(d.status, 'completed', `run ${run}: status`);
            assert(truth.email && truth.phone, `run ${run}: oracle learned the identity from plaintext cases`);
            assert(!truth.arrived.has('SUBMIT') && !truth.arrived.has('SUBSCRIBE'), `run ${run}: the form was never submitted`);
            for (const id of Object.keys(EXPECTED)) {
                assert(truth.verified.has(id), `run ${run}: oracle verified ${id} arrived with the identifier`);
            }
            const found = new Map(d.findings.map((/** @type {any} */ f) => [caseOf(f), f]));
            for (const [id, want] of Object.entries(EXPECTED)) {
                const f = found.get(id);
                if (!f) {
                    fn++;
                    continue;
                }
                tp++;
                assert.strictEqual(f.relation, want.relation, `run ${run} ${id}: relation`);
                assert.strictEqual(f.identifier, want.identifier, `run ${run} ${id}: identifier kind`);
                if ('knownTracker' in want) {
                    assert.strictEqual(f.knownTracker, want.knownTracker, `run ${run} ${id}: known tracker`);
                }
                if ('transport' in want) {
                    assert.strictEqual(f.transport, want.transport, `run ${run} ${id}: transport`);
                }
                if ('frameType' in want) {
                    assert.strictEqual(f.frameType, want.frameType, `run ${run} ${id}: frame`);
                }
            }
            for (const [id] of found) {
                if (!(id in EXPECTED)) {
                    fp++;
                }
            }
            for (const id of NEGATIVE) {
                assert(truth.arrived.has(id), `run ${run}: negative control ${id} was sent`);
                assert(!found.has(id), `run ${run}: no finding for negative control ${id}`);
            }
            // output privacy: neither the identity nor the request bodies appear anywhere in the crawl output
            const out = JSON.stringify(res.data.formLeak).toLowerCase();
            assert(
                !out.includes(truth.email.toLowerCase()) && !out.includes(truth.phone.replace(/\D/g, '')),
                `run ${run}: no identifier in output`,
            );
            assert(!out.includes('run=' + run.toLowerCase()), `run ${run}: query strings removed`);
            report.runs.push({
                run,
                findings: d.findings.length,
                requestsObserved: d.requestsObserved,
                fieldsFilled: d.fieldsFilled,
                ms: res.testFinished - res.testStarted,
            });
        }
        const ea = fx.groundTruth('A').email;
        const eb = fx.groundTruth('B').email;
        assert.notStrictEqual(ea, eb, 'concurrent crawls used different identities');
        assert.strictEqual(
            fx.arrivals.filter((x) => x.run === 'A' && eb && x.body.includes(eb)).length,
            0,
            'run A never sent run B’s identity (no cross-contamination)',
        );
        report.precision = tp / (tp + fp);
        report.recall = tp / (tp + fn);
        report.truePositives = tp;
        report.falsePositives = fp;
        report.falseNegatives = fn;

        step('A+B done');
        // 3. unauthorised host: nothing is typed, nothing leaves
        const c = await crawl(fx, '/leak?run=C', { ...flags, allowedHosts: ['nothing.localhost'] });
        assert.strictEqual(c.data.formLeak.status, 'unauthorised-host');
        assert.strictEqual(fx.groundTruth('C').verified.size, 0, 'no identifier reached any receiver');

        step('C done');
        // 4. collector selected but not opted in: no interaction at all
        const d = await crawl(fx, '/leak?run=D', null);
        assert.deepStrictEqual(d.data.formLeak, { status: 'disabled' });
        assert.strictEqual(fx.groundTruth('D').verified.size, 0);

        step('D done');
        // 5a. main document never answers: the crawl fails explicitly (upstream behaviour), nothing is typed
        await assert.rejects(
            crawl(fx, '/hang', flags, { maxLoadTimeMs: 3000 }),
            /timed out/,
            'explicit failure, not a silent empty result',
        );
        step('hang done');
        // 5b. page loads but a subresource stalls: load times out, the collector still runs and reports
        const s = await crawl(fx, '/slow?run=S', flags, { maxLoadTimeMs: 3000 });
        assert.strictEqual(s.timeout, true, 'crawler reports the load timeout');
        assert.strictEqual(s.data.formLeak.status, 'completed');
        const sTruth = fx.groundTruth('S');
        const sFound = new Set(s.data.formLeak.findings.map(caseOf));
        assert(
            ['L1', 'L2', 'L3', 'P1'].every((id) => sTruth.verified.has(id) && sFound.has(id)),
            'disclosures still detected after a load timeout',
        );
        report.slowPage = { timeout: s.timeout, findings: s.data.formLeak.findings.length };

        step('slow done');
        // 6. overhead on a page with a form but no leaks: opt-in vs not
        const t = { enabled: [], disabled: [] };
        for (let i = 0; i < 3; i++) {
            const on = await crawl(fx, `/plain?run=E${i}`, { ...flags, settleMs: 2500 });
            step(`plain on ${i}`);
            const off = await crawl(fx, `/plain?run=G${i}`, null);
            step(`plain off ${i}`);
            assert.strictEqual(on.data.formLeak.findings.length, 0, 'no findings on a page without disclosures');
            t.enabled.push(on.testFinished - on.testStarted);
            t.disabled.push(off.testFinished - off.testStarted);
        }
        report.crawlMs = t;
    } finally {
        await fx.stop();
    }
    if (process.env.FORM_LEAK_REPORT) {
        fs.writeFileSync(process.env.FORM_LEAK_REPORT, JSON.stringify(report, null, 2));
    }
}

process.on('exit', (c) => {
    if (!globalThis.__formLeakDone) {
        console.error('formLeak.test: exited before completion (code ' + c + ')');
        process.exitCode = 1;
    }
});
main().then(() => {
    globalThis.__formLeakDone = true;
});
