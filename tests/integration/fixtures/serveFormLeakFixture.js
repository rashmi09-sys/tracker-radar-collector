/**
 * Runs the FormLeakCollector fixture on 127.0.0.1:<port> for manual CLI demos.
 * Usage: node tests/integration/fixtures/serveFormLeakFixture.js [port] [run] [oracle-out.json]
 * On SIGINT/SIGTERM it writes the receiver-side ground truth for <run> and exits.
 */
const fs = require('fs');
const FormLeakFixture = require('./formLeakFixture');

const port = Number(process.argv[2] || 8765);
const run = process.argv[3] || 'CLI';
const out = process.argv[4] || 'form-leak-oracle.json';
const fx = new FormLeakFixture();
fx.port = port;
fx.server.listen(port, '127.0.0.1', () => console.log(`Form leak fixture on http://shop.localhost:${port}/leak?run=${run}`));
const finish = () => {
    const t = fx.groundTruth(run);
    fs.writeFileSync(
        out,
        JSON.stringify(
            {
                run,
                verifiedCases: [...t.verified].sort(),
                arrivals: fx.arrivals.filter((a) => a.run === run).map((a) => ({ case: a.caseId, host: a.host, transport: a.transport })),
            },
            null,
            1,
        ),
    );
    process.exit(0);
};
process.on('SIGINT', finish);
process.on('SIGTERM', finish);
