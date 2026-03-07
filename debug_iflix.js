const { domainFingerprints } = require('./syslog/fingerprints.js');

const domain = 'iflix.com';

console.log(`Checking domain: ${domain}`);
for (let i = 0; i < domainFingerprints.length; i++) {
    const f = domainFingerprints[i];
    if (f.pattern.test(domain)) {
        console.log(`MATCH FOUND at index ${i}:`);
        console.log(`App: ${f.app}`);
        console.log(`Pattern: ${f.pattern}`);
        console.log(`Category: ${f.category}`);
        // break; // Don't break, see if there are multiple (though detectApp takes first)
    }
}
