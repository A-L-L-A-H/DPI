import { loadDomainThreats } from './syslog/domainThreats.js';
import { detectApp } from './syslog/fingerprints.js';
import { checkManualOverride, checkDomain } from './syslog/domainThreats.js';

async function testCache() {
    console.log('--- Loading Threats ---');
    await loadDomainThreats();

    // Replicate detectAppCached logic for v2z.ru
    const domain = "v2z.ru";
    console.log(`\nTesting ${domain}...`);

    let result = null;
    const manualHit = checkManualOverride(domain);
    if (manualHit) {
        console.log('=> MANUAL HIT:', manualHit);
        result = {
            app: manualHit.category,
            category: manualHit.type || "Other"
        };
    } else {
        console.log('=> NO MANUAL HIT');
        result = detectApp(domain);
        console.log('=> detectApp returned:', result);

        if (!result.app) {
            const threats = checkDomain(domain);
            console.log('=> checkDomain returned:', threats);
        }
    }

    console.log('\nFINAL RESULT would be:', result);
}

testCache().catch(console.error);
