const { domainFingerprints } = require('./syslog/fingerprints.js');

const testDomains = [
    { domain: 'higgsdomino.com', expected: 'Higgs Domino' },
    { domain: 'stumbleguys.com', expected: 'Stumble Guys' },
    { domain: 'allobank.com', expected: 'Allo Bank' },
    { domain: 'mybca.bca.co.id', expected: 'MyBCA' },
    { domain: 'isaku-apps.com', expected: 'iSaku' },
    { domain: 'astrapay.com', expected: 'AstraPay' },
    { domain: 'shopback.co.id', expected: 'ShopBack' },
    { domain: 'mypertamina.id', expected: 'MyPertamina' },
    { domain: 'iflix.com', expected: 'iflix' },
    { domain: 'mistral.ai', expected: 'Mistral AI' },
    { domain: 'x.ai', expected: 'Grok AI (xAI)' },
    { domain: 'garena.co.id', expected: 'Garena (Free Fire)' },
    { domain: 'hivebedrock.network', expected: 'Gaming Services (Minecraft/Supercell)' }
];

function detectApp(domain) {
    for (const f of domainFingerprints) {
        if (f.pattern.test(domain)) {
            return f.app;
        }
    }
    return 'Other';
}

console.log('--- Verification Start ---');
let successCount = 0;
testDomains.forEach(test => {
    const result = detectApp(test.domain);
    if (result === test.expected) {
        console.log(`[PASS] ${test.domain} -> ${result}`);
        successCount++;
    } else {
        console.log(`[FAIL] ${test.domain} -> Expected: ${test.expected}, Got: ${result}`);
    }
});

if (successCount === testDomains.length) {
    console.log('--- ALL TESTS PASSED ---');
} else {
    console.log(`--- FAILED: ${testDomains.length - successCount} tests ---`);
}
