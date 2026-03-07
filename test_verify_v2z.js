import http from 'http';

function fetchJson(url) {
    return new Promise((resolve, reject) => {
        http.get(url, (res) => {
            let data = ''; res.on('data', c => data += c);
            res.on('end', () => resolve(JSON.parse(data)));
        }).on('error', reject);
    });
}

async function verify() {
    console.log("--- Checking v2z.ru for sender 127.0.0.1 ---");

    const threats = await fetchJson('http://127.0.0.1:3000/api/v1/category/Threats/domains?senderIP=127.0.0.1');
    const unknown = await fetchJson('http://127.0.0.1:3000/api/v1/category/unknown/domains?senderIP=127.0.0.1');

    console.log("Threats totalDomains:", threats.totalDomains);
    console.log("Threats domains list:", threats.domains);

    console.log("\nUnknown totalDomains:", unknown.totalDomains);
    console.log("Unknown domains list:", unknown.domains);

    const foundThreat = threats.domains.find(d => d.domain === 'v2z.ru');
    const foundUnknown = unknown.domains.find(d => d.domain === 'v2z.ru');

    if (foundThreat) console.log("\nSUCCESS: v2z.ru found in THREATS category!");
    if (foundUnknown) console.log("\nFAILURE: v2z.ru found in UNKNOWN category!");
    if (!foundThreat && !foundUnknown) console.log("\nERROR: v2z.ru NOT FOUND AT ALL for 127.0.0.1!");
}

verify().catch(console.error);
