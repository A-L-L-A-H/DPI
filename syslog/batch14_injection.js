import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /gsm-api\.net/i, app: "GSM API (Mobile)", category: "ISP & Network Infra" },
    { pattern: /kbsnap\.com|docer\.com/i, app: "Kingsoft / WPS Office", category: "Cloud & Productivity" },
    { pattern: /ajay\.app/i, app: "SponsorBlock", category: "Video Streaming" },
    { pattern: /safra\.com\.br/i, app: "Bank Safra (Brazil)", category: "Fintech" },
    { pattern: /worldcoin\.org/i, app: "Worldcoin", category: "Crypto" },
    { pattern: /tencentclb\.com/i, app: "Tencent Cloud Load Balancer", category: "CDN & Infra" },
    { pattern: /bytedapm\.com|bytedanceapi\.com/i, app: "ByteDance APM / SDK", category: "CDN & Infra" },
    { pattern: /inner-active\.mobi/i, app: "Inner-active Ads Mobile", category: "Advertising" },
    { pattern: /tradingview\.com/i, app: "TradingView", category: "Fintech" },
    { pattern: /anipen\.com/i, app: "Anipen Inc", category: "Other" },
    { pattern: /liveplugins\.com/i, app: "Live Plugins (WordPress)", category: "Cloud & Productivity" },
    { pattern: /qcqso\.top|others-cdn\.com/i, app: "Generic Video / Ad CDN", category: "Video Streaming" }
];

let insertIndex = -1;
for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === '];') {
        insertIndex = i;
        break;
    }
}

if (insertIndex !== -1) {
    const injectedLines = newPatterns.map(p => `  { pattern: ${p.pattern.toString()}, app: "${p.app}", category: "${p.category}" },`);
    lines.splice(insertIndex, 0, ...injectedLines);
    fs.writeFileSync(path, lines.join('\n'));
    console.log(`Injected Batch 14: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
