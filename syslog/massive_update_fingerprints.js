import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let content = fs.readFileSync(path, 'utf8');

const patternsToAdd = [
    { pattern: /epicgames\.com\|epicgames\.dev\|unrealengine\.com/, replacement: 'epicgames.com|epicgames.dev|unrealengine.com|epicdn.net' },
    { pattern: /tiktokglobalshop\.com/, replacement: 'tiktokglobalshop.com|tiktokglobalshopv.com' },
    { pattern: /blizzard\.com\|battle\.net\|blzstatic\.cn/, replacement: 'blizzard.com|battle.net|blzstatic.cn|king.com' },
    { pattern: /icloud\.com\|apple-cloudkit\.com\|aaplimg\.com\|apple\.com/, replacement: 'icloud.com|apple-cloudkit.com|aaplimg.com|apple.com|itunes.com|mzstatic.com|apple.news' },
    { pattern: /opera-api\.com\|opera-api2\.com/, replacement: 'opera-api.com|opera-api2.com|opera.software' },
    { pattern: /findmykids\.org/, replacement: 'findmykids.org' }, // Check if exists
];

patternsToAdd.forEach(p => {
    content = content.replace(new RegExp(p.pattern.source, 'g'), p.replacement);
});

// Add new specific blocks if they don't exist
const newEntries = [
    { pattern: /cibntv\.net|ott\.cibntv\.net/i, app: "CIBN TV / OTT", category: "Video Streaming" },
    { pattern: /goodnovel\.com|starlight-api\.com/i, app: "GoodNovel / Reading", category: "Social Media" },
    { pattern: /sofascore\.com|livescore\.com/i, app: "Sports Score (SofaScore/LiveScore)", category: "Social Media" },
    { pattern: /findmykids\.org/i, app: "Find My Kids (Safety)", category: "Other" },
    { pattern: /orderkuota\.com|irmastore\.id|jscorp\.id/i, app: "Indonesian Fintech / Topup (OrderKuota/Irma)", category: "Fintech" },
    { pattern: /intercom\.com|intercomcdn\.com/i, app: "Intercom (Messaging/CRM)", category: "Messaging" },
    { pattern: /cloudflarestorage\.com|r2\.cloudflarestorage\.com/i, app: "Cloudflare R2 / Storage", category: "Cloud & Productivity" },
    { pattern: /gravatar\.com/i, app: "Gravatar (Automattic)", category: "Social Media" },
    { pattern: /sciencemag\.org|scientificamerican\.com/i, app: "Science / Research Media", category: "Education" },
    { pattern: /hownetwork\.xyz|yuanzhanapp\.com/i, app: "Misc Tech Services", category: "Other" },
    { pattern: /web\.de|gmx\.net/i, app: "Web.de / GMX Mail", category: "Messaging" },
    { pattern: /openinstall\.com/i, app: "OpenInstall (Analytics)", category: "Advertising" }
];

// Simple append before the last closing bracket if not exists
newEntries.forEach(entry => {
    if (!content.includes(entry.app)) {
        const entryStr = `  { pattern: ${entry.pattern.toString()}, app: "${entry.app}", category: "${entry.category}" },\n`;
        content = content.replace('];', entryStr + '];');
    }
});

fs.writeFileSync(path, content);
console.log('Massive update to fingerprints.js complete');
