import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /klimg\.com/i, app: "KapanLagi Youniverse (ID)", category: "News & Media" },
    { pattern: /toutiao\.com/i, app: "Toutiao (ByteDance)", category: "News & Media" },
    { pattern: /pinduoduo\.com|pinduoduo\.net/i, app: "Pinduoduo", category: "E-Commerce" },
    { pattern: /douyin\.com/i, app: "Douyin (TikTok CN)", category: "Social Media" },
    { pattern: /nomapay\.(?:kz|com)/i, app: "NomaPay", category: "Fintech" },
    { pattern: /tanium\.com/i, app: "Tanium (IT/Security)", category: "Enterprise SaaS" },
    { pattern: /teepublic\.com/i, app: "TeePublic", category: "E-Commerce" },
    { pattern: /mgtv\.com/i, app: "Mango TV (China)", category: "Video Streaming" },
    { pattern: /gvt2\.com/i, app: "Google Video (Internal)", category: "Video Streaming" },
    { pattern: /ui-avatars\.com/i, app: "UI Avatars Service", category: "Other" },
    { pattern: /dbankcloud\.cn|dbankcloud\.com/i, app: "Huawei Cloud / SmartLife", category: "Device Services" },
    { pattern: /snaptik\.app/i, app: "SnapTik (TikTok Downloader)", category: "Social Media" },
    { pattern: /bsappapi\.com/i, app: "BrightSide App API", category: "Other" },
    { pattern: /fukanazo\.xyz|witokari\.xyz|mudahcair\.vip/i, app: "Suspect / DGA Domain", category: "Gambling" }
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
    console.log(`Injected Batch 17: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
