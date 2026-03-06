import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /bsky\.app|bsky\.social/i, app: "BlueSky Social", category: "Social Media" },
    { pattern: /canva-site\.net|canva\.com/i, app: "Canva", category: "Cloud & Productivity" },
    { pattern: /quickconnect\.to/i, app: "Synology QuickConnect", category: "Cloud & Productivity" },
    { pattern: /trafficmanager\.net/i, app: "Microsoft Azure Traffic Manager", category: "CDN & Infra" },
    { pattern: /speedysurfcdn\.net/i, app: "SpeedySurf CDN (Proxy)", category: "CDN & Infra" },
    { pattern: /nekopoi\.care|nekopoi\.org/i, app: "NekoPoi (Adult ID)", category: "Adult Content" },
    { pattern: /danaccess\.net/i, app: "Danaccess VPN", category: "Social Media" },
    { pattern: /arrowtra\.com/i, app: "Arrowtra Hosting", category: "Other" },
    { pattern: /kachi\.chat/i, app: "Kachi Chat", category: "Messaging" },
    { pattern: /ruvaxijo\.xyz|zopulake\.xyz|petiwola\.xyz|leyazome\.xyz/i, app: "Suspect / DGA Domain", category: "Gambling" }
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
    console.log(`Injected Batch 15: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
