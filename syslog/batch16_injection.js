import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /airasia\.com|airasia\.io/i, app: "AirAsia", category: "Social Media" },
    { pattern: /sindonews\.net|sindonews\.com/i, app: "SindoNews (Indonesia)", category: "News & Media" },
    { pattern: /bareksa\.com/i, app: "Bareksa (Fintech ID)", category: "Fintech" },
    { pattern: /faceapp\.io/i, app: "FaceApp", category: "Social Media" },
    { pattern: /nike\.com/i, app: "Nike", category: "E-Commerce" },
    { pattern: /lohika\.com/i, app: "Lohika Tech", category: "Enterprise SaaS" },
    { pattern: /nocookie\.net/i, app: "Fandom / Wikia Assets", category: "Social Media" },
    { pattern: /zorvian\.com/i, app: "Zorvian Hosting", category: "Other" },
    { pattern: /rufowupe\.xyz|pavonita\.xyz|ayoyoayoayoyoyooyo\.lol|zernadox\.xyz|craviton\.xyz|dexliron\.xyz|heltrios\.xyz|zaylport\.xyz|draxilon\.xyz|dranvexo\.xyz|kreviton\.xyz|juwelasi\.xyz/i, app: "Suspect / DGA Domain", category: "Gambling" }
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
    console.log(`Injected Batch 16: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
