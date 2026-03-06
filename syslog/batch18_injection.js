import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /forgecdn\.net/i, app: "CurseForge (Gaming/Mods)", category: "Gaming" },
    { pattern: /unbxdapi\.com/i, app: "Unbxd Search Platform", category: "E-Commerce" },
    { pattern: /msftncsi\.com/i, app: "Microsoft NCSI (Network Check)", category: "CDN & Infra" },
    { pattern: /xboxservices\.com/i, app: "Xbox Online Services", category: "Gaming" },
    { pattern: /foxlogger\.app/i, app: "Fox Logger (GPS Tracking)", category: "Other" },
    { pattern: /blobku\.com/i, app: "Blobku Storage", category: "Cloud & Productivity" },
    { pattern: /faceai\.art/i, app: "Face AI", category: "Social Media" },
    { pattern: /babe88cuanz\.site|pensiltoto\.vip|superdewa10\.com|feltonguy3\.top|ayoyoayoayoyoyooyo\.lol/i, app: "Suspect / Gambling / DGA", category: "Gambling" }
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
    console.log(`Injected Batch 18: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
