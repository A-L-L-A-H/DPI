import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /mijia\.tech/i, app: "Xiaomi Mijia (Smart Home)", category: "Device Services" },
    { pattern: /intercom\.io|intercomcdn\.com/i, app: "Intercom Chat", category: "Messaging" },
    { pattern: /sck\.io/i, app: "Sck.io Short URL", category: "CDN & Infra" },
    { pattern: /bee\.synology\.com|synology\.me/i, app: "Synology BeeDrive / NAS", category: "Cloud & Productivity" },
    { pattern: /quranbelajar\.id/i, app: "Quran Belajar (ID)", category: "Education" },
    { pattern: /tinyurl\.com/i, app: "TinyURL", category: "CDN & Infra" },
    { pattern: /cloudflarecp\.com/i, app: "Cloudflare Connectivity", category: "CDN & Infra" },
    { pattern: /epics3\.net/i, app: "Epic Games Cloud Storage", category: "Gaming" },
    { pattern: /ubuy\.(?:com\.kh|com)/i, app: "Ubuy E-Commerce", category: "E-Commerce" },
    { pattern: /reqres\.in/i, app: "ReqRes Test API", category: "Other" },
    { pattern: /myexternalip\.com/i, app: "External IP Check", category: "CDN & Infra" },
    { pattern: /microsoftapp\.net/i, app: "Microsoft App Infrastructure", category: "Cloud & Productivity" },
    { pattern: /pororo\.anipen\.com/i, app: "Pororo Games (Anipen)", category: "Gaming" },
    { pattern: /pcgamesn\.com/i, app: "PCGamesN (Gaming News)", category: "Gaming" },
    { pattern: /mncnow\.id|static\.mncnow\.id/i, app: "MNC Now (Streaming)", category: "Video Streaming" },
    { pattern: /libtorrent\.org/i, app: "BitTorrent / Libtorrent", category: "Other" },
    { pattern: /jqueryui\.com/i, app: "jQuery UI CDN", category: "CDN & Infra" },
    { pattern: /tokyo-cdn\.com/i, app: "Tokyo CDN (Gaming Assets)", category: "Gaming" },
    { pattern: /ryl\.web\.id/i, app: "RYL Game Indonesia", category: "Gaming" },
    { pattern: /mo\.com/i, app: "Mo.com Ad Network", category: "Advertising" },
    { pattern: /daumcdn\.net|daum\.net/i, app: "Daum (Korean Portal)", category: "Search & Portals" },
    { pattern: /others-cdn\.com/i, app: "Generic Video CDN", category: "Video Streaming" },
    { pattern: /rajabandotdamai3\.com|dofikure\.xyz|qcqso\.top|zaltreon\.xyz|mordexia\.xyz|598282485421\.com|java138bz\.com|slwh-dfh\.com|point-of-entry\.com|targetmewing\.site|bluetides\.xyz|synovn\.cyou|hightid\.fun/i, app: "Suspect / Gambling / Adults", category: "Gambling" }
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
    console.log(`Injected Batch 13: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
