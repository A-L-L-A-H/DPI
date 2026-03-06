import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

// 1. Clean up previously injected bad patterns (lines containing double backslashes in regex)
// We'll filter out lines that looks like our injected ones but have \\
lines = lines.filter(line => !line.includes('\\\\.') && !line.includes('\\\\d') && !line.includes('\\\\('));

// 2. Prepare CORRECT patterns
const newPatterns = [
    { pattern: /craigslist\.org/i, app: "Craigslist", category: "Social Media" },
    { pattern: /jtexpress\.(?:com\.cn|co\.id|com)/i, app: "J&T Express", category: "Logistics" },
    { pattern: /halojeindonesia\.com/i, app: "Halo JNE (Logistics)", category: "Logistics" },
    { pattern: /deliveree\.com/i, app: "Deliveree (Logistics)", category: "Logistics" },
    { pattern: /indosatooredoo\.com|myim3.*\.indosatooredoo\.com/i, app: "Indosat Ooredoo", category: "ISP & Network Infra" },
    { pattern: /xlaxiata\.co\.id|myxl\.id|gede\.ciam\.xlaxiata/i, app: "XL Axiata", category: "ISP & Network Infra" },
    { pattern: /gcdn\.co/i, app: "GCDN Infrastructure", category: "CDN & Infra" },
    { pattern: /verisign\.com/i, app: "Verisign (Security/DNS)", category: "CDN & Infra" },
    { pattern: /gstatic\.cn/i, app: "Google Services (China)", category: "CDN & Infra" },
    { pattern: /microsoft365\.com/i, app: "Microsoft 365", category: "Cloud & Productivity" },
    { pattern: /bingapis\.com/i, app: "Bing Search APIs", category: "Search & Portals" },
    { pattern: /google\.cn/i, app: "Google China", category: "Search & Portals" },
    { pattern: /daumcdn\.net|daum\.net/i, app: "Daum (Korean Portal)", category: "Search & Portals" },
    { pattern: /riotcdn\.net|sieve\.services\.riotcdn\.net/i, app: "Riot Games Infrastructure", category: "Gaming" },
    { pattern: /photonengine\.io/i, app: "Photon Engine (Game Networking)", category: "Gaming" },
    { pattern: /letsplayuno\.com/i, app: "Uno Game (Online)", category: "Gaming" },
    { pattern: /ignimgs\.com|ign\.com/i, app: "IGN (Gaming Media)", category: "Gaming" },
    { pattern: /mncbank\.co\.id/i, app: "MNC Bank Indonesia", category: "Fintech" },
    { pattern: /kreditpintar\.com/i, app: "KreditPintar (Fintech ID)", category: "Fintech" },
    { pattern: /adakami\.id/i, app: "AdaKami (Fintech ID)", category: "Fintech" },
    { pattern: /qasir\.id/i, app: "Qasir POS (Indonesia)", category: "Fintech" },
    { pattern: /bukatravel\.id/i, app: "BukaTravel (Bukalapak)", category: "Social Media" },
    { pattern: /autodesk\.com/i, app: "Autodesk (Software)", category: "Cloud & Productivity" },
    { pattern: /adobe\.io|adobesc\.com/i, app: "Adobe Cloud Services", category: "Cloud & Productivity" },
    { pattern: /haier\.net/i, app: "Haier IoT Services", category: "Other" },
    { pattern: /youversionapi\.com/i, app: "YouVersion Bible App", category: "Social Media" },
    { pattern: /weibo\.cn/i, app: "Weibo (CN Social)", category: "Social Media" },
    { pattern: /uniqlo\.com/i, app: "Uniqlo (E-Commerce)", category: "E-Commerce" },
    { pattern: /vietjetair\.com/i, app: "VietJet Air", category: "Social Media" },
    { pattern: /riauce\.com/i, app: "Riauce Ad Network", category: "Advertising" },
    { pattern: /inner-active\.com/i, app: "Inner-Active Ads", category: "Advertising" },
    { pattern: /presage\.io/i, app: "Presage Analytics", category: "Advertising" },
    { pattern: /adtidy\.org/i, app: "AdGuard / AdTidy", category: "Advertising" },
    { pattern: /cutt\.ly/i, app: "Cutt.ly URL Shortener", category: "CDN & Infra" },
    { pattern: /radio\.garden/i, app: "Radio Garden", category: "Social Media" },
    { pattern: /cpcdn\.com/i, app: "Generic CDN Service", category: "CDN & Infra" },
    { pattern: /komikav\.net/i, app: "Komikav (Manga Readers)", category: "Social Media" },
    { pattern: /journeesdelanimation\.com/i, app: "Animation Media", category: "Social Media" },
    { pattern: /super88site\.site|poolquest\.space|qqrpabc123\.com|imgmahasuhu\.io|viideey\.vip|thedise\.me|d728\.eu\.cfrxbrightiqk\.today|1k2spc36\.com|dewabola88bro\.xyz|edgeku\.com|acdtop\.com|dewartp6\.com|pgb27\.best|plaifrdcikf\.shop|antpeak\.com|incomerboxier\.cfd/i, app: "Suspect / Gambling / Adware", category: "Gambling" }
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
    console.log(`Fixed and Injected ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
