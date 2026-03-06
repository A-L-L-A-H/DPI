import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

// Find the line with ]; that terminates domainFingerprints
// It comes right after the last domain fingerprint entry
let fpEndLine = -1;
for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === '];') {
        fpEndLine = i;
        break;  // First ]; is the end of domainFingerprints
    }
}

console.log(`domainFingerprints array ends at line ${fpEndLine + 1}`);

// New entries to inject before the closing ];
const newPatterns = [
    `  { pattern: /jtexpress\\.com|jtexpress\\.com\\.cn|halojeindonesia\\.com/i, app: "J&T Express", category: "Logistics" },`,
    `  { pattern: /bing\\.net/i, app: "Bing Image CDN", category: "Search & Portals" },`,
    `  { pattern: /yandex\\.net/i, app: "Yandex CDN", category: "Search & Portals" },`,
    `  { pattern: /kissoflife\\.me/i, app: "Kiss of Life Fan Site", category: "Social Media" },`,
    `  { pattern: /ksord\\.com/i, app: "Kuaishou Data Collect", category: "Advertising" },`,
    `  { pattern: /ssstik\\.io/i, app: "TikTok Downloader Tools", category: "Other" },`,
    `  { pattern: /indosatooredoo\\.com|myim3.*\\.indosatooredoo\\.com/i, app: "Indosat Ooredoo (IOH)", category: "ISP & Network Infra" },`,
    `  { pattern: /mozgcp\\.net/i, app: "Mozilla / Firefox Cloud", category: "Cloud & Productivity" },`,
    `  { pattern: /duowan\\.com|yy\\.com/i, app: "YY / Duowan", category: "Social Media" },`,
    `  { pattern: /livekit\\.cloud/i, app: "LiveKit (RTC)", category: "CDN & Infra" },`,
    `  { pattern: /flightradar24\\.com/i, app: "FlightRadar24", category: "Social Media" },`,
    `  { pattern: /forter\\.com|cdn\\.forter\\.com/i, app: "Forter (Fraud Prevention)", category: "CDN & Infra" },`,
    `  { pattern: /wsimg\\.com/i, app: "GoDaddy Website Builder", category: "CDN & Infra" },`,
    `  { pattern: /zing\\.vn|zingmp3\\.vn/i, app: "Zing Music (VN)", category: "Social Media" },`,
    `  { pattern: /like\\.video|likee\\.video/i, app: "Likee (Short Video)", category: "Video Streaming" },`,
    `  { pattern: /notify\\.adobe\\.io|adobe\\.io/i, app: "Adobe Cloud API", category: "Cloud & Productivity" },`,
    `  { pattern: /azurewebsites\\.net|cloudapp\\.azure\\.com|azurefd\\.net/i, app: "Microsoft Azure Apps", category: "Cloud & Productivity" },`,
    `  { pattern: /gobiz\\.co\\.id/i, app: "GoBiz (Gojek Merchant)", category: "Fintech" },`,
    `  { pattern: /taboolanews\\.com/i, app: "Taboola News", category: "Advertising" },`,
    `  { pattern: /ibb\\.co/i, app: "ImgBB", category: "Social Media" },`,
    `  { pattern: /openweathermap\\.org/i, app: "OpenWeatherMap API", category: "Social Media" },`,
    `  { pattern: /avastbrowser\\.com|avast\\.com/i, app: "Avast Security", category: "CDN & Infra" },`,
    `  { pattern: /redflamenco\\.com/i, app: "RedFlamenco Games", category: "Gaming" },`,
    `  { pattern: /pixverse\\.ai/i, app: "Pixverse AI", category: "Social Media" },`,
    `  { pattern: /smartmeasure\\.in/i, app: "SmartMeasure Analytics", category: "Advertising" },`,
    `  { pattern: /xlaxiata\\.co\\.id|xl\\.co\\.id|myxl\\.id/i, app: "XL Axiata", category: "ISP & Network Infra" },`,
    `  { pattern: /samsungiotcloud\\.com|samsungdive\\.com/i, app: "Samsung IoT / Dive", category: "Device Services" },`,
    `  { pattern: /heytapdownload\\.com/i, app: "HeyTap Download (Oppo)", category: "Device Services" },`,
    `  { pattern: /a\\.co$/i, app: "Amazon Short URL", category: "E-Commerce" },`,
    `  { pattern: /seekcdn\\.com|seek\\.com\\.au/i, app: "Seek (Job Portal)", category: "Social Media" },`,
    `  { pattern: /agoda\\.net|agoda\\.com/i, app: "Agoda (Hotels)", category: "Social Media" },`,
    `  { pattern: /croxyproxy\\.com|croxyproxy\\.net/i, app: "CroxyProxy (Proxy)", category: "VPN & Proxy" },`,
    `  { pattern: /yalla\\.live|yallaplay\\.com/i, app: "Yalla (Voice Chat)", category: "Social Media" },`,
    `  { pattern: /ntppool\\.org/i, app: "NTP Pool Project", category: "Device Services" },`,
    `  { pattern: /cloudflareportal\\.com/i, app: "Cloudflare Portal", category: "CDN & Infra" },`,
    `  { pattern: /theengagelab\\.com/i, app: "Push Notifications (Engage Lab)", category: "Advertising" },`,
    `  { pattern: /moca\\.vn/i, app: "MOCA (Fintech VN)", category: "Fintech" },`,
    `  { pattern: /npr\\.org/i, app: "NPR (News)", category: "News & Media" },`,
    `  { pattern: /gstatic\\.cn/i, app: "Google CDN China", category: "CDN & Infra" },`,
    `  { pattern: /hltv\\.org/i, app: "HLTV (CS Esports)", category: "Gaming" },`,
    `  { pattern: /razersynapse\\.com|razer\\.com/i, app: "Razer Synapse", category: "Gaming" },`,
    `  { pattern: /sportfeeds\\.io/i, app: "Sport Feeds API", category: "Social Media" },`,
    `  { pattern: /app\\.link/i, app: "Branch Deep Links", category: "Advertising" },`,
    `  { pattern: /licelus\\.com/i, app: "Licelus (Pay/Finance)", category: "Fintech" },`,
    `  { pattern: /akaquill\\.net/i, app: "Akamai Quill CDN", category: "CDN & Infra" },`,
    `  { pattern: /gopaymascot\\.gopayminiapps\\.co\\.id|gopayminiapps\\.co\\.id/i, app: "GoPay Mini Apps", category: "Fintech" },`,
    `  { pattern: /aibansg\\.com/i, app: "AI Banking Services", category: "Fintech" },`,
    `  { pattern: /microsoft365\\.com/i, app: "Microsoft 365", category: "Cloud & Productivity" },`,
    `  { pattern: /binance\\.info|binance\\.com/i, app: "Binance", category: "Crypto" },`,
    `  { pattern: /riauce\\.com|obittolu\\.com/i, app: "Ad/Tracker Network", category: "Advertising" },`,
    `  { pattern: /commonservice\\.io/i, app: "Common Service API", category: "CDN & Infra" },`,
    `  { pattern: /wikisource\\.org|wikimedia\\.org/i, app: "Wikipedia / Wikimedia", category: "Education" },`,
    `  { pattern: /dmca\\.com/i, app: "DMCA Services", category: "CDN & Infra" },`,
    `  { pattern: /s\\.w\\.org/i, app: "WordPress Static", category: "CDN & Infra" },`,
    `  { pattern: /onetapapi\\.com/i, app: "OneTap API", category: "CDN & Infra" },`,
    `  { pattern: /isappcloud\\.com/i, app: "Samsung Isapp Cloud", category: "Device Services" },`,
    `  { pattern: /ocsp\\.godaddy\\.com/i, app: "GoDaddy OCSP/PKI", category: "CDN & Infra" },`,
];

// Deduplicate: only inject if not already in file
const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    // Extract the app name
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

// Insert before the closing ];
lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Injected ${toInject.length} new patterns. Array end was at line ${fpEndLine + 1}`);
