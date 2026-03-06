import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

let fpEndLine = -1;
for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === '];') {
        fpEndLine = i;
        break;
    }
}

const newPatterns = [
    // Outfit7 (Talking Tom games)
    `  { pattern: /outfit7\\.com/i, app: "Outfit7 (Talking Tom)", category: "Gaming" },`,
    // TrustPositif (Indonesian government block list)
    `  { pattern: /trustpositif\\.komdigi\\.go\\.id|komdigi\\.go\\.id/i, app: "Kominfo TrustPositif (ID Gov)", category: "ISP & Network Infra" },`,
    // Zynga games
    `  { pattern: /zynga\\.com/i, app: "Zynga Games", category: "Gaming" },`,
    // LiveChat lc.chat
    `  { pattern: /lc\\.chat|livechat\\.com/i, app: "LiveChat", category: "Messaging" },`,
    // Fandom (Wikia)
    `  { pattern: /fandom\\.com/i, app: "Fandom (Wikia)", category: "Social Media" },`,
    // LuluCDN (adult cam)
    `  { pattern: /lulucdn\\.com/i, app: "Lulu CDN (Adult)", category: "Adult Content" },`,
    // Google Share
    `  { pattern: /share\\.google/i, app: "Google Share", category: "Search & Portals" },`,
    // TradingView
    `  { pattern: /tradingview\\.com|charts-storage\\.tradingview\\.com/i, app: "TradingView", category: "Fintech" },`,
    // Microsoft CXCS (Copilot/Teams infra)
    `  { pattern: /cxcs\\.microsoft\\.net/i, app: "Microsoft Edge/Teams CDN", category: "Cloud & Productivity" },`,
    // Douyu (Chinese game streaming)
    `  { pattern: /douyu\\.com/i, app: "Douyu (Game Streaming CN)", category: "Video Streaming" },`,
    // TailwindCSS CDN
    `  { pattern: /tailwindcss\\.com|cdn\\.tailwindcss\\.com/i, app: "TailwindCSS CDN", category: "CDN & Infra" },`,
    // Gambling tante777f, rejekibetasia, mahesa189a, pvpbarios, xijurova
    `  { pattern: /tante777f\\.xyz|rejekibetasia\\.net|mahesa189a\\.live|pvpbarios\\.com|xijurova\\.xyz|linkrjb\\.me/i, app: "Indonesian Gambling Sites", category: "Gambling" },`,
    // Javideo CDN (adult)
    `  { pattern: /javideo\\.net/i, app: "JaVideo CDN (Adult)", category: "Adult Content" },`,
    // Mikale.me (Indonesian blog/tracker)
    `  { pattern: /mikale\\.me/i, app: "Mikale.me (Blog/Tracker)", category: "Social Media" },`,
    // Img-place CDN
    `  { pattern: /img-place\\.com/i, app: "Generic Image Hosting", category: "CDN & Infra" },`,
    // Craigslist direct
    `  { pattern: /craigslist\\.org/i, app: "Craigslist", category: "Social Media" },`,
    // BigO Live CDN static
    `  { pattern: /bigolive\\.tv/i, app: "Bigo Live", category: "Video Streaming" },`,
    // Binance fullspecial subdomains
    `  { pattern: /binance\\.info|binance\\.com|binance\\.cloud/i, app: "Binance Exchange", category: "Crypto" },`,
    // Antiphonal/WheCloud
    `  { pattern: /antiphonalglobal\\.com|whecloud\\.com/i, app: "Generic CDN", category: "CDN & Infra" },`,
    // Eaizzxhro suspicious
    `  { pattern: /eaizzxhro\\.com/i, app: "Generic Suspect Domain", category: "Advertising" },`,
    // Poltech3 suspect
    `  { pattern: /poltech3\\.com/i, app: "Suspect Ad Server", category: "Advertising" },`,
    // Bytegsdk DNS
    `  { pattern: /bytegsdk\\.com/i, app: "ByteDance SDK", category: "CDN & Infra" },`,
    // Hotstar (explicit separate entry for hotstar subdomain)
    `  { pattern: /hses5\\.hotstar\\.com/i, app: "Disney+ Hotstar", category: "Video Streaming" },`,
    // PixNova AI
    `  { pattern: /pixnova\\.ai/i, app: "PixNova AI Video", category: "Social Media" },`,
    // Cloudflare portal entries
    `  { pattern: /cloudflareportal\\.com/i, app: "Cloudflare Portal", category: "CDN & Infra" },`,
    // NTP pool
    `  { pattern: /ntppool\\.org/i, app: "NTP Pool", category: "Device Services" },`,
    // SsticK io TikTok downloader
    `  { pattern: /ssstik\\.io/i, app: "TikTok Downloader", category: "Other" },`,
];

const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Batch 11: Injected ${toInject.length} new patterns.`);
