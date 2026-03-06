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
    // Obittolu - generic tracker/ad
    `  { pattern: /obittolu\\.com/i, app: "Generic Ad Tracker", category: "Advertising" },`,
    // Indosat subdomain
    `  { pattern: /myxl\\.xlaxiata\\.co\\.id|rinjani\\.myxl/i, app: "XL MyXL App", category: "ISP & Network Infra" },`,
    `  { pattern: /myim3.*\\.indosatooredoo\\.com|indosatooredoo\\.com/i, app: "Indosat Ooredoo", category: "ISP & Network Infra" },`,
    // CurseForge (game mods)
    `  { pattern: /curseforge\\.com/i, app: "CurseForge (Game Mods)", category: "Gaming" },`,
    // Qasir POS
    `  { pattern: /qasir\\.id/i, app: "Qasir POS (Indonesia)", category: "Fintech" },`,
    // Realme IoT
    `  { pattern: /realme\\.com/i, app: "Realme Device Services", category: "Device Services" },`,
    // Adobe login
    `  { pattern: /adobelogin\\.com/i, app: "Adobe Login / SSO", category: "Cloud & Productivity" },`,
    // BukaTravel
    `  { pattern: /bukatravel\\.id/i, app: "BukaTravel (Bukalapak)", category: "Social Media" },`,
    // LRCLib (lyrics)
    `  { pattern: /lrclib\\.net/i, app: "LRCLib Lyrics", category: "Social Media" },`,
    // Privacy Center (consent)
    `  { pattern: /privacy-center\\.org/i, app: "Privacy Center SDK", category: "Advertising" },`,
    // CloudMU CDN Indonesia
    `  { pattern: /cloudmu\\.id/i, app: "CloudMU CDN (ID)", category: "CDN & Infra" },`,
    // MoonlightCamera P2P
    `  { pattern: /moonlightcamera\\.com/i, app: "Moonlight Camera P2P", category: "Other" },`,
    // iQIYI China TV (gitv)
    `  { pattern: /gitv\\.tv|ptqy\\.gitv\\.tv/i, app: "iQIYI GITV CDN", category: "Video Streaming" },`,
    // Gambling sites higher counts
    `  { pattern: /vip555ku\\.com|siap12\\.vip/i, app: "Online Gambling (Illegal)", category: "Gambling" },`,
    // Seduniajos gambling
    `  { pattern: /seduniajos\\.com/i, app: "Online Gambling", category: "Gambling" },`,
    // GoodOmens Let's Fish game
    `  { pattern: /goodomensplus\\.com|letsfish2.*\\.cf-tsg\\.net/i, app: "Let's Fish Game", category: "Gaming" },`,
    // TikCoin (crypto scam)
    `  { pattern: /tikcoin\\.info/i, app: "TikCoin (Crypto Scam)", category: "Crypto" },`,
    // Inner-Active (now Outbrain)
    `  { pattern: /inner-active\\.com/i, app: "Inner-Active Ads (Outbrain)", category: "Advertising" },`,
    // Google Play games usercontent
    `  { pattern: /baca\\.co\\.id/i, app: "Baca.co.id (Reading App)", category: "Social Media" },`,
    // N0909 domain
    `  { pattern: /n0909\\.com/i, app: "N0909 (Anime/Video CDN)", category: "CDN & Infra" },`,
    // Vidi64 - generic streaming
    `  { pattern: /vidi64\\.com/i, app: "Vidi64 Streaming", category: "Video Streaming" },`,
    // Myvidplay
    `  { pattern: /myvidplay\\.com/i, app: "MyVidplay Video", category: "Video Streaming" },`,
    // Eavideo
    `  { pattern: /eavideo\\.net/i, app: "EaVideo Adult Streaming", category: "Adult Content" },`,
    // Example.org  
    `  { pattern: /example\\.org/i, app: "Example / Test Domain", category: "CDN & Infra" },`,
    // check-ip AWS
    `  { pattern: /check-ip\\.aws\\.a2z\\.com/i, app: "AWS Connectivity Check", category: "CDN & Infra" },`,
    // Cloudflarestorage r2 direct
    `  { pattern: /pub-[a-f0-9]+\\.r2\\.dev/i, app: "Cloudflare R2 Public", category: "CDN & Infra" },`,
    // Valve / GCloudCS
    `  { pattern: /voice\\.gcloudcs\\.com/i, app: "Google Cloud Voice API", category: "Cloud & Productivity" },`,
    // Tokopedia app.link
    `  { pattern: /tokopedia\\.app\\.link/i, app: "Tokopedia Deep Link", category: "E-Commerce" },`,
    // GoPay mascot
    `  { pattern: /gopaymascot\\.gopayminiapps/i, app: "GoPay Mini Apps", category: "Fintech" },`,
    // Tencent TRTC
    `  { pattern: /trtc\\.time\\.tencent-cloud\\.com/i, app: "Tencent TRTC (RTC)", category: "CDN & Infra" },`,
    // kisoflife fan site (Korean pop)
    `  { pattern: /kissoflife\\.me/i, app: "Kiss of Life Fan Community", category: "Social Media" },`,
    // Adskeren (Indonesian gambling/ads)
    `  { pattern: /adskeren-dewi11\\.com/i, app: "Online Gambling (Illegal)", category: "Gambling" },`,
    // Binance WS/Stream
    `  { pattern: /themis\\.binance\\.info|fstream\\.binance\\.info|stream\\.binance\\.info|dstream\\.binance\\.info/i, app: "Binance", category: "Crypto" },`,
    // Halo JNE
    `  { pattern: /api\\.halojeindonesia\\.com/i, app: "Halo JNE (Logistics)", category: "Logistics" },`,
    // ConnectivityCheck gstatic.cn
    `  { pattern: /connectivitycheck\\.gstatic\\.cn/i, app: "Google Connectivity Check", category: "CDN & Infra" },`,
    // Ntppool
    `  { pattern: /ntppool\\.org|www\\.ntppool\\.org/i, app: "NTP Pool", category: "Device Services" },`,
    // Agoda CDN
    `  { pattern: /cdn0\\.agoda\\.net/i, app: "Agoda CDN", category: "CDN & Infra" },`,
    // Seekcdn (Seek job)
    `  { pattern: /seekcdn\\.com/i, app: "Seek Job Portal CDN", category: "CDN & Infra" },`,
    // A.co Amazon short URL
    `  { pattern: /^a\\.co$/i, app: "Amazon Short URL", category: "E-Commerce" },`,
    // Fountainhead (Australian consulting)
    `  { pattern: /fountainhead\\.com\\.au/i, app: "Fountainhead AU", category: "Other" },`,
    // Apple News
    `  { pattern: /apple\\.news|c\\.apple\\.news/i, app: "Apple News", category: "News & Media" },`,
    // Renjani XL alias
    `  { pattern: /xlaxiata\\.co\\.id/i, app: "XL Axiata", category: "ISP & Network Infra" },`,
    // Valorant riotcdn secure
    `  { pattern: /valorant\\.secure\\.dyn\\.riotcdn\\.net/i, app: "Riot Games (Valorant)", category: "Gaming" },`,
    // Youtube nocookie / youtu.be
    `  { pattern: /youtu\\.be/i, app: "YouTube Short URL", category: "Video Streaming" },`,
];

const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Batch 9: Injected ${toInject.length} new patterns.`);
