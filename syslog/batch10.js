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
    // Zopim/Zendesk Chat
    `  { pattern: /zopim\\.com/i, app: "Zendesk Chat (Zopim)", category: "Messaging" },`,
    // Crisp Chat
    `  { pattern: /crisp\\.chat/i, app: "Crisp Chat", category: "Messaging" },`,
    // Google Forms short
    `  { pattern: /forms\\.gle/i, app: "Google Forms", category: "Cloud & Productivity" },`,
    // Zepeto (Metaverse/avatar)
    `  { pattern: /zepeto\\.me|zepeto\\.com/i, app: "Zepeto", category: "Social Media" },`,
    // Finteza analytics
    `  { pattern: /finteza\\.com/i, app: "Finteza Analytics", category: "Advertising" },`,
    // Imperva DNS
    `  { pattern: /impervadns\\.net/i, app: "Imperva WAF/CDN", category: "CDN & Infra" },`,
    // fb.me Facebook short
    `  { pattern: /fb\\.me/i, app: "Facebook Short URL", category: "Social Media" },`,
    // ig.me Instagram short
    `  { pattern: /ig\\.me|www\\.ig\\.me/i, app: "Instagram Short URL", category: "Social Media" },`,
    // Brave browser updates
    `  { pattern: /bravesoftware\\.com/i, app: "Brave Browser", category: "Cloud & Productivity" },`,
    // LaunchDarkly feature flags
    `  { pattern: /launchdarkly\\.com/i, app: "LaunchDarkly Feature Flags", category: "Enterprise SaaS" },`,
    // CubeCraft Minecraft
    `  { pattern: /cubecraft\\.net/i, app: "CubeCraft Minecraft", category: "Gaming" },`,
    // UCWeb img
    `  { pattern: /ucweb\\.com|uc\\.cn/i, app: "UC Browser / UCWeb", category: "Cloud & Productivity" },`,
    // Amazon EU short
    `  { pattern: /amzn\\.eu|amzn\\.to/i, app: "Amazon Short URL", category: "E-Commerce" },`,
    // ChordTela music
    `  { pattern: /chordtela\\.com/i, app: "ChordTela (Music Chords)", category: "Social Media" },`,
    // BandLab music creation
    `  { pattern: /bandlab\\.com/i, app: "BandLab (Music)", category: "Social Media" },`,
    // SpurdoVerse (adult/crypto?)
    `  { pattern: /spurdoverse\\.app/i, app: "SpurdoVerse", category: "Social Media" },`,
    // MisterHorse/Adobe plugin
    `  { pattern: /misterhorse\\.com/i, app: "Mister Horse (AE Plugins)", category: "Social Media" },`,
    // Quran NU Indonesia
    `  { pattern: /nu\\.or\\.id|quran\\.nu\\.or\\.id/i, app: "NU Online (Islamic ID)", category: "Education" },`,
    // VigaFestival (gambling/ads)
    `  { pattern: /vigafestival\\.com/i, app: "Online Gambling/Festival", category: "Gambling" },`,
    // s.id (Indonesian URL shortener)
    `  { pattern: /s\\.id/i, app: "s.id URL Shortener (ID)", category: "CDN & Infra" },`,
    // Dashboard Zopim already done above
    // Cloudflare ok (validation)
    `  { pattern: /cloudflareok\\.com/i, app: "Cloudflare Validation", category: "CDN & Infra" },`,
    // RapidSSL
    `  { pattern: /rapidssl\\.com/i, app: "RapidSSL Certificate", category: "CDN & Infra" },`,
    // Yahoo Japan CDN
    `  { pattern: /yimg\\.jp/i, app: "Yahoo Japan CDN", category: "Search & Portals" },`,
    // Stape.io (server-side GTM)
    `  { pattern: /stape\\.io/i, app: "Stape GTM Server-Side", category: "Advertising" },`,
    // Binance cloud sensors
    `  { pattern: /sensors\\.binance\\.cloud/i, app: "Binance Analytics", category: "Crypto" },`,
    // ByteGSDK DNS
    `  { pattern: /bytegsdk\\.com|ttdns2\\.com/i, app: "ByteDance SDK DNS", category: "CDN & Infra" },`,
    // Microsoft365 explicit
    `  { pattern: /microsoft365\\.com/i, app: "Microsoft 365", category: "Cloud & Productivity" },`,
    // Poltech (gambling/scam)
    `  { pattern: /poltech3\\.com/i, app: "Suspect Ad Server", category: "Advertising" },`,
    // PixNova AI
    `  { pattern: /pixnova\\.ai/i, app: "PixNova AI", category: "Social Media" },`,
    // USDT Gambling
    `  { pattern: /usdtmawartoto\\.com/i, app: "Online Gambling (Illegal)", category: "Gambling" },`,
    // Static CDN DSP test
    `  { pattern: /dspusefultest\\.top/i, app: "DSP Useful Test CDN", category: "Advertising" },`,
    // Worst41fj game (gambling?)
    `  { pattern: /worst41fj\\.com/i, app: "Online Gambling / Game", category: "Gambling" },`,
    // Cloudcell.com
    `  { pattern: /cloudcell\\.com/i, app: "Cloud Cell Services", category: "ISP & Network Infra" },`,
    // GreatJS
    `  { pattern: /greatejs\\.com/i, app: "GreateJS CDN", category: "CDN & Infra" },`,
    // s.yimg.jp (already yahoo above)
    // Yimg explicit
    `  { pattern: /s\\.yimg\\.jp/i, app: "Yahoo Japan Image CDN", category: "Search & Portals" },`,
    // STATUS RapidSSL
    `  { pattern: /status\\.rapidssl\\.com/i, app: "RapidSSL OCSP", category: "CDN & Infra" },`,
    // Agoda net cdn
    `  { pattern: /agoda\\.net/i, app: "Agoda CDN", category: "CDN & Infra" },`,
    // Eyeball/Prod SSM via static
    `  { pattern: /pha5102cdga\\.xyz|xmsae\\.sbs|ishano456\\.sbs|ytv879\\.com/i, app: "Adult / Illegal Streaming", category: "Adult Content" },`,
    // Wikisource explicit
    `  { pattern: /wikisource\\.org/i, app: "Wikisource (Wikimedia)", category: "Education" },`,
    // Flickr / SmugMug
    `  { pattern: /flickr\\.com|staticflickr\\.com/i, app: "Flickr", category: "Social Media" },`,
    // VK / VKontakte
    `  { pattern: /vk\\.com|vk\\.me/i, app: "VK Social Network", category: "Social Media" },`,
    // Quran.com
    `  { pattern: /quran\\.com/i, app: "Quran.com", category: "Education" },`,
    // Disqus
    `  { pattern: /disqus\\.com/i, app: "Disqus Comments", category: "Social Media" },`,
    // Payu payment (Indonesian/Global)
    `  { pattern: /payu\\.in|payu\\.com/i, app: "PayU Payment", category: "Fintech" },`,
    // Wise transfer
    `  { pattern: /wise\\.com|transferwise\\.com/i, app: "Wise Money Transfer", category: "Fintech" },`,
];

const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Batch 10: Injected ${toInject.length} new patterns.`);
