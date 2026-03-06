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
    `  { pattern: /tiktokv\\.eu|tiktokv\\.us|tiktokv\\.in/i, app: "TikTok EU/US Variants", category: "Video Streaming" },`,
    `  { pattern: /bigo\\.sg|bigo\\.tv|bigolive\\.tv|bigo-live\\.com/i, app: "Bigo Live", category: "Video Streaming" },`,
    `  { pattern: /craigslist\\.org/i, app: "Craigslist", category: "Social Media" },`,
    `  { pattern: /gcloudcs\\.com/i, app: "Google Cloud Edge", category: "CDN & Infra" },`,
    `  { pattern: /\\.r2\\.dev/i, app: "Cloudflare R2 Public Bucket", category: "CDN & Infra" },`,
    `  { pattern: /axis\\.co\\.id|axisnet\\.id/i, app: "Axis (XL Axiata)", category: "ISP & Network Infra" },`,
    `  { pattern: /babybus\\.com/i, app: "BabyBus Kids App", category: "Gaming" },`,
    `  { pattern: /photogrid\\.app/i, app: "PhotoGrid App", category: "Social Media" },`,
    `  { pattern: /olx\\.co\\.id|olxtab\\.com|olxautos/i, app: "OLX Indonesia", category: "Social Media" },`,
    `  { pattern: /aliexpress-media\\.com/i, app: "AliExpress Media CDN", category: "CDN & Infra" },`,
    `  { pattern: /aptoide\\.com/i, app: "Aptoide App Store", category: "Device Services" },`,
    `  { pattern: /truecallerstatic\\.com|truecaller\\.com/i, app: "Truecaller", category: "Social Media" },`,
    `  { pattern: /ticketmaster\\.com/i, app: "Ticketmaster", category: "Social Media" },`,
    `  { pattern: /mikopay\\.id/i, app: "MikoPay Fintech", category: "Fintech" },`,
    `  { pattern: /youtube-nocookie\\.com|youtu\\.be/i, app: "YouTube", category: "Video Streaming" },`,
    `  { pattern: /samsungrs\\.com|samsungpass\\.com/i, app: "Samsung Pass Services", category: "Device Services" },`,
    `  { pattern: /freenet\\.de/i, app: "Freenet Mail", category: "Messaging" },`,
    `  { pattern: /iana\\.org/i, app: "IANA Internet Standards", category: "CDN & Infra" },`,
    `  { pattern: /cloud\\.huawei\\.com/i, app: "Huawei Cloud API", category: "Cloud & Productivity" },`,
    `  { pattern: /stis\\.ac\\.id/i, app: "STIS Polytechnic Indonesia", category: "Education" },`,
    `  { pattern: /klook\\.com/i, app: "Klook Travel", category: "Social Media" },`,
    `  { pattern: /mekari\\.com/i, app: "Mekari SaaS", category: "Enterprise SaaS" },`,
    `  { pattern: /msauth\\.net|msftauth\\.net/i, app: "Microsoft Auth CDN", category: "Cloud & Productivity" },`,
    `  { pattern: /126\\.net/i, app: "NetEase CDN", category: "CDN & Infra" },`,
    `  { pattern: /usercontent\\.goog/i, app: "Google User Content", category: "CDN & Infra" },`,
    `  { pattern: /hivebedrock\\.network/i, app: "Hive Bedrock Minecraft", category: "Gaming" },`,
    `  { pattern: /lastwargame\\.com/i, app: "Last War Game", category: "Gaming" },`,
    `  { pattern: /intercom\\.io/i, app: "Intercom", category: "Messaging" },`,
    `  { pattern: /change\\.org/i, app: "Change.org", category: "Social Media" },`,
    `  { pattern: /datatables\\.net/i, app: "DataTables JS", category: "CDN & Infra" },`,
    `  { pattern: /gogobli\\.com/i, app: "Gogobli E-Commerce", category: "E-Commerce" },`,
    `  { pattern: /tevicdn\\.com/i, app: "Tevi CDN", category: "CDN & Infra" },`,
    `  { pattern: /atlassian\\.net|atlassian\\.com/i, app: "Atlassian Jira/Confluence", category: "Enterprise SaaS" },`,
    `  { pattern: /flynas\\.com/i, app: "Flynas Airlines", category: "Social Media" },`,
    `  { pattern: /cloudfunctions\\.net/i, app: "Google Cloud Functions", category: "Cloud & Productivity" },`,
    `  { pattern: /livetvgo\\.my\\.id/i, app: "Live TV Go", category: "Video Streaming" },`,
    `  { pattern: /ocsps\\.ssl\\.com/i, app: "SSL.com Certificates", category: "CDN & Infra" },`,
    `  { pattern: /enchanted\\.gg|galaxite\\.net/i, app: "Minecraft Servers", category: "Gaming" },`,
    `  { pattern: /cepatqrismasuk\\.com/i, app: "CepatQRIS Fintech", category: "Fintech" },`,
    `  { pattern: /cipaishe\\.com/i, app: "Cipaishe Camera App", category: "Social Media" },`,
    `  { pattern: /pureapk\\.com/i, app: "PureAPK Store", category: "Device Services" },`,
    `  { pattern: /olxtoto\\.dev/i, app: "OLX Toto Gambling", category: "Gambling" },`,
    `  { pattern: /dingdong83401\\.com|super88site\\.site|poolquest\\.space/i, app: "Gambling Sites", category: "Gambling" },`,
    `  { pattern: /qyxgame\\.com/i, app: "QYX Games", category: "Gaming" },`,
    `  { pattern: /mybogames\\.com/i, app: "MyBoGames", category: "Gaming" },`,
    `  { pattern: /hsprotect\\.net/i, app: "HackerShield Security", category: "CDN & Infra" },`,
    `  { pattern: /ownarena\\.com/i, app: "OwnArena Games", category: "Gaming" },`,
    `  { pattern: /gopayminiapps\\.co\\.id/i, app: "GoPay Mini Apps", category: "Fintech" },`,
    `  { pattern: /aibansg\\.com/i, app: "AI Banking Services", category: "Fintech" },`,
    `  { pattern: /licelus\\.com/i, app: "Licelus Finance", category: "Fintech" },`,
    `  { pattern: /akaquill\\.net/i, app: "Akamai Quill CDN", category: "CDN & Infra" },`,
    `  { pattern: /app\\.link/i, app: "Branch Deep Links", category: "Advertising" },`,
    `  { pattern: /cra\\.cz/i, app: "LiveSport CZ", category: "Social Media" },`,
    `  { pattern: /gtm-a4b8\\.com/i, app: "Google Tag Manager Custom", category: "Advertising" },`,
    `  { pattern: /mobilegamestats\\.com/i, app: "Mobile Game Analytics", category: "Advertising" },`,
    `  { pattern: /pastilsrenneguid\\.cyou|meowingdipalapielet\\.cfd|funderjuletututni\\.cyou|kiackepeus\\.cyou/i, app: "Generic Ad/Tracker (Suspect)", category: "Advertising" },`,
    `  { pattern: /gjacky\\.com/i, app: "Generic CDN/Tracker", category: "CDN & Infra" },`,
    `  { pattern: /commonservice\\.io/i, app: "Common Services CDN", category: "CDN & Infra" },`,
    `  { pattern: /domepi\\.xyz/i, app: "Generic Tracker/Ads", category: "Advertising" },`,
    `  { pattern: /cgaapp\\.com/i, app: "CGA App (Chinese Mobile)", category: "Social Media" },`,
];

const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Batch 7: Injected ${toInject.length} new patterns.`);
