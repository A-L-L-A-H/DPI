import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

// Find the domainFingerprints closing ]; - first one in file
let fpEndLine = -1;
for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === '];') {
        fpEndLine = i;
        break;
    }
}

const newPatterns = [
    // TikTok variants
    `  { pattern: /tiktokv\\.eu|tiktokv\\.us|tiktokv\\.in|tiktokv\\.com/i, app: "TikTok", category: "Video Streaming" },`,
    // Bigo Live (fix - prev pattern used literal pipe inside string)
    `  { pattern: /bigo\\.sg|bigo\\.tv|bigo-live\\.com|bigolive\\.tv/i, app: "Bigo Live", category: "Video Streaming" },`,
    // Craigslist
    `  { pattern: /craigslist\\.org/i, app: "Craigslist", category: "Social Media" },`,
    // GCloudCS
    `  { pattern: /gcloudcs\\.com/i, app: "Google Cloud Edge", category: "CDN & Infra" },`,
    // R2 public bucket
    `  { pattern: /\\.r2\\.dev$/i, app: "Cloudflare R2 Public Bucket", category: "CDN & Infra" },`,
    // Axis Indonesia
    `  { pattern: /axis\\.co\\.id|axisnet\\.id/i, app: "Axis (XL Axiata)", category: "ISP & Network Infra" },`,
    // BabyBus
    `  { pattern: /babybus\\.com/i, app: "BabyBus (Kids App)", category: "Gaming" },`,
    // Photo Grid
    `  { pattern: /photogrid\\.app/i, app: "PhotoGrid App", category: "Social Media" },`,
    // OLX Indonesia
    `  { pattern: /olxtabo\\.com|olxautos\\.id|olx\\.co\\.id/i, app: "OLX Indonesia", category: "Social Media" },`,
    // AliExpress Media
    `  { pattern: /aliexpress-media\\.com/i, app: "AliExpress Media CDN", category: "CDN & Infra" },`,
    // Aptoide
    `  { pattern: /aptoide\\.com|payflowsdk\\.aptoide\\.com/i, app: "Aptoide App Store", category: "Device Services" },`,
    // Truecaller
    `  { pattern: /truecallerstatic\\.com|truecaller\\.com/i, app: "Truecaller", category: "Social Media" },`,
    // Ticket master
    `  { pattern: /ticketmaster\\.com/i, app: "Ticketmaster", category: "Social Media" },`,
    // MikoPay Indonesia
    `  { pattern: /mikopay\\.id/i, app: "MikoPay (Fintech)", category: "Fintech" },`,
    // YouTube nocookie
    `  { pattern: /youtube-nocookie\\.com/i, app: "YouTube (Embed)", category: "Video Streaming" },`,
    // Samsung RS/Pass
    `  { pattern: /samsungrs\\.com|samsungpass\\.com/i, app: "Samsung Services", category: "Device Services" },`,
    // Freenet Mail (DE)
    `  { pattern: /freenet\\.de/i, app: "Freenet Mail (DE)", category: "Messaging" },`,
    // IANA
    `  { pattern: /iana\\.org/i, app: "IANA / Internet Standards", category: "CDN & Infra" },`,
    // Huawei Cloud
    `  { pattern: /cloud\\.huawei\\.com/i, app: "Huawei Cloud", category: "Cloud & Productivity" },`,
    // STIS (Indonesian Univ)
    `  { pattern: /stis\\.ac\\.id/i, app: "STIS Polytechnic (Indonesia)", category: "Education" },`,
    // Klook
    `  { pattern: /klook\\.com/i, app: "Klook (Travel)", category: "Social Media" },`,
    // Mekari (Indonesian SaaS)
    `  { pattern: /mekari\\.com/i, app: "Mekari (Indonesian SaaS)", category: "Enterprise SaaS" },`,
    // Microsoft auth CDN
    `  { pattern: /msauth\\.net|msftauth\\.net/i, app: "Microsoft Authentication CDN", category: "Cloud & Productivity" },`,
    // NetEase 126.net
    `  { pattern: /126\\.net/i, app: "NetEase CDN (163/126)", category: "CDN & Infra" },`,
    // Google Play Games / H5
    `  { pattern: /usercontent\\.goog/i, app: "Google User Content Hosting", category: "CDN & Infra" },`,
    // Bedrock / Minecraft network
    `  { pattern: /hivebedrock\\.network/i, app: "Hive Bedrock (Minecraft)", category: "Gaming" },`,
    // LastWar / Shumei
    `  { pattern: /shumei-api\\.lastwargame\\.com|lastwargame\\.com/i, app: "Last War Game", category: "Gaming" },`,
    // Intercom explicit API
    `  { pattern: /api-iam\\.intercom\\.io|intercom\\.io/i, app: "Intercom", category: "Messaging" },`,
    // change.org
    `  { pattern: /change\\.org/i, app: "Change.org (Petitions)", category: "Social Media" },`,
    // datatables CDN
    `  { pattern: /datatables\\.net/i, app: "DataTables JS Library", category: "CDN & Infra" },`,
    // XNXX video + fly domain
    `  { pattern: /xmsae\\.sbs|ishano456\\.sbs|pha5102cdga\\.xyz|tokio77|tokyo77|streamas/i, app: "Adult/Illegal Streaming", category: "Adult Content" },`,
    // Gogobli (Indonesia e-commerce)  
    `  { pattern: /gogobli\\.com/i, app: "Gogobli (E-Commerce ID)", category: "E-Commerce" },`,
    // TeviCDN
    `  { pattern: /tevicdn\\.com/i, app: "Tevi (Video CDN)", category: "CDN & Infra" },`,
    // Atlassian
    `  { pattern: /atlassian\\.net|atlassian\\.com/i, app: "Atlassian (Jira/Confluence)", category: "Enterprise SaaS" },`,
    // Flynas (Airline)
    `  { pattern: /flynas\\.com/i, app: "Flynas (Airlines)", category: "Social Media" },`,
    // SportsFeeds
    `  { pattern: /sportfeeds\\.io/i, app: "SportsFeeds API", category: "Social Media" },`,
    // Royal Match (game on CloudFunctions)
    `  { pattern: /royal-match|cloudfunctions\\.net/i, app: "Google Cloud Functions", category: "Cloud & Productivity" },`,
    // Livetvgo.my.id
    `  { pattern: /livetvgo\\.my\\.id/i, app: "Live TV Go (Malaysia)", category: "Video Streaming" },`,
    // SSL.com certificates
    `  { pattern: /ssl\\.com|ocsps\\.ssl\\.com/i, app: "SSL.com Certificates", category: "CDN & Infra" },`,
    // Enchanted / Galaxite (Minecraft)
    `  { pattern: /enchanted\\.gg|galaxite\\.net/i, app: "Minecraft Networks", category: "Gaming" },`,
    // youtu.be (YouTube short)
    `  { pattern: /youtu\\.be/i, app: "YouTube Short URL", category: "Video Streaming" },`,
    // CepatQris (Indonesia QR fintech)
    `  { pattern: /cepatqrismasuk\\.com/i, app: "CepatQRIS Masuk (Fintech ID)", category: "Fintech" },`,
    // Cipaishe / Laigujp camera app
    `  { pattern: /cipaishe\\.com/i, app: "Cipaishe Camera App", category: "Social Media" },`,
    // GTM Alias
    `  { pattern: /gtm-a4b8\\.com/i, app: "Google Tag Manager (Custom Domain)", category: "Advertising" },`,
    // Livesport OTT CZ
    `  { pattern: /cra\\.cz|livesport-ott-images/i, app: "LiveSport CZ", category: "Social Media" },`,
    // PureAPK
    `  { pattern: /pureapk\\.com/i, app: "PureAPK Store", category: "Device Services" },`,
    // OlxToTo (gambling link)
    `  { pattern: /olxtoto\\.dev/i, app: "OLX Gambling (Illegal)", category: "Gambling" },`,
    // Bocoran / gambling site
    `  { pattern: /dingdong83401\\.com|super88site\\.site|poolquest\\.space/i, app: "Gambling Sites", category: "Gambling" },`,
    // QyxGame
    `  { pattern: /qyxgame\\.com/i, app: "QYX Games", category: "Gaming" },`,
    // MyBoGames
    `  { pattern: /mybogames\\.com/i, app: "MyBoGames", category: "Gaming" },`,
    // Hsprotect
    `  { pattern: /hsprotect\\.net/i, app: "HackerShield Security", category: "CDN & Infra" },`,
    // OwnarEna 
    `  { pattern: /ownarena\\.com/i, app: "OwnArena Games", category: "Gaming" },`,
};

const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Batch 7: Injected ${toInject.length} new patterns. Skipped ${newPatterns.length - toInject.length} existing.`);
