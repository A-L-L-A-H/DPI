import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let content = fs.readFileSync(path, 'utf8');

// 1. Refine existing patterns directly in the content
content = content.replace(/\/tiktok\\.com\\|tiktokv\\.com\\|tiktokcdn\\.com\\|musical\\.ly\\|tiktokcdn-eu\\.com\\|tiktokcdn-us\\.com\\|tiktokpangle\\.us\\|i18n-pglstatp\\.com\\|ibyteimg\\.com\\|isnssdk\\.com\\|byteglb\\.com\\|byteoversea\\.net\\|ibytedtos\\.com\\|tiktokrow-cdn\\.com\\|ttlivecdn\\.com\\|byteeffecttos-g\\.com\\|ttwstatic\\.com\\|ovscdns\\.net\\|sgsnssdk\\.com\\|tiktokglobalshop\\.com/i /, '/tiktok\\.com|tiktokv\\.com|tiktokcdn\\.com|musical\\.ly|tiktokcdn-eu\\.com|tiktokcdn-us\\.com|tiktokpangle\\.us|i18n-pglstatp\\.com|ibyteimg\\.com|isnssdk\\.com|byteglb\\.com|byteoversea\\.net|ibytedtos\\.com|tiktokrow-cdn\\.com|ttlivecdn\\.com|byteeffecttos-g\\.com|ttwstatic\\.com|ovscdns\\.net|sgsnssdk\\.com|tiktokglobalshop\\.com|tiktokv\\.eu|tiktokv\\.us|tiktokv\\.in/i');

content = content.replace(/\/samsungdm\\.com\\|secb2b\\.com\\|samsungosp\\.com/i /, '/samsungdm\\.com|secb2b\\.com|samsungosp\\.com|samsungiotcloud\\.com|samsungdive\\.com/i');

// 2. Add new patterns before the last ]; of domainFingerprints
// We know domainFingerprints ends at line 1315 approx.
// Let's use a more robust way: find the first ]; after domainFingerprints = [

const newEntries = [
    { pattern: /jtexpress\.com|jtexpress\.com\.cn|halojeindonesia\.com/i, app: "J&T Express", category: "Logistics" },
    { pattern: /bing\.net|bing\.com/i, app: "Bing (Microsoft)", category: "Search & Portals" },
    { pattern: /yandex\.net|yandex\.ru/i, app: "Yandex", category: "Search & Portals" },
    { pattern: /kissoflife\.me/i, app: "Kiss of Life (K-Pop)", category: "Social Media" },
    { pattern: /ksord\.com|kuaishou\.com|kwai\.net/i, app: "SnackVideo / Kwai Infrastructure", category: "CDN & Infra" },
    { pattern: /ssstik\.io|tiktokdownload/i, app: "TikTok Downloader / Utils", category: "Other" },
    { pattern: /indosatooredoo\.com|indosat\.com|ioh\.co\.id/i, app: "Indosat Ooredoo (IOH)", category: "ISP & Network Infra" },
    { pattern: /mozgcp\.net|mozilla\.com|firefox\.com/i, app: "Mozilla / Firefox Cloud", category: "Cloud & Productivity" },
    { pattern: /duowan\.com|yy\.com/i, app: "YY / Duowan (Gaming/Video)", category: "Social Media" },
    { pattern: /livekit\.cloud/i, app: "LiveKit (RTC Infrastructure)", category: "CDN & Infra" },
    { pattern: /flightradar24\.com/i, app: "FlightRadar24", category: "Social Media" },
    { pattern: /forter\.com/i, app: "Forter (Fraud Prevention/Security)", category: "CDN & Infra" },
    { pattern: /wsimg\.com|godaddy\.com/i, app: "GoDaddy / Wsimg Assets", category: "CDN & Infra" },
    { pattern: /zing\.vn|zingmp3\.vn/i, app: "Zing (Music/Portal VN)", category: "Social Media" },
    { pattern: /like\.video/i, app: "Likee (Short Video)", category: "Video Streaming" },
    { pattern: /adobe\.io/i, app: "Adobe Cloud API", category: "Cloud & Productivity" },
    { pattern: /azurewebsites\.net|cloudapp\.azure\.com/i, app: "Microsoft Azure (Apps/Cloud)", category: "Cloud & Productivity" },
    { pattern: /gobiz\.co\.id/i, app: "GoBiz (Gojek Merchant)", category: "Fintech" },
    { pattern: /rapidssl\.com|digicert\.com/i, app: "SSL/Security Certificates", category: "CDN & Infra" },
    { pattern: /taboolanews\.com|taboola\.com/i, app: "Taboola (News/Ads)", category: "Advertising" },
    { pattern: /ibb\.co/i, app: "ImgBB (Image Hosting)", category: "Social Media" },
    { pattern: /openweathermap\.org/i, app: "OpenWeatherMap", category: "Social Media" },
    { pattern: /avastbrowser\.com|avast\.com/i, app: "Avast Security", category: "CDN & Infra" },
    { pattern: /redflamenco\.com/i, app: "RedFlamenco (Gaming/Apps)", category: "Social Media" },
    { pattern: /pixverse\.ai/i, app: "Pixverse AI (Video Gen)", category: "Social Media" },
    { pattern: /smartmeasure\.in/i, app: "SmartMeasure (Indonesian Analytics)", category: "Advertising" }
];

let injectedCount = 0;
newEntries.forEach(entry => {
    if (!content.includes(entry.app)) {
        const entryStr = `  { pattern: ${entry.pattern.toString()}, app: "${entry.app}", category: "${entry.category}" },\n`;
        // We find the first '];' and replace it. 
        // CAUTION: '];' exists multiple times. We need the one for domainFingerprints.
        // It's ALWAYS the first one in the file because domainFingerprints is the first export.
        content = content.replace('];', entryStr + '];');
        injectedCount++;
    }
});

fs.writeFileSync(path, content);
console.log(`Batch 6: Injected ${injectedCount} new patterns.`);
