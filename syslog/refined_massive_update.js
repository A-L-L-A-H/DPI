import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let content = fs.readFileSync(path, 'utf8');

const additionalMappings = [
    { pattern: /tiktokglobalshop\.com/g, replacement: 'tiktokglobalshop.com|tiktokglobalshopv.com' },
    { pattern: /envato-static\.com|envato\.com|s3\.envato\.com/i, app: "Envato (Design/Market)", category: "Design" },
    { pattern: /picoctf\.org/i, app: "picoCTF (Education/Cyber)", category: "Education" },
    { pattern: /android\.com|google\.com\/android/i, app: "Android Services", category: "OS Updates" },
    { pattern: /ezoic\.net|ezoic\.com/i, app: "Ezoic (Advertising)", category: "Advertising" },
    { pattern: /autodesk\.com|adsk\.com/i, app: "Autodesk", category: "Design" },
    { pattern: /milanote\.com/i, app: "Milanote (Productivity)", category: "Cloud & Productivity" },
    { pattern: /slatic\.net|lazada/i, app: "Lazada (Assets/Slatic)", category: "E-Commerce" },
    { pattern: /inews\.co\.id/i, app: "iNews (Indonesian News)", category: "News & Media" },
    { pattern: /binance\.info|binance\.com/i, app: "Binance", category: "Crypto" },
    { pattern: /alidns\.com/i, app: "Alibaba DNS (AliDNS)", category: "DNS" },
    { pattern: /livechat-files\.com|livechatinc\.com/i, app: "LiveChat Assets", category: "Messaging" },
    { pattern: /espncdn\.com|espn\.com/i, app: "ESPN", category: "News & Media" },
    { pattern: /lastwarapp\.com/i, app: "LastWar Game", category: "Gaming" }
];

additionalMappings.forEach(mapping => {
    if (mapping.replacement) {
        content = content.replace(mapping.pattern, mapping.replacement);
    } else {
        if (!content.includes(mapping.app)) {
            const entryStr = `  { pattern: ${mapping.pattern.toString()}, app: "${mapping.app}", category: "${mapping.category}" },\n`;
            content = content.replace('];', entryStr + '];');
        }
    }
});

fs.writeFileSync(path, content);
console.log('Refined massive update complete');
