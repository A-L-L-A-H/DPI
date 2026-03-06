import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let content = fs.readFileSync(path, 'utf8');

const sweepMappings = [
    { pattern: /bigo\.sg\|bigo\.tv\|bigo-live\.com/i, app: "Bigo Live", category: "Video Streaming" },
    { pattern: /pscp\.tv/i, app: "Periscope (Twitter)", category: "Social Media" },
    { pattern: /ctfassets\.net/i, app: "Contentful CDN", category: "CDN & Infra" },
    { pattern: /tencent-cloud\.com|qcloud\.com/i, app: "Tencent Cloud", category: "Cloud & Productivity" },
    { pattern: /feishucdn\.com|feishu\.cn|larksuite\.com/i, app: "Feishu / Lark (ByteDance)", category: "Messaging" },
    { pattern: /doodcdn\.io|doodstream\.com/i, app: "DoodStream", category: "Video Streaming" },
    { pattern: /microsoft365\.com|m365\.com/i, app: "Microsoft 365", category: "Cloud & Productivity" },
    { pattern: /disneyplus\.com|dssott\.com/i, app: "Disney+", category: "Video Streaming" },
    { pattern: /xlaxiata\.co\.id|xl\.co\.id/i, app: "XL Axiata", category: "ISP & Network Infra" },
    { pattern: /tiktokglobalshop/i, app: "TikTok Shop", category: "E-Commerce" },
    { pattern: /doh\.pub|dnspod/i, app: "DNSPod / Tencent DNS", category: "DNS" },
    { pattern: /terabox\.com|teraboxcdn\.com/i, app: "TeraBox", category: "Cloud & Productivity" },
    { pattern: /snssdk\.com|byteorge\.com|pstatp\.com/i, app: "ByteDance Infrastructure", category: "CDN & Infra" },
    { pattern: /shopee\.id|shopee\.ph|shopee\.vn|shopee\.th|shopee\.com\.my/i, app: "Shopee Regional", category: "E-Commerce" },
    { pattern: /alicdn\.com|aliimg\.com/i, app: "Alibaba / AliExpress CDN", category: "CDN & Infra" }
];

sweepMappings.forEach(mapping => {
    if (!content.includes(mapping.app)) {
        const entryStr = `  { pattern: ${mapping.pattern.toString()}, app: "${mapping.app}", category: "${mapping.category}" },\n`;
        content = content.replace('];', entryStr + '];');
    }
});

fs.writeFileSync(path, content);
console.log('Final sweep complete');
