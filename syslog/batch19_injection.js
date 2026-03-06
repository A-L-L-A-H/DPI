import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const newPatterns = [
    { pattern: /alibaba-inc\.com|alibabacloud\.com/i, app: "Alibaba Cloud", category: "CDN & Infra" },
    { pattern: /leap\.app/i, app: "Leap Productivity", category: "Cloud & Productivity" },
    { pattern: /signall\.net\.id/i, app: "Signall (Indonesia ISP)", category: "ISP & Network Infra" },
    { pattern: /soultan\.net/i, app: "Soultan (Indonesia ISP)", category: "ISP & Network Infra" },
    { pattern: /game-mode\.net/i, app: "Game-mode.net", category: "Gaming" },
    { pattern: /adobess\.com/i, app: "Adobe Social Services", category: "Cloud & Productivity" },
    { pattern: /lbsg\.net/i, app: "LBSG Services", category: "Other" },
    { pattern: /createjs\.com/i, app: "CreateJS Framework", category: "Other" },
    { pattern: /bradesco\.com\.br/i, app: "Bradesco Bank (Brazil)", category: "Fintech" },
    { pattern: /youtube-nocookie\.com/i, app: "YouTube Privacy Mode", category: "Video Streaming" },
    { pattern: /forms\.gle/i, app: "Google Forms", category: "Search & Portals" },
    { pattern: /bravesoftware\.com/i, app: "Brave Browser Updates", category: "Cloud & Productivity" },
    { pattern: /amzn\.eu/i, app: "Amazon Short URL", category: "E-Commerce" },
    { pattern: /linke\.ai/i, app: "Linke.ai Ads", category: "Advertising" },
    { pattern: /adsbynimbus\.com/i, app: "Nimbus Ads", category: "Advertising" },
    { pattern: /phonetycoongame\.com/i, app: "Phone Tycoon Game", category: "Gaming" },
    { pattern: /digicert\.cn/i, app: "DigiCert (China)", category: "CDN & Infra" },
    { pattern: /miniclip\.com/i, app: "Miniclip Games", category: "Gaming" },
    { pattern: /lc\.chat/i, app: "LiveChat Service", category: "Messaging" },
    { pattern: /ome\.tv/i, app: "Ome.tv Video Chat", category: "Video Streaming" },
    { pattern: /1und1\.de/i, app: "1&1 Hosting", category: "CDN & Infra" },
    { pattern: /byteintlapi\.com/i, app: "ByteDance Intl API", category: "CDN & Infra" },
    { pattern: /iq\.com/i, app: "iQIYI Video", category: "Video Streaming" },
    { pattern: /openstreetmap\.org/i, app: "OpenStreetMap", category: "Search & Portals" },
    { pattern: /tunaiku\.com/i, app: "Tunaiku (Fintech ID)", category: "Fintech" },
    { pattern: /360\.com/i, app: "360 Security (China)", category: "CDN & Infra" },
    { pattern: /time\.edu\.cn/i, app: "China Education NTP", category: "Education" },
    { pattern: /qpic\.cn/i, app: "QQ / Tencent Images", category: "Social Media" },
    { pattern: /otakudesu\.blog/i, app: "Otakudesu (Anime ID)", category: "Social Media" },
    { pattern: /tencent-cloud\.net/i, app: "Tencent Cloud Infra", category: "CDN & Infra" },
    { pattern: /tampang\.com/i, app: "Tampang.com Service", category: "Other" },
    { pattern: /canva-apps\.com/i, app: "Canva Application Assets", category: "Cloud & Productivity" },
    { pattern: /groq\.com/i, app: "Groq AI Cloud", category: "Cloud & Productivity" },
    { pattern: /homelandfishingarcade\.com/i, app: "Homeland Fishing Game", category: "Gaming" },
    { pattern: /fotmob\.com/i, app: "FotMob Sports", category: "Social Media" },
    { pattern: /justpaste\.it/i, app: "JustPaste.it", category: "Social Media" },
    { pattern: /akamaitechnologies\.com/i, app: "Akamai CDN Infrastructure", category: "CDN & Infra" },
    { pattern: /facepunch\.com/i, app: "Facepunch Studios", category: "Gaming" },
    { pattern: /ksyun\.com/i, app: "Kingsoft Cloud", category: "CDN & Infra" },
    { pattern: /example\.org/i, app: "Generic / Example Domain", category: "Other" },
    { pattern: /toromclk\.com|riffri\.com|dingdong83401\.com|tokyo77gcr8\.site|whecloud\.com|usdtmawartoto\.com|mawartotoastra\.com|mpo1221call\.org|koijawara\.com|mata11-me\.com|lopglgame\.com|boidu\.dev|vdyel\.com|koipasti\.tv|vip188luck\.com|tapmeger\.top|1xlite-71521\.bar|qq7997bs2\.com|cheetieautoecy\.cyou|rajabandotdamai4\.com|intw66\.xyz/i, app: "Suspect / Gambling / DGA", category: "Gambling" }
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
    console.log(`Injected Batch 19: ${newPatterns.length} patterns into fingerprints.js`);
} else {
    console.error("Could not find end of domainFingerprints array");
}
