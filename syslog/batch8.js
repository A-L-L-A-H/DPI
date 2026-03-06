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
    // Domains still unmapped from top of list
    `  { pattern: /jtexpress\\.com\\.cn|jtexpress\\.co\\.id/i, app: "J&T Express Asia", category: "Logistics" },`,
    `  { pattern: /halojeindonesia\\.com/i, app: "Halo JNE (Logistics)", category: "Logistics" },`,
    // LG API
    `  { pattern: /lgeapi\\.com|lgtvcommon\\.com/i, app: "LG Services", category: "Device Services" },`,
    // Hotstar
    `  { pattern: /hotstar\\.com|hses5\\.hotstar\\.com/i, app: "Disney+ Hotstar", category: "Video Streaming" },`,
    // HayDay Game
    `  { pattern: /haydaygame\\.com/i, app: "Hay Day (Supercell)", category: "Gaming" },`,
    // NobuBank
    `  { pattern: /nobubank\\.com/i, app: "Bank Nobu", category: "Banking App" },`,
    // Samehadaku (anime streaming)
    `  { pattern: /samehadaku\\.how|samehadaku\\.email/i, app: "Samehadaku (Anime Streaming)", category: "Video Streaming" },`,
    // UOB Indonesia
    `  { pattern: /uob\\.co\\.id/i, app: "UOB Bank Indonesia", category: "Banking App" },`,
    // AirDroid
    `  { pattern: /airdroid\\.com/i, app: "AirDroid", category: "Remote Access" },`,
    // Seasun CDN (game)
    `  { pattern: /seasuncdn\\.com/i, app: "Seasun Game CDN", category: "Gaming" },`,
    // Globalign OCSP
    `  { pattern: /globalsign\\.com|ocsp2\\.globalsign\\.com/i, app: "GlobalSign PKI", category: "CDN & Infra" },`,
    // Pencil Orange (game tech)
    `  { pattern: /pencilorange\\.com/i, app: "Pencil Orange Game Services", category: "Gaming" },`,
    // BidPro ads
    `  { pattern: /bidpro\\.me/i, app: "BidPro Ad Network", category: "Advertising" },`,
    // Tiqcdn (Tealium tag management)
    `  { pattern: /tiqcdn\\.com/i, app: "Tealium IQ Tag Manager", category: "Advertising" },`,
    // Azure SignalR
    `  { pattern: /service\\.signalr\\.net/i, app: "Azure SignalR", category: "Cloud & Productivity" },`,
    // ProdukBeken (Indonesian e-commerce API)
    `  { pattern: /produkbeken\\.id/i, app: "ProdukBeken E-Commerce", category: "E-Commerce" },`,
    // Apple iCloud Mail IMAP
    `  { pattern: /imap\\.mail\\.me\\.com/i, app: "Apple iCloud Mail", category: "Messaging" },`,
    // RapidCDN
    `  { pattern: /rapidcdn\\.app/i, app: "RapidCDN", category: "CDN & Infra" },`,
    // JWPlayer CDN (jwpsrv)
    `  { pattern: /jwpsrv\\.com/i, app: "JW Player CDN", category: "Video Infra" },`,
    // Astra Motor Indonesia
    `  { pattern: /astra-motor\\.co\\.id/i, app: "Astra Motor Indonesia", category: "Social Media" },`,
    // Blogblog (Blogger legacy CDN)
    `  { pattern: /blogblog\\.com/i, app: "Blogger Legacy CDN", category: "CDN & Infra" },`,
    // SendBird (chat SDK)
    `  { pattern: /sendbird\\.com/i, app: "SendBird Chat SDK", category: "Messaging" },`,
    // TaxSee (taxi app)
    `  { pattern: /taxsee\\.com/i, app: "TaxSee Taxi App", category: "Social Media" },`,
    // Gambling
    `  { pattern: /mawartotoastra\\.com|mpo1221call\\.org|toromclk\\.com/i, app: "Gambling Sites", category: "Gambling" },`,
    // AWS NTP
    `  { pattern: /time\\.aws\\.com/i, app: "AWS NTP Time Sync", category: "Device Services" },`,
    // Zeno FM
    `  { pattern: /zeno\\.fm/i, app: "Zeno.fm Radio Streaming", category: "Social Media" },`,
    // LokLok streaming
    `  { pattern: /loklok\\.video|loklok\\.zone/i, app: "LokLok (Streaming)", category: "Video Streaming" },`,
    // Manga Plus
    `  { pattern: /mangaplus\\.shueisha\\.co\\.jp/i, app: "Manga Plus (Shueisha)", category: "Entertainment" },`,
    // SaveFrom.net
    `  { pattern: /savefrom\\.net/i, app: "SaveFrom.net Downloader", category: "Other" },`,
    // KreditPintar
    `  { pattern: /kreditpintar\\.com/i, app: "KreditPintar (P2P Lending)", category: "Fintech" },`,
    // NFIeld market research
    `  { pattern: /nfieldmr\\.com/i, app: "NField Market Research", category: "Social Media" },`,
    // Grok AI
    `  { pattern: /grok\\.com/i, app: "Grok AI (xAI)", category: "Social Media" },`,
    // VidUpload (TikTok Upload CDN)
    `  { pattern: /vodupload\\.com/i, app: "ByteDance Video Upload", category: "CDN & Infra" },`,
    // Watsons Indonesia
    `  { pattern: /watsons\\.co\\.id/i, app: "Watsons Indonesia", category: "Social Media" },`,
    // ImgKomik (manga CDN)
    `  { pattern: /imgkomik\\.xyz/i, app: "ImgKomik (Manga CDN)", category: "Social Media" },`,
    // AgsoftGames
    `  { pattern: /agsoftgames\\.com/i, app: "AgSoft Games", category: "Gaming" },`,
    // MyCafe Games
    `  { pattern: /mycafe\\.games/i, app: "MyCafe Games", category: "Gaming" },`,
    // sec-tunnel VPN
    `  { pattern: /sec-tunnel\\.com/i, app: "SecTunnel VPN", category: "VPN & Proxy" },`,
    // Moonactive (games)
    `  { pattern: /infra-moonactive\\.net|moonactive\\.com/i, app: "Moonactive Games (Coin Master)", category: "Gaming" },`,
    // Hotstar sub
    `  { pattern: /hotstar\\.com|disneyplus\\.com/i, app: "Disney+ Hotstar", category: "Video Streaming" },`,
    // Lokalise (translations)
    `  { pattern: /lokalise\\.com/i, app: "Lokalise (Translation Platform)", category: "Enterprise SaaS" },`,
    // eSIM Discovery
    `  { pattern: /esimdiscovery\\.com/i, app: "eSIM Discovery (GSMA)", category: "ISP & Network Infra" },`,
    // LG API
    `  { pattern: /lgeapi\\.com/i, app: "LG API Services", category: "Device Services" },`,
    // Docomo Japan
    `  { pattern: /docomo\\.ne\\.jp/i, app: "Docomo Japan", category: "ISP & Network Infra" },`,
    // AiHelp SDK
    `  { pattern: /aihelp\\.net/i, app: "AiHelp Customer Support SDK", category: "Advertising" },`,
    // Lovense / adult toy IoT
    `  { pattern: /lovense\\.com/i, app: "Lovense IoT", category: "Adult Content" },`,
    // AdaKami (Indonesian Fintech)
    `  { pattern: /adakami\\.id/i, app: "AdaKami Fintech", category: "Fintech" },`,
    // GrowthBook A/B testing
    `  { pattern: /growthbook\\.io/i, app: "GrowthBook A/B Testing", category: "Advertising" },`,
    // LionAir
    `  { pattern: /lionair\\.co\\.id|lion-air\\.com/i, app: "Lion Air", category: "Social Media" },`,
    // Stape.io (server-side tracking)
    `  { pattern: /stape\\.io/i, app: "Stape Server-Side Tracking", category: "Advertising" },`,
    // Ludoking
    `  { pattern: /ludokingapi\\.com/i, app: "Ludo King Game API", category: "Gaming" },`,
    // Generic DGA tracking
    `  { pattern: /avidicpeytrel\\.cfd|totemseraphsfurans\\.cfd/i, app: "Generic Suspect Tracker", category: "Advertising" },`,
    // Cendana GTM
    `  { pattern: /cendanamantau\\.com/i, app: "Cendana GTM Proxy", category: "Advertising" },`,
    // Static-src E-Commerce
    `  { pattern: /static-src\\.com/i, app: "Bukalapak CDN", category: "CDN & Infra" },`,
    // DENS TV
    `  { pattern: /dens\\.tv/i, app: "DENS TV", category: "Video Streaming" },`,
    // SevimaPlat (Indonesian Edtech)
    `  { pattern: /sevimaplatform\\.com/i, app: "Sevima Platform (Edtech ID)", category: "Education" },`,
    // MgbEdBank
    `  { pattern: /mgbedbank\\.com/i, app: "MGB Ed Bank", category: "Banking App" },`,
    // ABV Bulgaria mail
    `  { pattern: /abv\\.bg/i, app: "ABV Mail (Bulgaria)", category: "Messaging" },`,
    // Falais auth
    `  { pattern: /falais\\.com/i, app: "Falais Authentication", category: "CDN & Infra" },`,
    // 51WNL game server
    `  { pattern: /51wnl-cq\\.com/i, app: "51WNL Game Server", category: "Gaming" },`,
];

const fileContent = lines.join('\n');
const toInject = newPatterns.filter(p => {
    const match = p.match(/app: "([^"]+)"/);
    if (!match) return true;
    return !fileContent.includes(match[1]);
});

lines.splice(fpEndLine, 0, ...toInject);

fs.writeFileSync(path, lines.join('\n'));
console.log(`Batch 8: Injected ${toInject.length} new patterns.`);
