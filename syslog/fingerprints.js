// Domain patterns → App & Category fingerprinting
// Format: { pattern: regex, app: string, category: string }

export const domainFingerprints = [
  // === VIDEO STREAMING ===
  { pattern: /youtube\.com|ytimg\.com|googlevideo\.com|yt3\.ggpht\.com/i, app: "YouTube", category: "Video Streaming" },
  { pattern: /netflix\.com|nflxvideo\.net|nflximg\.net|nflxext\.com/i, app: "Netflix", category: "Video Streaming" },
  { pattern: /tiktok\.com|tiktokv\.com|tiktokcdn\.com|musical\.ly/i, app: "TikTok", category: "Video Streaming" },
  { pattern: /twitch\.tv|twitchcdn\.net|jtvnw\.net/i, app: "Twitch", category: "Video Streaming" },
  { pattern: /vimeo\.com|vimeocdn\.com/i, app: "Vimeo", category: "Video Streaming" },
  { pattern: /dailymotion\.com/i, app: "Dailymotion", category: "Video Streaming" },
  { pattern: /vidio\.com|vidio\.net/i, app: "Vidio", category: "Video Streaming" },
  { pattern: /bilibili\.com|bilivideo\.com|biliapi\.net/i, app: "Bilibili", category: "Video Streaming" },

  // === SOCIAL MEDIA ===
  { pattern: /facebook\.com|fbcdn\.net|fb\.com|fbsbx\.com|facebook\.net/i, app: "Facebook", category: "Social Media" },
  { pattern: /instagram\.com|cdninstagram\.com/i, app: "Instagram", category: "Social Media" },
  { pattern: /twitter\.com|twimg\.com|t\.co|x\.com/i, app: "Twitter/X", category: "Social Media" },
  { pattern: /linkedin\.com|licdn\.com/i, app: "LinkedIn", category: "Social Media" },
  { pattern: /snapchat\.com|snap\.com|sc-cdn\.net/i, app: "Snapchat", category: "Social Media" },
  { pattern: /reddit\.com|redd\.it|redditstatic\.com|redditmedia\.com/i, app: "Reddit", category: "Social Media" },
  { pattern: /threads\.net/i, app: "Threads", category: "Social Media" },
  { pattern: /pinterest\.com|pinimg\.com/i, app: "Pinterest", category: "Social Media" },

  // === MESSAGING ===
  { pattern: /whatsapp\.com|whatsapp\.net/i, app: "WhatsApp", category: "Messaging" },
  { pattern: /telegram\.org|telegram\.me|t\.me|tdesktop\.com/i, app: "Telegram", category: "Messaging" },
  { pattern: /signal\.org|signal\.art/i, app: "Signal", category: "Messaging" },
  { pattern: /discord\.com|discord\.gg|discordapp\.com|discordapp\.net/i, app: "Discord", category: "Messaging" },
  { pattern: /slack\.com|slack-edge\.com/i, app: "Slack", category: "Messaging" },
  { pattern: /line\.me|line-scdn\.net|line-apps\.com/i, app: "LINE", category: "Messaging" },
  { pattern: /viber\.com/i, app: "Viber", category: "Messaging" },
  { pattern: /wechat\.com|weixin\.qq\.com/i, app: "WeChat", category: "Messaging" },

  // === GAMING ===
  { pattern: /steampowered\.com|steamcommunity\.com|steamserver\.net|steamcontent\.com|steamstatic\.com/i, app: "Steam", category: "Gaming" },
  { pattern: /epicgames\.com|epicgames\.dev|unrealengine\.com/i, app: "Epic Games", category: "Gaming" },
  { pattern: /riotgames\.com|leagueoflegends\.com|valorant\.com/i, app: "Riot Games", category: "Gaming" },
  { pattern: /blizzard\.com|battle\.net|blzstatic\.cn/i, app: "Blizzard", category: "Gaming" },
  { pattern: /ea\.com|origin\.com|tnt-ea\.com/i, app: "EA Games", category: "Gaming" },
  { pattern: /ubisoft\.com|ubi\.com/i, app: "Ubisoft", category: "Gaming" },
  { pattern: /playstation\.com|playstation\.net|sony\.com/i, app: "PlayStation", category: "Gaming" },
  { pattern: /xbox\.com|xboxlive\.com|microsoft\.com.*xbox/i, app: "Xbox", category: "Gaming" },
  { pattern: /minecraft\.net|mojang\.com/i, app: "Minecraft", category: "Gaming" },
  { pattern: /roblox\.com|rbxcdn\.com/i, app: "Roblox", category: "Gaming" },
  { pattern: /garena\.com|garenagames\.com/i, app: "Garena", category: "Gaming" },
  { pattern: /mihoyo\.com|hoyoverse\.com|genshin\.hoyoverse/i, app: "Genshin/HoYoverse", category: "Gaming" },
  { pattern: /pubg\.com|pubgmobile\.com/i, app: "PUBG", category: "Gaming" },
  { pattern: /mobilelegends\.com|moonton\.com/i, app: "Mobile Legends", category: "Gaming" },

  // === MUSIC STREAMING ===
  { pattern: /spotify\.com|scdn\.co|spotify\.net/i, app: "Spotify", category: "Music Streaming" },
  { pattern: /music\.apple\.com|itunes\.apple\.com.*music/i, app: "Apple Music", category: "Music Streaming" },
  { pattern: /soundcloud\.com|sndcdn\.com/i, app: "SoundCloud", category: "Music Streaming" },
  { pattern: /deezer\.com/i, app: "Deezer", category: "Music Streaming" },
  { pattern: /tidal\.com/i, app: "Tidal", category: "Music Streaming" },
  { pattern: /joox\.com/i, app: "JOOX", category: "Music Streaming" },

  // === CLOUD & PRODUCTIVITY ===
  { pattern: /google\.com|googleapis\.com|gstatic\.com|googleusercontent\.com/i, app: "Google Services", category: "Cloud & Productivity" },
  { pattern: /drive\.google\.com|docs\.google\.com|sheets\.google\.com/i, app: "Google Drive", category: "Cloud & Productivity" },
  { pattern: /microsoft\.com|office\.com|office365\.com|microsoftonline\.com|sharepoint\.com|onedrive\.com|live\.com|outlook\.com/i, app: "Microsoft 365", category: "Cloud & Productivity" },
  { pattern: /dropbox\.com|dropboxstatic\.com/i, app: "Dropbox", category: "Cloud & Productivity" },
  { pattern: /icloud\.com|apple-cloudkit\.com/i, app: "iCloud", category: "Cloud & Productivity" },
  { pattern: /zoom\.us|zoom\.com|zoomgov\.com/i, app: "Zoom", category: "Cloud & Productivity" },
  { pattern: /teams\.microsoft\.com|teams\.live\.com/i, app: "Microsoft Teams", category: "Cloud & Productivity" },
  { pattern: /meet\.google\.com/i, app: "Google Meet", category: "Cloud & Productivity" },
  { pattern: /notion\.so|notion\.com/i, app: "Notion", category: "Cloud & Productivity" },
  { pattern: /trello\.com/i, app: "Trello", category: "Cloud & Productivity" },
  { pattern: /github\.com|githubusercontent\.com|github\.io|githubassets\.com/i, app: "GitHub", category: "Cloud & Productivity" },
  { pattern: /gitlab\.com|gitlab\.io/i, app: "GitLab", category: "Cloud & Productivity" },

  // === E-COMMERCE ===
  { pattern: /amazon\.com|amazon\.[a-z]+|amazonaws\.com|cloudfront\.net/i, app: "Amazon", category: "E-Commerce" },
  { pattern: /shopee\.co|shopee\.com/i, app: "Shopee", category: "E-Commerce" },
  { pattern: /tokopedia\.com|tokopedia\.net/i, app: "Tokopedia", category: "E-Commerce" },
  { pattern: /lazada\.co|lazada\.com/i, app: "Lazada", category: "E-Commerce" },
  { pattern: /bukalapak\.com/i, app: "Bukalapak", category: "E-Commerce" },
  { pattern: /blibli\.com/i, app: "Blibli", category: "E-Commerce" },
  { pattern: /alibaba\.com|aliexpress\.com|alicdn\.com/i, app: "Alibaba/AliExpress", category: "E-Commerce" },
  { pattern: /ebay\.com|ebaystatic\.com/i, app: "eBay", category: "E-Commerce" },
  { pattern: /gojek\.com|gojek\.co\.id/i, app: "Gojek", category: "E-Commerce" },
  { pattern: /grab\.com|grab\.co/i, app: "Grab", category: "E-Commerce" },

  // === NEWS & MEDIA ===
  { pattern: /cnn\.com|cnn\.io/i, app: "CNN", category: "News & Media" },
  { pattern: /bbc\.com|bbc\.co\.uk|bbci\.co\.uk/i, app: "BBC", category: "News & Media" },
  { pattern: /kompas\.com|kompas\.id/i, app: "Kompas", category: "News & Media" },
  { pattern: /detik\.com|detik\.net\.id/i, app: "Detik", category: "News & Media" },
  { pattern: /tribunnews\.com|tribun.*\.com/i, app: "Tribun", category: "News & Media" },
  { pattern: /liputan6\.com/i, app: "Liputan6", category: "News & Media" },
  { pattern: /tempo\.co/i, app: "Tempo", category: "News & Media" },
  { pattern: /cnbcindonesia\.com|cnbc\.com/i, app: "CNBC", category: "News & Media" },
  { pattern: /kumparan\.com/i, app: "Kumparan", category: "News & Media" },
  { pattern: /wikipedia\.org|wikimedia\.org|wikidata\.org/i, app: "Wikipedia", category: "News & Media" },

  // === ADVERTISING & ANALYTICS ===
  { pattern: /doubleclick\.net|googlesyndication\.com|googleadservices\.com|google-analytics\.com|googletagmanager\.com/i, app: "Google Ads", category: "Advertising" },
  { pattern: /facebook\.com\/tr|pixel\.facebook\.com|fbevents\.com/i, app: "Facebook Pixel", category: "Advertising" },
  { pattern: /analytics\.tiktok\.com|tiktokv\.com.*log/i, app: "TikTok Analytics", category: "Advertising" },
  { pattern: /adsserver|adservice|ads\.|advertising\./i, app: "Generic Ads", category: "Advertising" },
  { pattern: /criteo\.com|criteo\.net/i, app: "Criteo", category: "Advertising" },
  { pattern: /taboola\.com/i, app: "Taboola", category: "Advertising" },
  { pattern: /outbrain\.com/i, app: "Outbrain", category: "Advertising" },
  { pattern: /appsflyer\.com/i, app: "AppsFlyer", category: "Advertising" },
  { pattern: /adjust\.com|adjust\.io/i, app: "Adjust", category: "Advertising" },
  { pattern: /branch\.io/i, app: "Branch", category: "Advertising" },
  { pattern: /amplitude\.com/i, app: "Amplitude", category: "Advertising" },
  { pattern: /mixpanel\.com/i, app: "Mixpanel", category: "Advertising" },
  { pattern: /hotjar\.com/i, app: "Hotjar", category: "Advertising" },
  { pattern: /segment\.com|segment\.io/i, app: "Segment", category: "Advertising" },

  // === VPN & PROXY ===
  { pattern: /nordvpn\.com/i, app: "NordVPN", category: "VPN & Proxy" },
  { pattern: /expressvpn\.com/i, app: "ExpressVPN", category: "VPN & Proxy" },
  { pattern: /surfshark\.com/i, app: "Surfshark", category: "VPN & Proxy" },
  { pattern: /protonvpn\.com|proton\.me/i, app: "ProtonVPN", category: "VPN & Proxy" },
  { pattern: /windscribe\.com/i, app: "Windscribe", category: "VPN & Proxy" },
  { pattern: /tunnelbear\.com/i, app: "TunnelBear", category: "VPN & Proxy" },
  { pattern: /1\.1\.1\.1|cloudflare-dns\.com|warp\.cloudflare\.com/i, app: "Cloudflare WARP", category: "VPN & Proxy" },

  // === FINTECH & BANKING ===
  { pattern: /dana\.id|dana\.co\.id/i, app: "DANA", category: "Fintech" },
  { pattern: /ovo\.id/i, app: "OVO", category: "Fintech" },
  { pattern: /gopay\.co\.id/i, app: "GoPay", category: "Fintech" },
  { pattern: /shopeepay\.co\.id/i, app: "ShopeePay", category: "Fintech" },
  { pattern: /paypal\.com/i, app: "PayPal", category: "Fintech" },
  { pattern: /stripe\.com/i, app: "Stripe", category: "Fintech" },
  { pattern: /wise\.com|transferwise\.com/i, app: "Wise", category: "Fintech" },

  // === AI & ML ===
  { pattern: /openai\.com|chatgpt\.com/i, app: "OpenAI/ChatGPT", category: "AI & ML" },
  { pattern: /anthropic\.com|claude\.ai/i, app: "Claude", category: "AI & ML" },
  { pattern: /bard\.google\.com|gemini\.google\.com/i, app: "Google Gemini", category: "AI & ML" },
  { pattern: /copilot\.microsoft\.com|copilot\.github\.com/i, app: "GitHub Copilot", category: "AI & ML" },
  { pattern: /midjourney\.com/i, app: "Midjourney", category: "AI & ML" },
  { pattern: /stability\.ai/i, app: "Stability AI", category: "AI & ML" },
  { pattern: /perplexity\.ai/i, app: "Perplexity", category: "AI & ML" },
  { pattern: /codeium\.com/i, app: "Codeium", category: "AI & ML" },

  // === CDN & INFRASTRUCTURE ===
  { pattern: /cloudflare\.com|cloudflare\.net|cloudflareinsights\.com/i, app: "Cloudflare", category: "CDN & Infra" },
  { pattern: /akamai\.com|akamaihd\.net|akamaized\.net|akadns\.net/i, app: "Akamai", category: "CDN & Infra" },
  { pattern: /fastly\.net|fastly\.com/i, app: "Fastly", category: "CDN & Infra" },
  { pattern: /edgecast\.com|llnwd\.net|lldns\.net/i, app: "Edgecast", category: "CDN & Infra" },
  { pattern: /azureedge\.net|azure\.com|azure\.net/i, app: "Azure CDN", category: "CDN & Infra" },
  { pattern: /awsstatic\.com|aws\.amazon\.com/i, app: "AWS", category: "CDN & Infra" },

  // === SECURITY & ANTIVIRUS ===
  { pattern: /avast\.com|avastcdn\.com/i, app: "Avast", category: "Security" },
  { pattern: /avg\.com/i, app: "AVG", category: "Security" },
  { pattern: /kaspersky\.com/i, app: "Kaspersky", category: "Security" },
  { pattern: /norton\.com|symantec\.com/i, app: "Norton", category: "Security" },
  { pattern: /mcafee\.com/i, app: "McAfee", category: "Security" },
  { pattern: /malwarebytes\.com/i, app: "Malwarebytes", category: "Security" },
  { pattern: /bitdefender\.com/i, app: "Bitdefender", category: "Security" },

  // === OS UPDATES ===
  { pattern: /windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com/i, app: "Windows Update", category: "OS Updates" },
  { pattern: /apple\.com\/.*update|appldnld\.apple\.com|swscan\.apple\.com|swcdn\.apple\.com/i, app: "Apple Updates", category: "OS Updates" },
  { pattern: /android\.googleapis\.com|play\.googleapis\.com/i, app: "Android/Play Store", category: "OS Updates" },

  // === DNS ===
  { pattern: /root-servers\.net/i, app: "DNS Root", category: "DNS" },
  { pattern: /gtld-servers\.net/i, app: "gTLD Servers", category: "DNS" },
  { pattern: /dns\.google/i, app: "Google DNS", category: "DNS" },
  { pattern: /quad9\.net/i, app: "Quad9 DNS", category: "DNS" },
];

// ASN → Company friendly name mapping
export const asnMapping = {
  // Google
  15169: { company: "Google", type: "Cloud/CDN" },
  396982: { company: "Google", type: "Cloud/CDN" },
  
  // Meta/Facebook
  32934: { company: "Meta (Facebook)", type: "Social Media" },
  63293: { company: "Meta (Facebook)", type: "Social Media" },
  
  // Microsoft
  8075: { company: "Microsoft", type: "Cloud/CDN" },
  8068: { company: "Microsoft", type: "Cloud/CDN" },
  
  // Amazon/AWS
  16509: { company: "Amazon AWS", type: "Cloud/CDN" },
  14618: { company: "Amazon AWS", type: "Cloud/CDN" },
  
  // Cloudflare
  13335: { company: "Cloudflare", type: "CDN/Security" },
  
  // Akamai
  20940: { company: "Akamai", type: "CDN" },
  16625: { company: "Akamai", type: "CDN" },
  
  // Fastly
  54113: { company: "Fastly", type: "CDN" },
  
  // Netflix
  2906: { company: "Netflix", type: "Streaming" },
  
  // Apple
  714: { company: "Apple", type: "Tech" },
  6185: { company: "Apple", type: "Tech" },
  
  // Alibaba/Tencent
  45102: { company: "Alibaba Cloud", type: "Cloud" },
  132203: { company: "Tencent", type: "Cloud" },
  
  // Yandex
  13238: { company: "Yandex", type: "Search/Cloud" },
  
  // DigitalOcean
  14061: { company: "DigitalOcean", type: "Cloud" },
  
  // OVH
  16276: { company: "OVH", type: "Cloud" },
  
  // Valve/Steam
  32590: { company: "Valve (Steam)", type: "Gaming" },
  
  // Discord
  49544: { company: "Discord", type: "Messaging" },
  
  // Telegram
  62041: { company: "Telegram", type: "Messaging" },
  
  // Indonesian ISPs
  17974: { company: "Telkom Indonesia", type: "ISP" },
  7713: { company: "Telkomsel", type: "ISP" },
  24203: { company: "XL Axiata", type: "ISP" },
  9341: { company: "Indosat Ooredoo", type: "ISP" },
  38320: { company: "MyRepublic Indonesia", type: "ISP" },
  55699: { company: "Biznet", type: "ISP" },
  
  // Wikimedia
  14907: { company: "Wikimedia", type: "Non-Profit" },
  
  // Verisign (DNS root)
  396574: { company: "Verisign", type: "DNS Infrastructure" },
};

// Detect app & category from domain
export function detectApp(domain) {
  for (const fp of domainFingerprints) {
    if (fp.pattern.test(domain)) {
      return { app: fp.app, category: fp.category };
    }
  }
  return { app: null, category: "Other" };
}

// Get friendly ASN info
export function getAsnInfo(asn) {
  if (asnMapping[asn]) {
    return asnMapping[asn];
  }
  return null;
}
