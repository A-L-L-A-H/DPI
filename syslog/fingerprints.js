// Domain patterns → App & Category fingerprinting
// Format: { pattern: regex, app: string, category: string }

export const domainFingerprints = [
  // === VIDEO STREAMING ===
  { pattern: /youtube\.com|ytimg\.com|googlevideo\.com|yt3\.ggpht\.com/i, app: "YouTube", category: "Video Streaming" },
  { pattern: /netflix\.com|nflxvideo\.net|nflximg\.net|nflximg\.com|nflxext\.com|nflxso\.net/i, app: "Netflix", category: "Video Streaming" },
  { pattern: /tiktok\.com|tiktokv\.com|tiktokcdn\.com|musical\.ly|tiktokcdn-eu\.com|tiktokcdn-us\.com|tiktokpangle\.us|i18n-pglstatp\.com|ibyteimg\.com|isnssdk\.com|byteglb\.com|byteoversea\.net|ibytedtos\.com|tiktokrow-cdn\.com|ttlivecdn\.com|byteeffecttos-g\.com|ttwstatic\.com|ovscdns\.net|sgsnssdk\.com/i, app: "TikTok", category: "Video Streaming" },
  { pattern: /snackvideo\.(?:in|com)|kwaipros?\.com|kwai-pro\.com|kwai\.net|kwai\.com|kuaishou\.com/i, app: "SnackVideo / Kwai / Kuaishou", category: "Video Streaming" },
  { pattern: /twitch\.tv|twitchcdn\.net|jtvnw\.net/i, app: "Twitch", category: "Video Streaming" },
  { pattern: /vimeo\.com|vimeocdn\.com/i, app: "Vimeo", category: "Video Streaming" },
  { pattern: /dailymotion\.com/i, app: "Dailymotion", category: "Video Streaming" },
  { pattern: /vidio\.com|vidio\.net/i, app: "Vidio", category: "Video Streaming" },
  { pattern: /bilibili\.com|bilivideo\.com|biliapi\.net|hdslb\.com/i, app: "Bilibili", category: "Video Streaming" },
  { pattern: /disneyplus\.com|disneypluscdn\.com/i, app: "Disney+", category: "Video Streaming" },
  { pattern: /primevideo\.com|amazonvideo\.com|amazon\.com\/.*prime-video/i, app: "Prime Video", category: "Video Streaming" },
  { pattern: /hbomax\.com|hbo\.com/i, app: "HBO Max", category: "Video Streaming" },
  { pattern: /hulu\.com|huluimaging\.com/i, app: "Hulu", category: "Video Streaming" },
  { pattern: /peacocktv\.com|peacock\.tv/i, app: "Peacock", category: "Video Streaming" },
  { pattern: /crunchyroll\.com|crunchyrollcdn\.com/i, app: "Crunchyroll", category: "Video Streaming" },
  { pattern: /funimation\.com/i, app: "Funimation", category: "Video Streaming" },
  { pattern: /viu\.com|vidoza\.net|vidlox\.me|like-video\.com|likee\.video|likee\.com/i, app: "Viu / Likee", category: "Video Streaming" },
  { pattern: /bigo\.sg|bigo\.tv|bigo-live\.com|hakunaymatata\.com/i, app: "Bigo / Hakuna Live", category: "Video Streaming" },
  { pattern: /capcutstatic\.com/i, app: "CapCut", category: "Video Streaming" },
  { pattern: /iqiyi\.com|iqiyi\.net|qiyi\.com/i, app: "iQIYI", category: "Video Streaming" },
  { pattern: /youku\.com|ykimg\.com/i, app: "Youku", category: "Video Streaming" },
  { pattern: /v\.qq\.com|qq\.com.*video/i, app: "Tencent Video", category: "Video Streaming" },
  { pattern: /wevpstatic\.net|wetvinfo\.com/i, app: "WeTV", category: "Video Streaming" },
  { pattern: /visionplus\.id/i, app: "Vision+", category: "Video Streaming" },
  { pattern: /catchplay\.com/i, app: "Catchplay", category: "Video Streaming" },
  { pattern: /mubi\.com/i, app: "MUBI", category: "Video Streaming" },
  { pattern: /viki\.com|viki\.io/i, app: "Viki", category: "Video Streaming" },
  { pattern: /kocowa\.com/i, app: "Kocowa", category: "Video Streaming" },
  { pattern: /dramaboxdb\.com/i, app: "DramaBox", category: "Video Streaming" },
  { pattern: /plex\.tv|plex\.media/i, app: "Plex", category: "Video Streaming" },
  { pattern: /mydramawave\.com/i, app: "MyDramaWave", category: "Video Streaming" },
  { pattern: /free-reels\.com/i, app: "Free-Reels", category: "Video Streaming" },
  { pattern: /stream-io-api\.com|videy\.co/i, app: "Stream.io / Videy", category: "Video Streaming" },

  // === SOCIAL MEDIA ===
  { pattern: /facebook\.com|fbcdn\.net|fb\.com|fbsbx\.com|facebook\.net|graph\.meta\.com/i, app: "Facebook / Meta", category: "Social Media" },
  { pattern: /instagram\.com|cdninstagram\.com/i, app: "Instagram", category: "Social Media" },
  { pattern: /twitter\.com|twimg\.com|t\.co|x\.com/i, app: "Twitter/X", category: "Social Media" },
  { pattern: /linkedin\.com|licdn\.com/i, app: "LinkedIn", category: "Social Media" },
  { pattern: /snapchat\.com|snap\.com|sc-cdn\.net/i, app: "Snapchat", category: "Social Media" },
  { pattern: /reddit\.com|redd\.it|redditstatic\.com|redditmedia\.com/i, app: "Reddit", category: "Social Media" },
  { pattern: /threads\.net/i, app: "Threads", category: "Social Media" },
  { pattern: /giphy\.com|tenor\.com/i, app: "Giphy / Tenor", category: "Social Media" },
  { pattern: /wattpad\.com/i, app: "Wattpad", category: "Social Media" },
  { pattern: /starmakerstudios\.com|starmakerapp\.com|wesingapp\.com|smule\.com/i, app: "StarMaker / WeSing / Smule", category: "Social Media" },
  { pattern: /pinterest\.com|pinimg\.com/i, app: "Pinterest", category: "Social Media" },
  { pattern: /tumblr\.com/i, app: "Tumblr", category: "Social Media" },
  { pattern: /mastodon\.(?:social|cloud)|mastodon\.xyz|joinmastodon\.org/i, app: "Mastodon", category: "Social Media" },
  { pattern: /vk\.com/i, app: "VK", category: "Social Media" },
  { pattern: /weibo\.com/i, app: "Weibo", category: "Social Media" },
  { pattern: /qzone\.com/i, app: "Qzone", category: "Social Media" },
  { pattern: /medium\.com/i, app: "Medium", category: "Social Media" },
  { pattern: /quora\.com/i, app: "Quora", category: "Social Media" },
  { pattern: /flickr\.com|staticflickr\.com/i, app: "Flickr", category: "Social Media" },
  { pattern: /nextdoor\.com/i, app: "Nextdoor", category: "Social Media" },
  { pattern: /meetup\.com/i, app: "Meetup", category: "Social Media" },

  // === MESSAGING ===
  { pattern: /whatsapp\.com|whatsapp\.net/i, app: "WhatsApp", category: "Messaging" },
  { pattern: /telegram\.org|telegram\.me|t\.me|tdesktop\.com/i, app: "Telegram", category: "Messaging" },
  { pattern: /signal\.org|signal\.art/i, app: "Signal", category: "Messaging" },
  { pattern: /discord\.com|discord\.gg|discordapp\.com|discordapp\.net|discord\.media/i, app: "Discord", category: "Messaging" },
  { pattern: /slack\.com|slack-edge\.com/i, app: "Slack", category: "Messaging" },
  { pattern: /line\.me|line-scdn\.net|line-apps\.com/i, app: "LINE", category: "Messaging" },
  { pattern: /viber\.com/i, app: "Viber", category: "Messaging" },
  { pattern: /wechat\.com|weixin\.qq\.com/i, app: "WeChat", category: "Messaging" },
  { pattern: /messenger\.com|m\.me|fbpigeon\.com/i, app: "Facebook Messenger", category: "Messaging" },
  { pattern: /skype\.com|web\.skype\.com|skypeassets\.com/i, app: "Skype", category: "Messaging" },
  { pattern: /larksuite\.com/i, app: "Lark Suite", category: "Messaging" },
  { pattern: /gmail\.com|mail\.google\.com/i, app: "Gmail", category: "Messaging" },
  { pattern: /messages\.google\.com|hangouts\.google\.com|chat\.google\.com/i, app: "Google Messages/Chat", category: "Messaging" },
  { pattern: /kakao\.com|kakaocdn\.net/i, app: "KakaoTalk", category: "Messaging" },
  { pattern: /zalo\.me/i, app: "Zalo", category: "Messaging" },
  { pattern: /threema\.ch/i, app: "Threema", category: "Messaging" },
  { pattern: /wickr\.com/i, app: "Wickr", category: "Messaging" },
  { pattern: /element\.io|matrix\.org/i, app: "Element (Matrix)", category: "Messaging" },
  { pattern: /imo\.im/i, app: "imo", category: "Messaging" },

  // === GAMING ===
  // Priority: ASEAN (focus Indonesia)
  { pattern: /garena\.com|garenagames\.com|booyah\.tv/i, app: "Garena / Booyah", category: "Gaming" },
  { pattern: /mobilelegends\.com|moonton\.com/i, app: "Mobile Legends / Moonton", category: "Gaming" },
  { pattern: /megaxus\.com/i, app: "Megaxus", category: "Gaming" },
  { pattern: /playpark\.com|asiasoft\.net/i, app: "PlayPark / Asiasoft", category: "Gaming" },
  { pattern: /lytogame\.com|lyto\.net/i, app: "Lyto", category: "Gaming" },
  { pattern: /codashop\.com/i, app: "Codashop", category: "Gaming" },
  { pattern: /unipin\.com|unipin\.co\.id/i, app: "uniPIN", category: "Gaming" },

  // Global & Popular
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
  { pattern: /mihoyo\.com|hoyoverse\.com|genshin\.hoyoverse/i, app: "Genshin/HoYoverse", category: "Gaming" },
  { pattern: /pubg\.com|pubgmobile\.com/i, app: "PUBG", category: "Gaming" },
  { pattern: /supercell\.com/i, app: "Supercell", category: "Gaming" },
  { pattern: /netmarble\.com/i, app: "Netmarble", category: "Gaming" },
  { pattern: /netease\.com|163\.com/i, app: "NetEase", category: "Gaming" },
  { pattern: /nintendo\.com/i, app: "Nintendo", category: "Gaming" },
  { pattern: /square-enix\.com/i, app: "Square Enix", category: "Gaming" },
  { pattern: /bandainamco\.(?:com|eu)/i, app: "Bandai Namco", category: "Gaming" },
  { pattern: /ncsoft\.com/i, app: "NCSoft", category: "Gaming" },
  { pattern: /eslgaming\.com|esl\.tv/i, app: "ESL", category: "Gaming" },

  // === MUSIC STREAMING ===
  // Priority: ASEAN (focus Indonesia)
  { pattern: /spotify\.com|scdn\.co|spotify\.net|spotifycdn\.com/i, app: "Spotify", category: "Music Streaming" },
  { pattern: /music\.youtube\.com|youtube\.com\/music/i, app: "YouTube Music", category: "Music Streaming" },
  { pattern: /music\.apple\.com|itunes\.apple\.com/i, app: "Apple Music", category: "Music Streaming" },
  { pattern: /amazonmusic\.com|music\.amazon\.com/i, app: "Amazon Music", category: "Music Streaming" },
  { pattern: /soundcloud\.com|sndcdn\.com/i, app: "SoundCloud", category: "Music Streaming" },
  { pattern: /joox\.com/i, app: "JOOX", category: "Music Streaming" },
  { pattern: /resso\.com|resso\.me/i, app: "Resso", category: "Music Streaming" },
  { pattern: /langitmusik\.com/i, app: "LangitMusik", category: "Music Streaming" },
  { pattern: /jiosaavn\.com|saavn\.com/i, app: "JioSaavn", category: "Music Streaming" },
  { pattern: /melon\.co\.kr|melon\.com/i, app: "Melon", category: "Music Streaming" },
  { pattern: /genie\.co\.kr/i, app: "Genie Music", category: "Music Streaming" },
  { pattern: /kkbox\.com/i, app: "KKBOX", category: "Music Streaming" },
  { pattern: /napster\.com/i, app: "Napster", category: "Music Streaming" },
  { pattern: /anghami\.com/i, app: "Anghami", category: "Music Streaming" },
  { pattern: /bandcamp\.com/i, app: "Bandcamp", category: "Music Streaming" },
  { pattern: /audiomack\.com/i, app: "Audiomack", category: "Music Streaming" },
  { pattern: /boomplaymusic\.com|boomplay\.com/i, app: "Boomplay", category: "Music Streaming" },
  { pattern: /yandex\.(?:com|ru).*music|music\.yandex/i, app: "Yandex Music", category: "Music Streaming" },

  // === CLOUD & PRODUCTIVITY ===
  // Priority: ASEAN (focus Indonesia)
  { pattern: /idcloudhost\.com|biznetcloud\.com|telkomsigma\.co\.id|rumahcloud\.id/i, app: "Indonesia Cloud Providers", category: "Cloud & Productivity" },
  { pattern: /gcloud\.google|cloud\.google\.com|console\.cloud\.google\.com/i, app: "Google Cloud", category: "Cloud & Productivity" },
  { pattern: /amazon\.com\/.*aws|aws\.amazon\.com|console\.aws\.amazon\.com/i, app: "AWS", category: "Cloud & Productivity" },
  { pattern: /azure\.microsoft\.com|portal\.azure\.com/i, app: "Azure", category: "Cloud & Productivity" },
  { pattern: /microsoft\.com|office\.com|office365\.com|microsoftonline\.com|sharepoint\.com|onedrive\.com|live\.com|outlook\.com|msn\.com|sfx\.ms|bing\.com|cloud\.microsoft|msftstatic\.com|msedge\.net|live\.net/i, app: "Microsoft 365 / Services / Edge", category: "Cloud & Productivity" },
  { pattern: /teams\.microsoft\.com|teams\.live\.com|sharepoint\.com|onedrive\.com/i, app: "Microsoft Teams/OneDrive", category: "Cloud & Productivity" },
  { pattern: /live\.net|skydrive\.com/i, app: "Microsoft SkyDrive/Live", category: "Cloud & Productivity" },
  { pattern: /google\.com|googleapis\.com|gstatic\.com|googleusercontent\.com|google\.us|google\.co\.id|google\.cn|googleapis\.cn|pki\.goog|recaptcha\.net/i, app: "Google Services", category: "Cloud & Productivity" },
  { pattern: /drive\.google\.com|docs\.google\.com|sheets\.google\.com|run\.app/i, app: "Google Drive / Cloud Run", category: "Cloud & Productivity" },
  { pattern: /dropbox\.com|dropboxstatic\.com/i, app: "Dropbox", category: "Cloud & Productivity" },
  { pattern: /box\.com/i, app: "Box", category: "Cloud & Productivity" },
  { pattern: /icloud\.com|apple-cloudkit\.com|aaplimg\.com|apple\.com/i, app: "Apple iCloud & Services", category: "Cloud & Productivity" },
  { pattern: /zoom\.us|zoom\.com|zoomgov\.com/i, app: "Zoom", category: "Cloud & Productivity" },
  { pattern: /notion\.so|notion\.com/i, app: "Notion", category: "Cloud & Productivity" },
  { pattern: /trello\.com/i, app: "Trello", category: "Cloud & Productivity" },
  { pattern: /asana\.com/i, app: "Asana", category: "Cloud & Productivity" },
  { pattern: /monday\.com/i, app: "monday.com", category: "Cloud & Productivity" },
  { pattern: /oraclecloud\.com|oracle\.com/i, app: "Oracle Cloud", category: "Cloud & Productivity" },
  { pattern: /digitalocean\.com/i, app: "DigitalOcean", category: "Cloud & Productivity" },
  { pattern: /linode\.com/i, app: "Linode", category: "Cloud & Productivity" },
  { pattern: /salesforce-setup\.com|salesforce\.com|force\.com|sfdc\.net|crm\.com/i, app: "Salesforce", category: "Cloud & Productivity" },
  { pattern: /livechatinc\.com|zdassets\.com/i, app: "LiveChat / Zendesk Assets", category: "Cloud & Productivity" },
  { pattern: /yammer\.com/i, app: "Yammer", category: "Cloud & Productivity" },
  { pattern: /qiscus\.com/i, app: "Qiscus", category: "Cloud & Productivity" },
  { pattern: /confluence\.atlassian\.com|jira\.atlassian\.com|atlassian\.com/i, app: "Atlassian", category: "Cloud & Productivity" },
  { pattern: /bitbucket\.org/i, app: "Bitbucket", category: "Cloud & Productivity" },
  { pattern: /github\.com|githubusercontent\.com|github\.io|githubassets\.com/i, app: "GitHub", category: "Cloud & Productivity" },
  { pattern: /gitlab\.com|gitlab\.io/i, app: "GitLab", category: "Cloud & Productivity" },
  { pattern: /zoho\.com/i, app: "Zoho", category: "Cloud & Productivity" },
  { pattern: /evernote\.com/i, app: "Evernote", category: "Cloud & Productivity" },
  { pattern: /docusign\.com/i, app: "DocuSign", category: "Cloud & Productivity" },
  { pattern: /adobe\.com|acrobat\.adobe\.com|creativecloud\.adobe\.com/i, app: "Adobe", category: "Cloud & Productivity" },
  { pattern: /herokuapp\.com|heroku\.com/i, app: "Heroku", category: "Cloud & Productivity" },

  // === RIDESHARING & DELIVERY ===
  { pattern: /gojek\.com|go-jek\.com|gojekapi\.com/i, app: "Gojek", category: "Ridesharing" },
  { pattern: /grab\.com|grabtaxi\.com|grab-api\.com/i, app: "Grab", category: "Ridesharing" },
  { pattern: /uber\.com|ubereats\.com/i, app: "Uber", category: "Ridesharing" },
  { pattern: /go-pay\.jp|gopayapi\.com/i, app: "GoPay", category: "Fintech / Payments" },
  { pattern: /shopeepay\.co\.id|airpay\.co\.id/i, app: "ShopeePay / AirPay", category: "Fintech / Payments" },

  // === E-COMMERCE ===
  // Priority: ASEAN (focus Indonesia)
  { pattern: /shopee\.co|shopee\.com|shopeemobile\.com|shopee\.sg/i, app: "Shopee", category: "E-Commerce" },
  { pattern: /tokopedia\.com|tokopedia\.net|tokopedia-static\.net/i, app: "Tokopedia", category: "E-Commerce" },
  { pattern: /alipay\.com|alipayobjects\.com/i, app: "Alipay", category: "E-Commerce" },
  { pattern: /bukalapak\.com/i, app: "Bukalapak", category: "E-Commerce" },
  { pattern: /blibli\.com/i, app: "Blibli", category: "E-Commerce" },
  { pattern: /lazada\.co\.id|lazada\.com|lazcdn\.com|lazada\.sg/i, app: "Lazada", category: "E-Commerce" },
  { pattern: /jd\.id|jd\.com/i, app: "JD.ID / JD.com", category: "E-Commerce" },
  { pattern: /aliexpress\.com|alibaba\.com|taobao\.com/i, app: "Alibaba / AliExpress", category: "E-Commerce" },
  { pattern: /sina\.cn|sohu\.com/i, app: "Chinese Portals / News", category: "Search & Portals" },
  { pattern: /zalora\.com/i, app: "Zalora", category: "E-Commerce" },
  { pattern: /bhinneka\.com/i, app: "Bhinneka", category: "E-Commerce" },
  { pattern: /sociolla\.com/i, app: "Sociolla", category: "E-Commerce" },
  { pattern: /orami\.co\.id|orami\.com/i, app: "Orami", category: "E-Commerce" },
  { pattern: /ralali\.com/i, app: "Ralali", category: "E-Commerce" },
  { pattern: /olx\.co\.id|olx\.com/i, app: "OLX", category: "E-Commerce" },
  { pattern: /carousell\.com/i, app: "Carousell", category: "E-Commerce" },
  { pattern: /temu\.com|dola\.com/i, app: "Temu / Dola", category: "E-Commerce" },
  { pattern: /etsy\.com/i, app: "Etsy", category: "E-Commerce" },
  { pattern: /walmart\.com/i, app: "Walmart", category: "E-Commerce" },
  { pattern: /amazon\.com|amazon\.[a-z]+|amazonaws\.com|cloudfront\.net/i, app: "Amazon", category: "E-Commerce" },
  { pattern: /alibaba\.com|aliexpress\.com|alicdn\.com/i, app: "Alibaba/AliExpress", category: "E-Commerce" },
  { pattern: /ebay\.com|ebaystatic\.com/i, app: "eBay", category: "E-Commerce" },
  { pattern: /gojek\.com|gojek\.co\.id/i, app: "Gojek", category: "E-Commerce" },
  { pattern: /grab\.com|grab\.co/i, app: "Grab", category: "E-Commerce" },

  // === NEWS & MEDIA ===
  // Priority: Indonesia & ASEAN (regional), plus major international sources
  { pattern: /cnn\.com|cnn\.io/i, app: "CNN", category: "News & Media" },
  { pattern: /cnnindonesia\.com/i, app: "CNN Indonesia", category: "News & Media" },
  { pattern: /bbc\.com|bbc\.co\.uk|bbci\.co\.uk/i, app: "BBC", category: "News & Media" },
  { pattern: /kompas\.com|kompas\.id/i, app: "Kompas", category: "News & Media" },
  { pattern: /detik\.com|detik\.net\.id/i, app: "Detik", category: "News & Media" },
  { pattern: /tribunnews\.com|tribun.*\.com/i, app: "Tribun", category: "News & Media" },
  { pattern: /liputan6\.com/i, app: "Liputan6", category: "News & Media" },
  { pattern: /tempo\.co/i, app: "Tempo", category: "News & Media" },
  { pattern: /cnbcindonesia\.com|cnbc\.com/i, app: "CNBC", category: "News & Media" },
  { pattern: /kumparan\.com/i, app: "Kumparan", category: "News & Media" },
  { pattern: /idntimes\.com/i, app: "IDN Times", category: "News & Media" },
  { pattern: /jakartapost\.com/i, app: "The Jakarta Post", category: "News & Media" },
  { pattern: /viva\.co\.id/i, app: "VIVA", category: "News & Media" },
  { pattern: /antaranews\.com/i, app: "Antara News", category: "News & Media" },
  { pattern: /merdeka\.com/i, app: "Merdeka", category: "News & Media" },
  { pattern: /rappler\.com/i, app: "Rappler", category: "News & Media" },
  { pattern: /okezone\.com/i, app: "Okezone", category: "News & Media" },
  { pattern: /beritasatu\.com/i, app: "BeritaSatu", category: "News & Media" },
  { pattern: /metrotvnews\.com|metrotv\.co\.id/i, app: "MetroTV", category: "News & Media" },
  { pattern: /republika\.co\.id/i, app: "Republika", category: "News & Media" },

  // Regional ASEAN
  { pattern: /straitstimes\.com/i, app: "The Straits Times", category: "News & Media" },
  { pattern: /channelnewsasia\.com|cna\.com\.sg/i, app: "CNA", category: "News & Media" },
  { pattern: /thestar\.com\.my/i, app: "The Star", category: "News & Media" },
  { pattern: /bangkokpost\.com/i, app: "Bangkok Post", category: "News & Media" },

  // International
  { pattern: /reuters\.com/i, app: "Reuters", category: "News & Media" },
  { pattern: /apnews\.com|apnews\.org/i, app: "AP News", category: "News & Media" },
  { pattern: /theguardian\.com/i, app: "The Guardian", category: "News & Media" },
  { pattern: /nytimes\.com/i, app: "The New York Times", category: "News & Media" },
  { pattern: /washingtonpost\.com/i, app: "Washington Post", category: "News & Media" },
  { pattern: /wikipedia\.org|wikimedia\.org|wikidata\.org/i, app: "Wikipedia", category: "News & Media" },

  // === ADVERTISING & ANALYTICS ===
  // Priority: include global ad networks, mobile SDKs, analytics and verification services
  { pattern: /doubleclick\.net|googlesyndication\.com|googleadservices\.com|google-analytics\.com|googletagmanager\.com|admob\.google\.com/i, app: "Google Ads/Analytics", category: "Advertising" },
  { pattern: /facebook\.com\/tr|pixel\.facebook\.com|fbevents\.com/i, app: "Facebook Pixel", category: "Advertising" },
  { pattern: /analytics\.tiktok\.com|tiktokv\.com.*log|byteicdn\.com|bytedance\.net|pitaya-clientai\.com/i, app: "TikTok / ByteDance Analytics", category: "Advertising" },
  { pattern: /adroll\.com/i, app: "AdRoll", category: "Advertising" },
  { pattern: /inmobi\.com/i, app: "InMobi", category: "Advertising" },
  { pattern: /applovin\.com/i, app: "AppLovin", category: "Advertising" },
  { pattern: /ironsource\.com/i, app: "ironSource", category: "Advertising" },
  { pattern: /adcolony\.com/i, app: "AdColony", category: "Advertising" },
  { pattern: /smaato\.com/i, app: "Smaato", category: "Advertising" },
  { pattern: /pubmatic\.com/i, app: "PubMatic", category: "Advertising" },
  { pattern: /appnexus\.com|xandr\.com/i, app: "AppNexus/Xandr", category: "Advertising" },
  { pattern: /openx\.net|openx\.com/i, app: "OpenX", category: "Advertising" },
  { pattern: /indexexchange\.com|ix\./i, app: "Index Exchange", category: "Advertising" },
  { pattern: /rubiconproject\.com|magnite\.com/i, app: "Rubicon/Magnite", category: "Advertising" },
  { pattern: /adform\.com|adform\.net/i, app: "Adform", category: "Advertising" },
  { pattern: /criteo\.com|criteo\.net/i, app: "Criteo", category: "Advertising" },
  { pattern: /taboola\.com/i, app: "Taboola", category: "Advertising" },
  { pattern: /outbrain\.com/i, app: "Outbrain", category: "Advertising" },
  { pattern: /appsflyer\.com/i, app: "AppsFlyer", category: "Advertising" },
  { pattern: /appsflyersdk\.com/i, app: "AppsFlyer", category: "Advertising" },
  { pattern: /adjust\.com|adjust\.io/i, app: "Adjust", category: "Advertising" },
  { pattern: /branch\.io/i, app: "Branch", category: "Advertising" },
  { pattern: /amplitude\.com/i, app: "Amplitude", category: "Advertising" },
  { pattern: /mixpanel\.com/i, app: "Mixpanel", category: "Advertising" },
  { pattern: /hotjar\.com/i, app: "Hotjar", category: "Advertising" },
  { pattern: /segment\.com|segment\.io/i, app: "Segment", category: "Advertising" },
  { pattern: /omtrdc\.net|2o7\.net|adobedtm\.com/i, app: "Adobe Analytics/Tag", category: "Advertising" },
  { pattern: /matomo\.org|piwik\.php/i, app: "Matomo/Piwik", category: "Advertising" },
  { pattern: /fullstory\.com/i, app: "FullStory", category: "Advertising" },
  { pattern: /heap\.io/i, app: "Heap", category: "Advertising" },
  { pattern: /kissmetrics\.com/i, app: "Kissmetrics", category: "Advertising" },
  { pattern: /crazyegg\.com/i, app: "Crazy Egg", category: "Advertising" },
  { pattern: /mouseflow\.com/i, app: "Mouseflow", category: "Advertising" },
  { pattern: /chartbeat\.com/i, app: "Chartbeat", category: "Advertising" },
  { pattern: /optimizely\.com/i, app: "Optimizely", category: "Advertising" },
  { pattern: /vwo\.com/i, app: "VWO", category: "Advertising" },
  { pattern: /doubleverify\.com/i, app: "DoubleVerify", category: "Advertising" },
  { pattern: /integralads\.com|ias\.com/i, app: "Integral Ad Science (IAS)", category: "Advertising" },
  { pattern: /moat\.com/i, app: "Moat", category: "Advertising" },
  { pattern: /quantserve\.com/i, app: "Quantcast", category: "Advertising" },
  { pattern: /comscore\.com|scorecardresearch\.com/i, app: "Comscore/Scorecard", category: "Advertising" },
  { pattern: /adsserver|adservice|ads\.|advertising\./i, app: "Generic Ads", category: "Advertising" },
  { pattern: /mythad\.com/i, app: "MythAd", category: "Advertising" },
  { pattern: /adaether\.com/i, app: "Adaether", category: "Advertising" },
  { pattern: /pangle\.io|pango-cloud\.com|pxf\.io/i, app: "Pangle / Advertising (Pxf)", category: "Advertising" },

  // === VPN & PROXY ===
  // Priority: common consumer VPNs, circumvention tools and commercial proxy providers
  { pattern: /nordvpn\.com/i, app: "NordVPN", category: "VPN & Proxy" },
  { pattern: /expressvpn\.com/i, app: "ExpressVPN", category: "VPN & Proxy" },
  { pattern: /surfshark\.com/i, app: "Surfshark", category: "VPN & Proxy" },
  { pattern: /protonvpn\.com|proton\.me/i, app: "ProtonVPN", category: "VPN & Proxy" },
  { pattern: /windscribe\.com/i, app: "Windscribe", category: "VPN & Proxy" },
  { pattern: /tunnelbear\.com/i, app: "TunnelBear", category: "VPN & Proxy" },
  { pattern: /privateinternetaccess\.com|pia\.io/i, app: "Private Internet Access", category: "VPN & Proxy" },
  { pattern: /mullvad\.net/i, app: "Mullvad", category: "VPN & Proxy" },
  { pattern: /ipvanish\.com/i, app: "IPVanish", category: "VPN & Proxy" },
  { pattern: /purevpn\.com/i, app: "PureVPN", category: "VPN & Proxy" },
  { pattern: /cyberghostvpn\.com/i, app: "CyberGhost", category: "VPN & Proxy" },
  { pattern: /hotspotshield\.com/i, app: "Hotspot Shield", category: "VPN & Proxy" },
  { pattern: /hidemyass\.com|hmas\.com/i, app: "HMA (HideMyAss)", category: "VPN & Proxy" },
  { pattern: /vyprvpn\.com/i, app: "VyprVPN", category: "VPN & Proxy" },
  { pattern: /torproject\.org/i, app: "Tor", category: "VPN & Proxy" },
  { pattern: /psiphon\.ca|psiphon3\.com/i, app: "Psiphon", category: "VPN & Proxy" },
  { pattern: /getlantern\.org|lantern\.ink/i, app: "Lantern", category: "VPN & Proxy" },
  { pattern: /shodan\.io/i, app: "Shodan", category: "Cybersecurity & Recon" },
  { pattern: /wireshark\.org/i, app: "Wireshark", category: "Cybersecurity & Recon" },

  // === SEARCH ENGINES & PORTALS ===
  { pattern: /yahoo\.com|yahoodns\.net|yimg\.com/i, app: "Yahoo", category: "Search & Portals" },
  { pattern: /duckduckgo\.com/i, app: "DuckDuckGo", category: "Search & Portals" },
  { pattern: /yandex\.com|yandex\.ru/i, app: "Yandex", category: "Search & Portals" },
  { pattern: /baidu\.com/i, app: "Baidu", category: "Search & Portals" },
  { pattern: /naver\.com/i, app: "Naver", category: "Search & Portals" },
  { pattern: /sogou\.com/i, app: "Sogou", category: "Search & Portals" },
  { pattern: /qq\.com/i, app: "Tencent / QQ Portals", category: "Search & Portals" },
  { pattern: /amap\.com/i, app: "Amap (Navi)", category: "Search & Portals" },

  // === NEWS & MEDIA ===
  { pattern: /aljazeera\.com/i, app: "Al Jazeera", category: "News & Media" },
  { pattern: /cnn\.com|bbc\.co\.uk|nytimes\.com|foxnews\.com/i, app: "Global News", category: "News & Media" },
  { pattern: /kompas\.com|detik\.com|tribunnews\.com|liputan6\.com|kumparan\.com/i, app: "Indonesian News", category: "News & Media" },

  // === SMART HOME / IOT / NETWORKING ===
  { pattern: /tp-link\.com/i, app: "TP-Link", category: "Smart Home / Networking" },
  { pattern: /tuya\.com/i, app: "Tuya Smart", category: "Smart Home / Networking" },
  { pattern: /sonoff\.tech|itead\.cc/i, app: "Sonoff / eWeLink", category: "Smart Home / Networking" },
  { pattern: /av380\.net/i, app: "V380 IP Camera", category: "Smart Home / Networking" },
  { pattern: /aoneroom\.com/i, app: "OneRoom / Smart Home", category: "Smart Home / Networking" },
  { pattern: /xiaoyi\.com/i, app: "Yi Technology (IoT / Cameras)", category: "Smart Home / Networking" },
  { pattern: /a1q7\.net/i, app: "SmartThings / Samsung IoT", category: "Smart Home / Networking" },

  // === WEATHER ===
  { pattern: /weather\.com|weathercn\.com/i, app: "Weather Services", category: "Weather" },

  // Commercial proxy / residential proxy providers
  { pattern: /brightdata\.com|luminati\.io/i, app: "Bright Data (Luminati)", category: "Proxy" },
  { pattern: /oxylabs\.io/i, app: "Oxylabs", category: "Proxy" },
  { pattern: /smartproxy\.com/i, app: "Smartproxy", category: "Proxy" },
  { pattern: /proxycrawl\.com/i, app: "ProxyCrawl", category: "Proxy" },
  { pattern: /scraperapi\.com/i, app: "ScraperAPI", category: "Proxy" },
  { pattern: /tor2web\.org/i, app: "Tor2Web", category: "Proxy" },

  // DNS/warp-like services
  { pattern: /1\.1\.1\.1|cloudflare-dns\.com|warp\.cloudflare\.com/i, app: "Cloudflare WARP", category: "VPN & Proxy" },

  // === FINTECH & BANKING ===
  // Priority: Indonesia & ASEAN (e-wallets, payment gateways, BNPL, banks)
  { pattern: /dana\.id|dana\.co\.id/i, app: "DANA", category: "Fintech" },
  { pattern: /ovo\.id/i, app: "OVO", category: "Fintech" },
  { pattern: /gopay\.co\.id|gojek\.com|gofin\.co\.id/i, app: "GoPay (Gojek)", category: "Fintech" },
  { pattern: /shopeepay\.co\.id|shopeepay\.com/i, app: "ShopeePay", category: "Fintech" },
  { pattern: /pegadaian\.co\.id/i, app: "Pegadaian", category: "Fintech" },
  { pattern: /linkaja\.id/i, app: "LinkAja", category: "Fintech" },
  { pattern: /grabpay\.com|grab\.com/i, app: "GrabPay", category: "Fintech" },

  // Payment gateways & processors (regional)
  { pattern: /midtrans\.com/i, app: "Midtrans", category: "Fintech" },
  { pattern: /doku\.com|doku\.co/i, app: "Doku", category: "Fintech" },
  { pattern: /xendit\.co/i, app: "Xendit", category: "Fintech" },
  { pattern: /ipay88\.com/i, app: "iPay88", category: "Fintech" },
  { pattern: /duitku\.com/i, app: "Duitku", category: "Fintech" },
  { pattern: /tripay\.co\.id/i, app: "Tripay", category: "Fintech" },

  // BNPL / consumer credit
  { pattern: /akulaku\.com/i, app: "Akulaku", category: "Fintech" },
  { pattern: /kredivo\.com/i, app: "Kredivo", category: "Fintech" },
  { pattern: /homecredit\.co\.id/i, app: "Home Credit", category: "Fintech" },

  // Local banks (common retail domains)
  { pattern: /bca\.co\.id|klikbca\.com|klikbca\.co\.id/i, app: "Bank BCA", category: "Banking" },
  { pattern: /bankmandiri\.co\.id|mandiri\.co\.id/i, app: "Bank Mandiri", category: "Banking" },
  { pattern: /bri\.co\.id|bri\.co\.id/i, app: "Bank BRI", category: "Banking" },
  { pattern: /bni\.co\.id/i, app: "Bank BNI", category: "Banking" },
  { pattern: /cimbniaga\.co\.id|cimbbank\.co\.id/i, app: "CIMB Niaga", category: "Banking" },
  { pattern: /permatanet\.co\.id|bankpermata\.co\.id/i, app: "Bank Permata", category: "Banking" },
  { pattern: /danamon\.co\.id/i, app: "Bank Danamon", category: "Banking" },
  { pattern: /bankmega\.co\.id/i, app: "Bank Mega", category: "Banking" },

  // International/payment networks & wallets
  { pattern: /paypal\.com/i, app: "PayPal", category: "Fintech" },
  { pattern: /stripe\.com/i, app: "Stripe", category: "Fintech" },
  { pattern: /wise\.com|transferwise\.com/i, app: "Wise", category: "Fintech" },
  { pattern: /alipay\.com/i, app: "Alipay", category: "Fintech" },
  { pattern: /wechatpay\.com|weixin\.qq\.com.*pay/i, app: "WeChat Pay", category: "Fintech" },
  { pattern: /visa\.com/i, app: "Visa", category: "Fintech" },
  { pattern: /mastercard\.com/i, app: "Mastercard", category: "Fintech" },
  { pattern: /amex\.com|americanexpress\.com/i, app: "American Express", category: "Fintech" },

  // Other regional providers
  { pattern: /ipay88\.com/i, app: "iPay88", category: "Fintech" },
  { pattern: /payu\.com/i, app: "PayU", category: "Fintech" },
  { pattern: /razorpay\.com/i, app: "Razorpay", category: "Fintech" },
  { pattern: /paynicorn\.com/i, app: "Paynicorn", category: "Fintech" },

  // === AI & ML ===
  // Priority: LLM providers, MLOps, model serving, vector DBs, infra
  { pattern: /openai\.com|chatgpt\.com/i, app: "OpenAI/ChatGPT", category: "AI & ML" },
  { pattern: /anthropic\.com|claude\.ai/i, app: "Anthropic/Claude", category: "AI & ML" },
  { pattern: /bard\.google\.com|gemini\.google\.com/i, app: "Google Gemini", category: "AI & ML" },
  { pattern: /copilot\.microsoft\.com|copilot\.github\.com/i, app: "GitHub Copilot", category: "AI & ML" },
  { pattern: /huggingface\.co|hf\.co/i, app: "Hugging Face", category: "AI & ML" },
  { pattern: /replicate\.com/i, app: "Replicate", category: "AI & ML" },
  { pattern: /cohere\.ai/i, app: "Cohere", category: "AI & ML" },
  { pattern: /stability\.ai/i, app: "Stability AI", category: "AI & ML" },
  { pattern: /midjourney\.com/i, app: "Midjourney", category: "AI & ML" },
  { pattern: /perplexity\.ai/i, app: "Perplexity", category: "AI & ML" },
  { pattern: /character\.ai/i, app: "Character.ai", category: "AI & ML" },
  { pattern: /langchain\.com|llamaindex\.ai/i, app: "LangChain/LlamaIndex", category: "AI & ML" },
  { pattern: /pinecone\.io/i, app: "Pinecone", category: "AI & ML" },
  { pattern: /weaviate\.io/i, app: "Weaviate", category: "AI & ML" },
  { pattern: /qdrant\.io|qdrant\.tech/i, app: "Qdrant", category: "AI & ML" },
  { pattern: /milvus\.io/i, app: "Milvus", category: "AI & ML" },
  { pattern: /wandb\.ai/i, app: "Weights & Biases", category: "AI & ML" },
  { pattern: /mlflow\.org/i, app: "MLflow", category: "AI & ML" },
  { pattern: /kubeflow\.org/i, app: "Kubeflow", category: "AI & ML" },
  { pattern: /bentoml\.org/i, app: "BentoML", category: "AI & ML" },
  { pattern: /sagemaker|sagemaker\.amazonaws\.com|aws\.amazon\.com\/sagemaker/i, app: "Amazon SageMaker", category: "AI & ML" },
  { pattern: /azureml\.|ml\.azure\.com|azure\.com\/services\/machine-learning/i, app: "Azure ML", category: "AI & ML" },
  { pattern: /pytorch\.org|torchserve\.org|tensorflow\.org/i, app: "PyTorch/TensorFlow/TorchServe", category: "AI & ML" },
  { pattern: /nvidia\.com/i, app: "NVIDIA AI", category: "AI & ML" },
  { pattern: /databricks\.com/i, app: "Databricks", category: "AI & ML" },
  { pattern: /datarobot\.com/i, app: "DataRobot", category: "AI & ML" },
  { pattern: /paperspace\.com/i, app: "Paperspace", category: "AI & ML" },
  { pattern: /clarifai\.com/i, app: "Clarifai", category: "AI & ML" },
  { pattern: /seldon\.io/i, app: "Seldon", category: "AI & ML" },
  { pattern: /algorithmia\.com/i, app: "Algorithmia", category: "AI & ML" },

  // === CDN & INFRASTRUCTURE ===
  // Priority: CDNs, edge platforms, object storage, library CDNs and regional providers
  { pattern: /cloudflare\.com|cloudflare\.net|cloudflareinsights\.com/i, app: "Cloudflare", category: "CDN & Infra" },
  { pattern: /akamai\.com|akamaihd\.net|akamaized\.net|akadns\.net|whoami\.akamai\.net|dscb\.akamai\.net|mm2\.akamai\.net|w155\.akamai\.net|b\.akamai\.net|a[0-9]+\.[\w-]+\.akamai\.net/i, app: "Akamai", category: "CDN & Infra" },
  { pattern: /fastly\.net|fastly\.com|fastly-edge\.com/i, app: "Fastly", category: "CDN & Infra" },
  { pattern: /edgecast\.com|llnwd\.net|lldns\.net/i, app: "Edgecast", category: "CDN & Infra" },
  { pattern: /azureedge\.net|azure\.com|azure\.net/i, app: "Azure CDN", category: "CDN & Infra" },
  { pattern: /ap4r\.com|xtracloud\.net|izatcloud\.net|marmot-cloud\.com|imagekit\.io/i, app: "Infrastructure / Edge", category: "CDN & Infra" },
  { pattern: /cloudfront\.net|s3\.amazonaws\.com|amazonaws\.com|awsstatic\.com|awsglobalaccelerator\.com|awswaf\.com/i, app: "AWS / CloudFront / S3 / Global Accelerator", category: "CDN & Infra" },
  { pattern: /gcorecdn\.net|gcorelabs\.com/i, app: "Gcore", category: "CDN & Infra" },
  { pattern: /stackpathcdn\.com|stackpath\.com/i, app: "StackPath", category: "CDN & Infra" },
  { pattern: /kxcdn\.com|keycdn\.com/i, app: "KeyCDN", category: "CDN & Infra" },
  { pattern: /cdn77\.com/i, app: "CDN77", category: "CDN & Infra" },
  { pattern: /chinacache\.net|ccgslb\.net/i, app: "ChinaCache", category: "CDN & Infra" },
  { pattern: /aliyuncdn\.com|aliyuncdn\.net|aliyuncs\.com/i, app: "Alibaba Cloud CDN", category: "CDN & Infra" },
  { pattern: /tencentcdn\.com|qcloudcdn\.com|qcloud\.com/i, app: "Tencent Cloud CDN", category: "CDN & Infra" },

  // Library & static asset CDNs
  { pattern: /cdnjs\.cloudflare\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|cdn\.jsdelivr\.com|unpkg\.com|ajax\.googleapis\.com|jquery\.com/i, app: "Library CDN", category: "CDN & Infra" },
  { pattern: /maxcdn\.bootstrapcdn\.com|bootstrapcdn\.com/i, app: "BootstrapCDN", category: "CDN & Infra" },
  { pattern: /ampproject\.org/i, app: "Google AMP CDN", category: "CDN & Infra" },
  { pattern: /mzstatic\.com/i, app: "Apple App Store Content CDN", category: "CDN & Infra" },
  { pattern: /listdl\.com/i, app: "Generic File CDN / Download Services", category: "CDN & Infra" },

  // Edge hosting / platforms
  { pattern: /vercel\.app|vercel\.com/i, app: "Vercel", category: "Edge Hosting" },
  { pattern: /netlify\.app|netlify\.com|cdn\.netlify\.com/i, app: "Netlify", category: "Edge Hosting" },
  { pattern: /firebaseapp\.com|firebaseio\.com/i, app: "Firebase Hosting", category: "Edge Hosting" },
  { pattern: /herokuapp\.com|heroku\.com/i, app: "Heroku", category: "Edge Hosting" },

  // Object storage / spaces
  { pattern: /digitaloceanspaces\.com|digitaloceancdn\.com|digitalocean\.com/i, app: "DigitalOcean Spaces/CDN", category: "CDN & Infra" },
  { pattern: /storage\.googleapis\.com|storage\.cloud\.google\.com/i, app: "Google Cloud Storage", category: "CDN & Infra" },
  { pattern: /objectstorage\.oraclecloud\.com|oraclecloud\.com/i, app: "Oracle Cloud", category: "CDN & Infra" },

  // Regional / ISP CDNs (ASEAN focus)
  { pattern: /biznetcdn\.com|biznet\.id/i, app: "Biznet CDN / Biznet", category: "CDN & Infra" },
  { pattern: /telkom\.co\.id|telkom\.id|telkomsigma\.co\.id|telkomsel\.com/i, app: "Telkom Group (IndiHome/Telkomsel)", category: "CDN & Infra" },
  { pattern: /sociabroad\.com|vnptcdn\.vn|vng\.com|imagekit\.io/i, app: "Regional CDNs / ImageKit", category: "CDN & Infra" },

  // === ISP & NETWORK INFRASTRUCTURE ===
  { pattern: /firstmedia\.com|ioh\.co\.id/i, app: "First Media / Indosat Ooredoo", category: "ISP & Network Infra" },
  { pattern: /mikrotik\.com/i, app: "MikroTik Cloud / Services", category: "ISP & Network Infra" },
  { pattern: /chinamobile\.com/i, app: "China Mobile Infrastructure", category: "ISP & Network Infra" },
  { pattern: /e-isp\.id|mikhmon\.online/i, app: "Local ISP Tools (Mikhmon/E-ISP)", category: "ISP & Network Infra" },

  // === SECURITY & ANTIVIRUS ===
  { pattern: /avast\.com|avastcdn\.com|avcdn\.net/i, app: "Avast", category: "Security" },
  { pattern: /avg\.com/i, app: "AVG", category: "Security" },
  { pattern: /kaspersky\.com|kaspersky-labs\.com/i, app: "Kaspersky", category: "Security" },
  { pattern: /secu100\.net/i, app: "Infrastructure Security (Secu100)", category: "Security" },
  { pattern: /norton\.com|symantec\.com/i, app: "Norton/Symantec", category: "Security" },
  { pattern: /mcafee\.com/i, app: "McAfee", category: "Security" },
  { pattern: /malwarebytes\.com|mwbsys\.com/i, app: "Malwarebytes", category: "Security" },
  { pattern: /bitdefender\.com/i, app: "Bitdefender", category: "Security" },
  { pattern: /lencr\.org/i, app: "Let's Encrypt", category: "Security" },
  { pattern: /eset\.com/i, app: "ESET", category: "Security" },
  { pattern: /trendmicro\.com/i, app: "Trend Micro", category: "Security" },
  { pattern: /sophos\.com/i, app: "Sophos", category: "Security" },
  { pattern: /fireeye\.com|mandiant\.com/i, app: "FireEye / Mandiant", category: "Security" },
  { pattern: /paloaltonetworks\.com/i, app: "Palo Alto Networks", category: "Security" },
  { pattern: /checkpoint\.com/i, app: "Check Point", category: "Security" },
  { pattern: /fortinet\.com/i, app: "Fortinet", category: "Security" },
  { pattern: /crowdstrike\.com/i, app: "CrowdStrike", category: "Security" },
  { pattern: /sentinelone\.com/i, app: "SentinelOne", category: "Security" },
  { pattern: /carbonblack\.com|vmware\.com.*carbon/i, app: "Carbon Black (VMware)", category: "Security" },
  { pattern: /splunk\.com/i, app: "Splunk", category: "Security" },
  { pattern: /qualys\.com/i, app: "Qualys", category: "Security" },
  { pattern: /rapid7\.com/i, app: "Rapid7", category: "Security" },
  { pattern: /tenable\.com/i, app: "Tenable", category: "Security" },
  { pattern: /virustotal\.com/i, app: "VirusTotal", category: "Security" },
  { pattern: /okta\.com|auth0\.com|onelogin\.com|pingidentity\.com/i, app: "Identity/Access (Okta/Auth0/OneLogin/Ping)", category: "Security" },
  { pattern: /imperva\.com/i, app: "Imperva", category: "Security" },
  { pattern: /f5\.com/i, app: "F5", category: "Security" },
  { pattern: /sucuri\.net/i, app: "Sucuri", category: "Security" },

  // === OS UPDATES & DEVICE SERVICES ===
  { pattern: /heytapmobile\.com|heytapdl\.com|allawnos\.com|allawntech\.com|oppomobile\.com|heytapmobi\.com/i, app: "HeyTap (Oppo)", category: "Device Services" },
  { pattern: /time\.android\.com|he\.net.*clock|clock.*he\.net|nist\.gov|gpsonextra\.net|sjtu\.edu\.cn|int08h\.com|wisc\.edu/i, app: "NTP Time Servers", category: "Device Services" },
  { pattern: /shalltry\.com|transsion-os\.com/i, app: "Transsion Services (Infinix/Tecno/Itel)", category: "Device Services" },
  { pattern: /samsung\.com|samsungqbe\.com|samsungapps\.com|samsungcloudsolution\.com|aibixby\.com|samsungpositioning\.com|tizen\.org|lgtvcommon\.com|samsunghealth\.com|samsungotn\.net|smartthings\.com|picks\.my|ospserver\.net/i, app: "Samsung/LG Smart Services", category: "Device Services" },
  { pattern: /miui\.com|mi-img\.com|xiaomi\.net|xiaomi\.com|miwifi\.com|xiaoyi\.com|twns\.qq\.com/i, app: "Xiaomi / MIUI / MiWiFi / Yi", category: "Device Services" },
  { pattern: /dbankcdn\.com|dbankcloud\.com/i, app: "Huawei Services", category: "Device Services" },
  { pattern: /mediatek\.com/i, app: "MediaTek Services", category: "Device Services" },
  { pattern: /tclking\.com/i, app: "TCL Services", category: "Device Services" },
  { pattern: /realmemobile\.com|nearme\.com\.cn/i, app: "Realme / Oppo Services", category: "Device Services" },
  { pattern: /windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com|update\.delivery\.microsoft\.com/i, app: "Windows Update", category: "OS Updates" },
  { pattern: /apple\.com\/.*update|appldnld\.apple\.com|swscan\.apple\.com|swcdn\.apple\.com|apple-dns\.net|safebrowsing\.apple/i, app: "Apple Updates/Services", category: "OS Updates" },
  { pattern: /android\.googleapis\.com|play\.googleapis\.com|play\.google\.com|connectivitycheck\.android\.com/i, app: "Android/Play Store", category: "OS Updates" },
  { pattern: /fota.*asus\.com/i, app: "Asus FOTA", category: "OS Updates" },
  { pattern: /dl\.google\.com|update\.googleapis\.com|clients2\.google\.com/i, app: "Chrome / Google Updates", category: "OS Updates" },
  { pattern: /google\.com\/chromium|chromeos\.google\.com|dl-cdn\.chromium\.org|telephony\.goog|googlezip\.net/i, app: "Google OS / Services", category: "OS Updates" },
  { pattern: /archive\.ubuntu\.com|security\.ubuntu\.com|ubuntu\.com/i, app: "Ubuntu Updates", category: "OS Updates" },
  { pattern: /deb\.debian\.org|security\.debian\.org|debian\.org/i, app: "Debian Updates", category: "OS Updates" },
  { pattern: /mozilla\.org|aus\.mozilla\.org|update\.mozilla\.org|mozilla\.com/i, app: "Firefox Update / Services", category: "OS Updates" },
  { pattern: /windows\.com/i, app: "Windows Services", category: "OS Updates" },
  { pattern: /opera\.com|opera-mini\.net/i, app: "Opera Browser Services", category: "OS Updates" },
  { pattern: /vscode-cdn\.net/i, app: "VS Code Services", category: "OS Updates" },
  { pattern: /download\.fedora\.org|getfedora\.org/i, app: "Fedora Updates", category: "OS Updates" },
  { pattern: /redhat\.com|access\.redhat\.com|mirror\.centos\.org|centos\.org/i, app: "Red Hat / CentOS Updates", category: "OS Updates" },
  { pattern: /almalinux\.org|rockylinux\.org/i, app: "Alma/Rocky Linux Updates", category: "OS Updates" },
  { pattern: /snapcraft\.io|snap\.ubuntu\.com/i, app: "Snap / Snapcraft", category: "OS Updates" },
  { pattern: /flatpak\.org|flathub\.org/i, app: "Flatpak / Flathub", category: "OS Updates" },
  { pattern: /packages\.microsoft\.com/i, app: "Microsoft Package Repos", category: "OS Updates" },
  { pattern: /nvidia\.com|download\.nvidia\.com/i, app: "NVIDIA Drivers/Updates", category: "OS Updates" },
  { pattern: /amd\.com|drivers\.amd\.com/i, app: "AMD Drivers/Updates", category: "OS Updates" },
  { pattern: /intel\.com|downloadcenter\.intel\.com/i, app: "Intel Drivers/Updates", category: "OS Updates" },
  { pattern: /lenovo\.com|support\.lenovo\.com|dell\.com|support\.dell\.com|hp\.com|support\.hp\.com/i, app: "Device Firmware/Support", category: "OS Updates" },
  { pattern: /mozilla\.org|aus\.mozilla\.org|update\.mozilla\.org/i, app: "Firefox Update", category: "OS Updates" },

  // === DNS ===
  { pattern: /root-servers\.net|ipv4only\.arpa/i, app: "DNS Root / Standard", category: "DNS" },
  { pattern: /gtld-servers\.net/i, app: "gTLD Servers", category: "DNS" },
  { pattern: /dns\.google|8\.8\.8\.8|8\.8\.4\.4/i, app: "Google DNS", category: "DNS" },
  { pattern: /cloudflare-dns\.com|one\.one\.one\.one|1\.1\.1\.1/i, app: "Cloudflare DNS", category: "DNS" },
  { pattern: /quad9\.net|9\.9\.9\.9/i, app: "Quad9 DNS", category: "DNS" },
  { pattern: /opendns\.com|resolver1\.opendns\.com|umbrella\.cisco\.com/i, app: "OpenDNS / Cisco Umbrella", category: "DNS" },
  { pattern: /nextdns\.io/i, app: "NextDNS", category: "DNS" },
  { pattern: /adguard\.com|adguard-dns\.com|dns\.adguard/i, app: "AdGuard DNS", category: "DNS" },
  { pattern: /cleanbrowsing\.org/i, app: "CleanBrowsing DNS", category: "DNS" },
  { pattern: /dyndns\.com|dynect\.net/i, app: "Dyn / DynDNS", category: "DNS" },
  { pattern: /route53\.amazonaws\.com|awsdns/i, app: "AWS Route 53", category: "DNS" },
  { pattern: /doh\.dns\.google|doh\.cloudflare\.com|doh\.nextdns\.io|doh\.adguard\.com|doh\.cleanbrowsing\.org/i, app: "DNS (DoH) Endpoints", category: "DNS" },

  // === EDUCATION & EDTECH ===
  { pattern: /ruangguru\.com/i, app: "Ruangguru", category: "Education" },
  { pattern: /zenius\.net/i, app: "Zenius", category: "Education" },
  { pattern: /brainly\.co\.id|brainly\.com/i, app: "Brainly", category: "Education" },
  { pattern: /quizizz\.com/i, app: "Quizizz", category: "Education" },
  { pattern: /kahoot\.it|kahoot\.com/i, app: "Kahoot!", category: "Education" },
  { pattern: /udemy\.com|udemycdn\.com/i, app: "Udemy", category: "Education" },
  { pattern: /coursera\.org/i, app: "Coursera", category: "Education" },
  { pattern: /edx\.org/i, app: "edX", category: "Education" },
  { pattern: /duolingo\.com/i, app: "Duolingo", category: "Education" },
  { pattern: /skillshare\.com/i, app: "Skillshare", category: "Education" },
  { pattern: /classroom\.google\.com/i, app: "Google Classroom", category: "Education" },

  // === DESIGN & CREATIVE ===
  { pattern: /canva\.com|canvacdn\.com/i, app: "Canva", category: "Design" },
  { pattern: /figma\.com/i, app: "Figma", category: "Design" },
  { pattern: /dribbble\.com/i, app: "Dribbble", category: "Design" },
  { pattern: /behance\.net/i, app: "Behance", category: "Design" },
  { pattern: /unsplash\.com/i, app: "Unsplash", category: "Design" },
  { pattern: /pexels\.com/i, app: "Pexels", category: "Design" },
  { pattern: /pixabay\.com/i, app: "Pixabay", category: "Design" },
  { pattern: /capcutapi\.com/i, app: "CapCut", category: "Design" },

  // === CRYPTO & WEB3 ===
  { pattern: /binance\.com|binance\.me|bnbstatic\.com/i, app: "Binance", category: "Crypto" },
  { pattern: /indodax\.com/i, app: "Indodax", category: "Crypto" },
  { pattern: /tokocrypto\.com/i, app: "Tokocrypto", category: "Crypto" },
  { pattern: /pintu\.co\.id/i, app: "Pintu", category: "Crypto" },
  { pattern: /pluang\.com/i, app: "Pluang", category: "Crypto" },
  { pattern: /coinmarketcap\.com/i, app: "CoinMarketCap", category: "Crypto" },
  { pattern: /coingecko\.com/i, app: "CoinGecko", category: "Crypto" },
  { pattern: /coinbase\.com/i, app: "Coinbase", category: "Crypto" },
  { pattern: /kraken\.com/i, app: "Kraken", category: "Crypto" },
  { pattern: /opensea\.io/i, app: "OpenSea", category: "Crypto" },

  // === TRAVEL & OTA ===
  { pattern: /traveloka\.com/i, app: "Traveloka", category: "Travel" },
  { pattern: /tiket\.com/i, app: "Tiket.com", category: "Travel" },
  { pattern: /pegipegi\.com/i, app: "Pegipegi", category: "Travel" },
  { pattern: /agoda\.com/i, app: "Agoda", category: "Travel" },
  { pattern: /booking\.com/i, app: "Booking.com", category: "Travel" },
  { pattern: /airbnb\.com/i, app: "Airbnb", category: "Travel" },
  { pattern: /skyscanner\.net/i, app: "Skyscanner", category: "Travel" },
  { pattern: /tripadvisor\.com/i, app: "TripAdvisor", category: "Travel" },
  { pattern: /here\.com/i, app: "HERE Maps", category: "Travel" },
  { pattern: /expedia\.com/i, app: "Expedia", category: "Travel" },
  { pattern: /trip\.com/i, app: "Trip.com", category: "Travel" },

  // === GOVERNMENT & PUBLIC SERVICES ===
  { pattern: /pajak\.go\.id/i, app: "DJP (Pajak)", category: "Government" },
  { pattern: /bpjs-kesehatan\.go\.id/i, app: "BPJS Kesehatan", category: "Government" },
  { pattern: /bpjsketenagakerjaan\.go\.id/i, app: "BPJS Ketenagakerjaan", category: "Government" },
  { pattern: /kemdikbud\.go\.id/i, app: "Kemdikbud", category: "Government" },
  { pattern: /kemenkeu\.go\.id/i, app: "Kemenkeu", category: "Government" },
  { pattern: /kominfo\.go\.id/i, app: "Kominfo", category: "Government" },
  { pattern: /pln\.co\.id/i, app: "PLN", category: "Government" },
  { pattern: /kai\.id/i, app: "KAI", category: "Government" },
  { pattern: /garuda-indonesia\.com/i, app: "Garuda Indonesia", category: "Government" },
  { pattern: /pedulilindungi\.id|satusehat\.kemkes\.go\.id/i, app: "SatuSehat", category: "Government" },
  { pattern: /bssn\.go\.id/i, app: "BSSN", category: "Government" },
  { pattern: /bmkg\.go\.id/i, app: "BMKG", category: "Government" },

  // === DATING & MATCHMAKING ===
  { pattern: /tinder\.com|gotinder\.com/i, app: "Tinder", category: "Dating" },
  { pattern: /bumble\.com/i, app: "Bumble", category: "Dating" },
  { pattern: /okcupid\.com/i, app: "OkCupid", category: "Dating" },
  { pattern: /badoo\.com/i, app: "Badoo", category: "Dating" },
  { pattern: /tantanapp\.com/i, app: "Tantan", category: "Dating" },
  { pattern: /omi\.sg|omicdn\.com/i, app: "Omi Dating", category: "Dating" },

  // === LOGISTICS & DELIVERY ===
  { pattern: /jne\.co\.id/i, app: "JNE", category: "Logistics" },
  { pattern: /jtexpress\.id/i, app: "J&T Express", category: "Logistics" },
  { pattern: /sicepat\.com/i, app: "SiCepat", category: "Logistics" },
  { pattern: /anteraja\.id/i, app: "Anteraja", category: "Logistics" },
  { pattern: /ninjaexpress\.co\.id/i, app: "Ninja Xpress", category: "Logistics" },
  { pattern: /posindonesia\.co\.id/i, app: "Pos Indonesia", category: "Logistics" },
  { pattern: /lalamove\.com/i, app: "Lalamove", category: "Logistics" },
  { pattern: /maxim\.com|taximaxim\.com/i, app: "Maxim", category: "Logistics" },
  { pattern: /dhl\.com/i, app: "DHL", category: "Logistics" },
  { pattern: /fedex\.com/i, app: "FedEx", category: "Logistics" },
  { pattern: /ups\.com/i, app: "UPS", category: "Logistics" },

  // === ADULT CONTENT & GAMBLING (Often heavily filtered) ===
  { pattern: /pornhub\.com|phncdn\.com/i, app: "Pornhub", category: "Adult" },
  { pattern: /xvideos\.com|xvideos-cdn\.com/i, app: "XVideos", category: "Adult" },
  { pattern: /xnxx\.com/i, app: "XNXX", category: "Adult" },
  { pattern: /onlyfans\.com/i, app: "OnlyFans", category: "Adult" },
  { pattern: /chaturbate\.com/i, app: "Chaturbate", category: "Adult" },
  { pattern: /xhamster\.com/i, app: "xHamster", category: "Adult" },
  { pattern: /slot|judi|casino|poker|togel/i, app: "Gambling Sites", category: "Gambling" }, // Generic catch-all for Indonesian gambling terms
  { pattern: /bet365\.com/i, app: "Bet365", category: "Gambling" },

  // === SOFTWARE, TECH & DEV TOOLS ===
  { pattern: /docker\.com/i, app: "Docker", category: "Tech & Dev" },
  { pattern: /kubernetes\.io/i, app: "Kubernetes", category: "Tech & Dev" },
  { pattern: /stackoverflow\.com/i, app: "Stack Overflow", category: "Tech & Dev" },
  { pattern: /npm|npmjs\.com/i, app: "NPM", category: "Tech & Dev" },
  { pattern: /pypi\.org/i, app: "PyPI", category: "Tech & Dev" },
  { pattern: /mysql\.com|postgresql\.org|mongodb\.com/i, app: "Databases", category: "Tech & Dev" },
  { pattern: /elastic\.co/i, app: "Elastic", category: "Tech & Dev" },
  { pattern: /datadoghq\.com/i, app: "Datadog", category: "Tech & Dev" },
  { pattern: /newrelic\.com/i, app: "New Relic", category: "Tech & Dev" },
  { pattern: /grafana\.com/i, app: "Grafana", category: "Tech & Dev" },
  { pattern: /jetbrains\.com/i, app: "JetBrains", category: "Tech & Dev" },
  { pattern: /postman\.com/i, app: "Postman", category: "Tech & Dev" },
  { pattern: /oracle\.com/i, app: "Oracle", category: "Tech & Dev" },
  { pattern: /cisco\.com/i, app: "Cisco", category: "Tech & Dev" },
  { pattern: /ibm\.com/i, app: "IBM", category: "Tech & Dev" },

  // === AUTOMOTIVE & RIDE HAILING ===
  { pattern: /toyota\.astra\.co\.id/i, app: "Toyota Astra", category: "Automotive" },
  { pattern: /honda-indonesia\.com/i, app: "Honda", category: "Automotive" },
  { pattern: /wuling\.id/i, app: "Wuling", category: "Automotive" },
  { pattern: /hyundai\.com/i, app: "Hyundai", category: "Automotive" },
  { pattern: /mybluebird\.id|bluebirdgroup\.com/i, app: "Blue Bird", category: "Ride Hailing" },
  { pattern: /uber\.com/i, app: "Uber", category: "Ride Hailing" },
  { pattern: /lyft\.com/i, app: "Lyft", category: "Ride Hailing" },

  // === HEALTHCARE & TELEMEDICINE ===
  { pattern: /halodoc\.com/i, app: "Halodoc", category: "Healthcare" },
  { pattern: /alodokter\.com/i, app: "Alodokter", category: "Healthcare" },
  { pattern: /klikdokter\.com/i, app: "KlikDokter", category: "Healthcare" },
  { pattern: /mitrakeluarga\.com/i, app: "Mitra Keluarga", category: "Healthcare" },
  { pattern: /siloamhospitals\.com/i, app: "Siloam Hospitals", category: "Healthcare" },

  // === IoT, SMART HOME & CCTV ===
  { pattern: /tplinkcloud\.com|tplinkra\.com|tplinkmifi\.com/i, app: "TP-Link / Tapo", category: "IoT & Smart Home" },
  { pattern: /xiaomi\.com|xiaomi\.net|mi\.com|miot-spec\.org/i, app: "Xiaomi / Mi Home", category: "IoT & Smart Home" },
  { pattern: /ezvizlife\.com|ezviz\.com|hik-connect\.com|hikvision/i, app: "Hikvision / EZVIZ", category: "IoT & CCTV" },
  { pattern: /dahuasecurity\.com|imoulife\.com/i, app: "Dahua / Imou", category: "IoT & CCTV" },
  { pattern: /bardi\.co\.id|tuya(?:eu|us|cn|in)\.com|tuyacn\.com/i, app: "Tuya / Bardi Smart Home", category: "IoT & Smart Home" },
  { pattern: /sonoff\.tech|ewelink\.cc/i, app: "Sonoff / eWeLink", category: "IoT & Smart Home" },
  { pattern: /ring\.com/i, app: "Ring (Amazon)", category: "IoT & Smart Home" },
  { pattern: /arlo\.com|netgear\.com/i, app: "Arlo / Netgear", category: "IoT & CCTV" },
  { pattern: /wyzecam\.com|wyze\.com/i, app: "Wyze", category: "IoT & CCTV" },
  { pattern: /philips-hue\.com|meethue\.com|wiz\.world/i, app: "Philips Hue / WiZ", category: "IoT & Smart Home" },
  { pattern: /tenda\.com\.cn|iot-dns\.com/i, app: "Tenda IoT", category: "IoT & Smart Home" },

  // === SMART TV & STREAMING DEVICES ===
  { pattern: /samsungcloud\.com|samsungqbe\.com|samsungrm\.net|samsungacr\.com/i, app: "Samsung Smart TV", category: "Smart TV" },
  { pattern: /lge\.com|lgsmarttv\.com|lgtvsdp\.com|lgappstv\.com/i, app: "LG Smart TV (webOS)", category: "Smart TV" },
  { pattern: /roku\.com|rokutime\.com|logs\.roku\.com/i, app: "Roku", category: "Smart TV" },
  { pattern: /vizio\.com|tvinteractive\.tv/i, app: "Vizio SmartCast", category: "Smart TV" },
  { pattern: /apple\.com\/apple-tv/i, app: "Apple TV", category: "Smart TV" },
  { pattern: /hisense\.com|vidaa\.com/i, app: "Hisense / Vidaa", category: "Smart TV" },
  { pattern: /tcl\.com/i, app: "TCL Smart TV", category: "Smart TV" },

  // === FITNESS & WEARABLES ===
  { pattern: /garmin\.com|garminconnect\.com/i, app: "Garmin", category: "Fitness" },
  { pattern: /fitbit\.com/i, app: "Fitbit", category: "Fitness" },
  { pattern: /strava\.com/i, app: "Strava", category: "Fitness" },
  { pattern: /polar\.com/i, app: "Polar", category: "Fitness" },
  { pattern: /myfitnesspal\.com/i, app: "MyFitnessPal", category: "Fitness" },

  // === GAMING SPECIFIC SERVERS / LAUNCHERS ===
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
  { pattern: /mihoyo\.com|hoyoverse\.com|genshin\.hoyoverse/i, app: "Genshin/HoYoverse", category: "Gaming" },
  { pattern: /pubg\.com|pubgmobile\.com/i, app: "PUBG", category: "Gaming" },
  { pattern: /supercell\.com/i, app: "Supercell", category: "Gaming" },
  { pattern: /netmarble\.com/i, app: "Netmarble", category: "Gaming" },
  { pattern: /netease\.com|163\.com/i, app: "NetEase", category: "Gaming" },
  { pattern: /nintendo\.com/i, app: "Nintendo", category: "Gaming" },
  { pattern: /square-enix\.com/i, app: "Square Enix", category: "Gaming" },
  { pattern: /bandainamco\.(?:com|eu)/i, app: "Bandai Namco", category: "Gaming" },
  { pattern: /ncsoft\.com/i, app: "NCSoft", category: "Gaming" },
  { pattern: /konami\.net/i, app: "Konami / eFootball", category: "Gaming" },
  { pattern: /easebar\.com/i, app: "NetEase Games", category: "Gaming" },
  { pattern: /sybo\.net/i, app: "SYBO (Subway Surfers)", category: "Gaming" },
  { pattern: /carchasegames/i, app: "CarChase Games", category: "Gaming" },
  { pattern: /igamecj\.com/i, app: "Tencent Games / PUBG", category: "Gaming" },
  { pattern: /medal\.tv/i, app: "Medal.tv (Gaming Clips)", category: "Gaming" },
  { pattern: /eslgaming\.com|esl\.tv/i, app: "ESL", category: "Gaming" },
  { pattern: /garena\.com|garenagames\.com|booyah\.tv|freefiremobile\.com|ggblueshark\.com|ggpolarbear\.com|purplevioleto\.com/i, app: "Garena / Free Fire", category: "Gaming" },
  { pattern: /mobilelegends\.com|moonton\.com|youngjoygame\.com/i, app: "Mobile Legends / Moonton", category: "Gaming" },
  { pattern: /megaxus\.com/i, app: "Megaxus", category: "Gaming" },
  { pattern: /playpark\.com|asiasoft\.net/i, app: "PlayPark / Asiasoft", category: "Gaming" },
  { pattern: /lytogame\.com|lyto\.net/i, app: "Lyto", category: "Gaming" },
  { pattern: /kurogame\.com/i, app: "Kuro Games", category: "Gaming" },
  { pattern: /levelinfinite\.com|proximabeta\.com|swiftserve\.com/i, app: "Level Infinite (Tencent)", category: "Gaming" },
  { pattern: /gamepass\.com|xboxlive\.com/i, app: "Xbox / GamePass", category: "Gaming" },
  { pattern: /ggwhitehawk\.com|whitehawk\.com|garenanow\.com|skystone\.games|garena\.co\.id/i, app: "Garena (Free Fire / Others)", category: "Gaming" },
  { pattern: /unity3d\.com|unity\.com/i, app: "Unity (Ads / Engine)", category: "Gaming" },
  { pattern: /aoemobile\.com/i, app: "AoE Mobile", category: "Gaming" },
  { pattern: /agones-ping\..*nabeshin.*aws\.dev/i, app: "Agones (Google Cloud Gaming Servers)", category: "Gaming" },

  // === LOCAL STREAMING (INDONESIA) ===
  { pattern: /vidio\.com|vidio\.net/i, app: "Vidio", category: "Video Streaming" },
  { pattern: /rctiplus\.com|mncstudios\.com/i, app: "RCTI+", category: "Video Streaming" },
  { pattern: /visionplus\.id/i, app: "Vision+", category: "Video Streaming" },
  { pattern: /maxstream\.tv/i, app: "Maxstream", category: "Video Streaming" },
  { pattern: /mola\.tv/i, app: "Mola TV", category: "Video Streaming" },
  { pattern: /cubmu\.com/i, app: "CubMu", category: "Video Streaming" },
  { pattern: /nonton\.com/i, app: "Nonton.com", category: "Video Streaming" },
  { pattern: /susu\.plus|genflix\.co\.id/i, app: "Genflix", category: "Video Streaming" },
  { pattern: /useetv\.com|indihometv\.com/i, app: "UseeTV / IndiHome TV", category: "Video Streaming" },

  // === SAAS & ENTERPRISE APPLICATIONS ===
  { pattern: /salesforce\.com|force\.com|lightning\.force\.com/i, app: "Salesforce CRM", category: "Enterprise SaaS" },
  { pattern: /zendesk\.com/i, app: "Zendesk", category: "Enterprise SaaS" },
  { pattern: /servicenow\.com/i, app: "ServiceNow", category: "Enterprise SaaS" },
  { pattern: /workday\.com/i, app: "Workday", category: "Enterprise SaaS" },
  { pattern: /hubspot\.com/i, app: "HubSpot", category: "Enterprise SaaS" },
  { pattern: /zoho\.com|zohocdn\.com/i, app: "Zoho Suite", category: "Enterprise SaaS" },
  { pattern: /freshworks\.com|freshdesk\.com/i, app: "Freshworks", category: "Enterprise SaaS" },
  { pattern: /sap\.com/i, app: "SAP", category: "Enterprise SaaS" },
  { pattern: /oraclecloud\.com|net-suite\.com/i, app: "Oracle / NetSuite", category: "Enterprise SaaS" },
  { pattern: /bamboohr\.com/i, app: "BambooHR", category: "Enterprise SaaS" },
  { pattern: /xero\.com/i, app: "Xero Accounting", category: "Enterprise SaaS" },
  { pattern: /jurnal\.id/i, app: "Mekari Jurnal", category: "Enterprise SaaS" },
  { pattern: /talenta\.co/i, app: "Mekari Talenta", category: "Enterprise SaaS" },

  // === DEVELOPER PLATFORMS & CI/CD ===
  { pattern: /gitlab\.com|gitlab\.io|glcdn\.net/i, app: "GitLab", category: "Developer Tools" },
  { pattern: /bitbucket\.org/i, app: "Bitbucket", category: "Developer Tools" },
  { pattern: /circleci\.com/i, app: "CircleCI", category: "Developer Tools" },
  { pattern: /travis-ci\.org|travis-ci\.com/i, app: "Travis CI", category: "Developer Tools" },
  { pattern: /jenkins\.io/i, app: "Jenkins", category: "Developer Tools" },
  { pattern: /vercel\.app|vercel\.com|vusercontent\.net/i, app: "Vercel", category: "Developer Tools" },
  { pattern: /netlify\.app|netlify\.com/i, app: "Netlify", category: "Developer Tools" },
  { pattern: /heroku\.com|herokuapp\.com/i, app: "Heroku", category: "Developer Tools" },

  // === VIDEO INFRA / CDNS ===
  { pattern: /mux\.com/i, app: "Mux Video", category: "Video Infra" },
  { pattern: /jwplayer\.com|jwpcdn\.com/i, app: "JW Player", category: "Video Infra" },
  { pattern: /vimeo\.com|vimeocdn\.com/i, app: "Vimeo", category: "Video Infra" },
  { pattern: /dailymotion\.com|dmcdn\.net/i, app: "Dailymotion", category: "Video Infra" },
  { pattern: /kaltura\.com/i, app: "Kaltura", category: "Video Infra" },
  { pattern: /brightcove\.com/i, app: "Brightcove", category: "Video Infra" },


  // === ANIME, MANGA & COMICS ===
  { pattern: /myanimelist\.net/i, app: "MyAnimeList", category: "Entertainment" },
  { pattern: /webtoons\.com|linewebtoon\.com/i, app: "Webtoon", category: "Entertainment" },
  { pattern: /kakaopage\.com|kakaocorp\.com\/page/i, app: "KakaoPage", category: "Entertainment" },
  { pattern: /mangadex\.org/i, app: "MangaDex", category: "Entertainment" },

  // === FILE SHARING & TORRENTING ===
  { pattern: /mediafire\.com/i, app: "MediaFire", category: "File Sharing" },
  { pattern: /mega\.nz|mega\.co\.nz/i, app: "MEGA", category: "File Sharing" },
  { pattern: /zippyshare\.com/i, app: "Zippyshare", category: "File Sharing" }, // Legacy but common
  { pattern: /4shared\.com/i, app: "4shared", category: "File Sharing" },
  { pattern: /rapidgator\.net/i, app: "Rapidgator", category: "File Sharing" },
  { pattern: /uptobox\.com/i, app: "Uptobox", category: "File Sharing" },
  { pattern: /1fichier\.com/i, app: "1fichier", category: "File Sharing" },
  { pattern: /thepiratebay\.org/i, app: "The Pirate Bay", category: "File Sharing" }, // Explicit Torrent
  { pattern: /1337x\.to/i, app: "1337x", category: "File Sharing" },
  { pattern: /rarbg\.to|rarbgget\.org/i, app: "RARBG (Archives)", category: "File Sharing" },
  { pattern: /nyaa\.si/i, app: "Nyaa", category: "File Sharing" },

  // === ANALYTICS & TELEMETRY BACKGROUND NOISE ===
  { pattern: /appsflyer\.com|appsflyerhq\.com/i, app: "AppsFlyer Telemetry", category: "Analytics & Trackers" },
  { pattern: /adjust\.com/i, app: "Adjust Analytics", category: "Analytics & Trackers" },
  { pattern: /branch\.io/i, app: "Branch Metrics", category: "Analytics & Trackers" },
  { pattern: /app-measurement\.com|crashlytics\.com|gvt1\.com/i, app: "Google Firebase/Crashlytics", category: "Analytics & Trackers" },
  { pattern: /sentry\.io/i, app: "Sentry Error Tracking", category: "Analytics & Trackers" },
  { pattern: /bugsnag\.com/i, app: "Bugsnag Error Tracking", category: "Analytics & Trackers" },
  { pattern: /mixpanel\.com/i, app: "Mixpanel", category: "Analytics & Trackers" },
  { pattern: /amplitude\.com/i, app: "Amplitude", category: "Analytics & Trackers" },
  { pattern: /flurry\.com/i, app: "Flurry Analytics", category: "Analytics & Trackers" },
  { pattern: /onesignal\.com/i, app: "OneSignal Push", category: "Analytics & Trackers" },
  { pattern: /pusher\.com/i, app: "Pusher WebSockets", category: "Analytics & Trackers" },
  { pattern: /braze-images\.com/i, app: "Braze (Marketing/Engagement)", category: "Analytics & Trackers" },
  { pattern: /life360\.com/i, app: "Life360", category: "Analytics & Trackers" },
  { pattern: /guardsquare\.com/i, app: "Guardsquare Telemetry", category: "Analytics & Trackers" },
  { pattern: /elastic-cloud\.com/i, app: "Elastic Cloud (APM/Logging)", category: "Analytics & Trackers" },
  { pattern: /onetrust\.io|cookielaw\.org/i, app: "Consent Management (OneTrust/CookieLaw)", category: "Analytics & Trackers" },
  { pattern: /pitaya-clientai\.com/i, app: "Pitaya (ByteDance Analytics)", category: "Analytics & Trackers" },
  { pattern: /sentinelone\.net/i, app: "SentinelOne Security", category: "Analytics & Trackers" },
  { pattern: /beyondture\.com|chsipalysank\.com|qmmdnndzgssq\.online|iazyu14io\.com|zztfly\.com|sud\.link|psv\.xyz|glpals\.com|uvfuns\..*/i, app: "Generic Mobile Trackers / CDNs", category: "Analytics & Trackers" },

  // === CLOUD GAMING ===
  { pattern: /geforcenow\.com|nvidiagrid\.net/i, app: "Nvidia GeForce NOW", category: "Cloud Gaming" },
  { pattern: /xbox\.com\/play|xcloud/i, app: "Xbox Cloud Gaming", category: "Cloud Gaming" },

  // === VPN / CIRCUMVENTION EXTRA ===
  { pattern: /protonmail\.com|proton\.me/i, app: "ProtonMail", category: "Privacy Services" },
  { pattern: /duckduckgo\.com/i, app: "DuckDuckGo", category: "Search & Privacy" },
  { pattern: /brave\.com/i, app: "Brave Browser/Search", category: "Search & Privacy" },
  { pattern: /signal\.org|signal\.art/i, app: "Signal Privacy Proxy", category: "Privacy Services" },
  { pattern: /tailscale\.com/i, app: "Tailscale", category: "VPN & Proxy" },
  { pattern: /zerotier\.com/i, app: "ZeroTier", category: "VPN & Proxy" },
  { pattern: /cloudflareclient\.com/i, app: "WARP Client", category: "VPN & Proxy" },

  // === WEB APIs, CDNs & CLOUD EDGES (HIGH VOLUME) ===
  { pattern: /api\.github\.com|raw\.githubusercontent\.com/i, app: "GitHub API/Raw", category: "Cloud & Dev API" },
  { pattern: /api\.stripe\.com|m\.stripe\.network|b\.stripe\.com/i, app: "Stripe API", category: "Fintech API" },
  { pattern: /api\.twitter\.com/i, app: "Twitter API", category: "Social API" },
  { pattern: /graph\.facebook\.com|graph\.instagram\.com/i, app: "Facebook Graph API", category: "Social API" },
  { pattern: /api\.spotify\.com|apresolve\.spotify\.com/i, app: "Spotify API", category: "Music API" },
  { pattern: /discord\.com\/api/i, app: "Discord API", category: "Messaging API" },
  { pattern: /api\.telegram\.org/i, app: "Telegram API", category: "Messaging API" },
  { pattern: /firestore\.googleapis\.com|firebaselogging-pa\.googleapis\.com/i, app: "Firebase Backend", category: "Cloud API" },
  { pattern: /googleapis\.l\.google\.com|mtalk\.google\.com/i, app: "Google Cloud Internal", category: "Cloud API" },
  { pattern: /s3-[a-z0-9-]+\.amazonaws\.com/i, app: "AWS S3 Buckets", category: "Cloud Storage" },
  { pattern: /dynamodb\.[a-z0-9-]+\.amazonaws\.com/i, app: "AWS DynamoDB", category: "Cloud Database" },
  { pattern: /workers\.dev|pages\.dev/i, app: "Cloudflare Workers/Pages", category: "Edge Computing" },
  { pattern: /mapfastly\.net|fastlylib\.net/i, app: "Fastly Edge", category: "CDN Edge" },
  { pattern: /akamaiedge\.net|edgekey\.net/i, app: "Akamai Edge", category: "CDN Edge" },
  { pattern: /hwcdn\.net|highwinds\.com/i, app: "Highwinds CDN", category: "CDN Edge" },
  { pattern: /b-cdn\.net|bunnyenv\.com/i, app: "BunnyCDN", category: "CDN Edge" },

  // === SOFTWARE DISTRIBUTION & PACKAGE MANAGERS ===
  { pattern: /registry\.npmjs\.org|yarnpkg\.com/i, app: "NPM Registry", category: "Package Manager" },
  { pattern: /packagist\.org/i, app: "Composer (PHP)", category: "Package Manager" },
  { pattern: /rubygems\.org/i, app: "RubyGems", category: "Package Manager" },
  { pattern: /maven\.apache\.org|repo1\.maven\.org/i, app: "Maven Central", category: "Package Manager" },
  { pattern: /docker\.io|registry-1\.docker\.io|ghcr\.io/i, app: "Docker Registry", category: "Container Registry" },
  { pattern: /quay\.io/i, app: "Quay (Red Hat)", category: "Container Registry" },
  { pattern: /pkg\.go\.dev|sum\.golang\.org/i, app: "Go Modules", category: "Package Manager" },
  { pattern: /crates\.io/i, app: "Cargo (Rust)", category: "Package Manager" },

  // === ONLINE COLLABORATION & WHITECARDS ===
  { pattern: /miro\.com/i, app: "Miro", category: "Collaboration" },
  { pattern: /mural\.co/i, app: "MURAL", category: "Collaboration" },
  { pattern: /lucidchart\.com|lucid\.app/i, app: "Lucidchart", category: "Collaboration" },
  { pattern: /framer\.com|framer\.app/i, app: "Framer", category: "Design Tools" },
  { pattern: /invisionapp\.com/i, app: "InVision", category: "Design Tools" },
  { pattern: /balsamiq\.com/i, app: "Balsamiq", category: "Design Tools" },

  // === MOBILE BANKING & DIGITAL WALLET (SPECIFIC APIs/DOMAINS) ===
  { pattern: /jakone\.mobi|bankdki\.co\.id/i, app: "JakOne (Bank DKI)", category: "Banking App" },
  { pattern: /bsimobile\.co\.id|bankbsi\.co\.id/i, app: "BSI Mobile", category: "Banking App" },
  { pattern: /jago\.com|bankjago\.com/i, app: "Bank Jago", category: "Banking App" },
  { pattern: /jenius\.com|btpn\.com/i, app: "Jenius (BTPN)", category: "Banking App" },
  { pattern: /seabank\.co\.id/i, app: "SeaBank", category: "Banking App" },
  { pattern: /blubybcadigital\.id/i, app: "blu by BCA Digital", category: "Banking App" },
  { pattern: /aladinbank\.id/i, app: "Aladin Bank", category: "Banking App" },
  { pattern: /neobank\.co\.id|bankneo\.co\.id/i, app: "NeoBank", category: "Banking App" },
  { pattern: /linebank\.co\.id/i, app: "LINE Bank", category: "Banking App" },

  // === JOB SEEKING & FREELANCE ===
  { pattern: /linkedin\.com.*jobs/i, app: "LinkedIn Jobs", category: "Job Portal" },
  { pattern: /jobstreet\.co\.id|jobstreet\.com/i, app: "JobStreet", category: "Job Portal" },
  { pattern: /glints\.com/i, app: "Glints", category: "Job Portal" },
  { pattern: /kalibrr\.com/i, app: "Kalibrr", category: "Job Portal" },
  { pattern: /upwork\.com/i, app: "Upwork", category: "Freelance" },
  { pattern: /fiverr\.com/i, app: "Fiverr", category: "Freelance" },
  { pattern: /freelancer\.com/i, app: "Freelancer", category: "Freelance" },
  { pattern: /sribulancer\.com/i, app: "Sribulancer", category: "Freelance" },

  // === PODCASTS & AUDIO PLATFORMS ===
  { pattern: /podcasts\.apple\.com/i, app: "Apple Podcasts", category: "Podcasts" },
  { pattern: /google\.com\/podcasts/i, app: "Google Podcasts", category: "Podcasts" },
  { pattern: /stitcher\.com/i, app: "Stitcher", category: "Podcasts" },
  { pattern: /pocketcasts\.com/i, app: "Pocket Casts", category: "Podcasts" },
  { pattern: /castbox\.fm/i, app: "Castbox", category: "Podcasts" },
  { pattern: /anchor\.fm/i, app: "Anchor (Spotify)", category: "Podcasts" },
  { pattern: /ivoox\.com/i, app: "iVoox", category: "Podcasts" },
  { pattern: /audible\.com|audible\.co/i, app: "Audible", category: "Audiobooks" },

  // === NEWS AGGREGATORS & FORUMS ===
  { pattern: /flipboard\.com/i, app: "Flipboard", category: "News Aggregator" },
  { pattern: /feedly\.com/i, app: "Feedly", category: "News Aggregator" },
  { pattern: /kaskus\.co\.id/i, app: "Kaskus", category: "Forum" },
  { pattern: /kompasiana\.com/i, app: "Kompasiana", category: "Forum/Blog" },
  { pattern: /hipwee\.com/i, app: "Hipwee", category: "Forum/Blog" },

  // === ONLINE FORMS & SURVEYS ===
  { pattern: /docs\.google\.com\/forms/i, app: "Google Forms", category: "Productivity" },
  { pattern: /typeform\.com/i, app: "Typeform", category: "Productivity" },
  { pattern: /surveygizmo\.com|alchemer\.com/i, app: "Alchemer/SurveyGizmo", category: "Productivity" },
  { pattern: /surveymonkey\.com/i, app: "SurveyMonkey", category: "Productivity" },
  { pattern: /jotform\.com/i, app: "Jotform", category: "Productivity" },
  { pattern: /qualtrics\.com/i, app: "Qualtrics", category: "Productivity" },

  // === AI DATASETS, APIS & TRAINING CRAWLERS ===
  { pattern: /huggingface\.co|hf\.co|huggingface\.js/i, app: "Hugging Face (Models/Data)", category: "AI & ML" },
  { pattern: /api\.openai\.com/i, app: "OpenAI API", category: "AI & ML" },
  { pattern: /api\.anthropic\.com/i, app: "Anthropic API", category: "AI & ML" },
  { pattern: /generativelanguage\.googleapis\.com/i, app: "Gemini API", category: "AI & ML" },
  { pattern: /civitai\.com/i, app: "Civitai (AI Models)", category: "AI & ML" },
  { pattern: /runwayml\.com/i, app: "Runway ML", category: "AI & ML" },
  { pattern: /elevenlabs\.io/i, app: "ElevenLabs (Audio AI)", category: "AI & ML" },
  { pattern: /commoncrawl\.org|bot\.commoncrawl\.org/i, app: "Common Crawl (AI Dataset)", category: "AI Bots/Crawlers" },
  { pattern: /openai\.com\/gptbot|chatgpt-user/i, app: "GPTBot Crawler", category: "AI Bots/Crawlers" },
  { pattern: /anthropic\.com\/claude-bot/i, app: "ClaudeBot Crawler", category: "AI Bots/Crawlers" },

  // === CRYPTO RPC NODES & WEB3 INFRASTRUCTURE ===
  { pattern: /infura\.io|mainnet\.infura\.io/i, app: "Infura (Web3 RPC)", category: "Crypto/Web3" },
  { pattern: /alchemy\.com|alchemyapi\.io/i, app: "Alchemy (Web3 RPC)", category: "Crypto/Web3" },
  { pattern: /moralis\.io/i, app: "Moralis (Web3 API)", category: "Crypto/Web3" },
  { pattern: /etherscan\.io|api\.etherscan\.io/i, app: "Etherscan", category: "Crypto/Web3" },
  { pattern: /bscscan\.com/i, app: "BscScan", category: "Crypto/Web3" },
  { pattern: /solscan\.io/i, app: "Solscan", category: "Crypto/Web3" },

  // === REMOTE DESKTOP & IT SUPPORT ===
  { pattern: /teamviewer\.com/i, app: "TeamViewer", category: "Remote Access" },
  { pattern: /anydesk\.com/i, app: "AnyDesk", category: "Remote Access" },
  { pattern: /rustdesk\.com/i, app: "RustDesk", category: "Remote Access" },
  { pattern: /logmein\.com/i, app: "LogMeIn", category: "Remote Access" },
  { pattern: /screenconnect\.com|connectwise\.com/i, app: "ConnectWise", category: "Remote Access" },
  { pattern: /splashtop\.com/i, app: "Splashtop", category: "Remote Access" },
  { pattern: /ngrok\.com|ngrok\.io/i, app: "Ngrok (Tunnels)", category: "Remote Access" },

  // === MALWARE, C2 & HIGH-RISK TRAFFIC (Basic Signatures) ===
  { pattern: /pastebin\.com/i, app: "Pastebin (Often Malware payloads)", category: "Suspicious/Dev" },
  { pattern: /discordapp\.com\/attachments|cdn\.discordapp\.com/i, app: "Discord CDN (Malware/Payloads)", category: "Suspicious/Messaging" },
  { pattern: /ngrok\.io/i, app: "Ngrok Tunnels (Often Phishing/C2)", category: "Suspicious/Tunnels" },
  { pattern: /duckdns\.org/i, app: "DuckDNS (Dynamic DNS/C2)", category: "Suspicious/DynDNS" },
  { pattern: /no-ip\.com|hopto\.org|zapto\.org|sytes\.net/i, app: "No-IP (Dynamic DNS/C2)", category: "Suspicious/DynDNS" },
  { pattern: /coinhive\.com|minergate\.com|nanopool\.org|ethermine\.org/i, app: "Crypto Miners (Web/Pools)", category: "Crypto Mining" },

  // === AD TECH & USER PROFILING (Deeper Level) ===
  { pattern: /crto\.com|criteo\.com/i, app: "Criteo Retargeting", category: "Ad-Tech & Profiling" },
  { pattern: /doubleclick\.net/i, app: "DoubleClick (Google Ads)", category: "Ad-Tech & Profiling" },
  { pattern: /scorecardresearch\.com/i, app: "ScorecardResearch (Tracker)", category: "Ad-Tech & Profiling" },
  { pattern: /quantserve\.com|quantcast\.com/i, app: "Quantcast (Tracker)", category: "Ad-Tech & Profiling" },
  { pattern: /outbrainimg\.com|outbrain\.com/i, app: "Outbrain (Native Ads)", category: "Ad-Tech & Profiling" },
  { pattern: /taboola\.com|trc\.taboola\.com/i, app: "Taboola (Native Ads)", category: "Ad-Tech & Profiling" },
  { pattern: /adsafeprotected\.com/i, app: "Integral Ad Science (IAS)", category: "Ad-Tech & Profiling" },
  { pattern: /moatads\.com/i, app: "Moat (Ad Verification)", category: "Ad-Tech & Profiling" },
  { pattern: /split\.io|rtcplus\.com/i, app: "Analytics & Logging (Split.io / RTCPlus)", category: "Ad-Tech & Profiling" },

  // === SMARTPHONE OS TELEMETRY ===
  { pattern: /icloud\.com|apple-cloudkit\.com|gsa\.apple\.com|ls\.apple\.com|gs-loc\.apple\.com/i, app: "Apple iOS Telemetry/Services", category: "OS Telemetry" },
  { pattern: /android\.clients\.google\.com|play\.googleapis\.com|app-measurement\.com/i, app: "Android Telemetry/Services", category: "OS Telemetry" },
  { pattern: /account\.xiaomi\.com|tracking\.miui\.com|data\.mistat\.xiaomi\.com/i, app: "Xiaomi MIUI Telemetry", category: "OS Telemetry" },
  { pattern: /oppo\.com|heytap\.com|coloros\.com/i, app: "Oppo/ColorOS Telemetry", category: "OS Telemetry" },
  { pattern: /vivo\.com|vivoglobal\.com/i, app: "Vivo / FuntouchOS Telemetry", category: "OS Telemetry" },
  { pattern: /samsungdm\.com|secb2b\.com|samsungosp\.com/i, app: "Samsung Knox / OneUI Telemetry", category: "OS Telemetry" },

  // === TELEPHONY & CELLULAR NETWORK ===
  { pattern: /stun.*|turn.*|coturn\..*/i, app: "STUN/TURN Service (WebRTC/VoIP)", category: "Telephony/Network" },
  { pattern: /t-mobile\.com/i, app: "T-Mobile Services", category: "Telephony/Network" },
  { pattern: /3gppnetwork\.org/i, app: "Wi-Fi Calling / VoLTE", category: "Telephony/Network" },
  { pattern: /sinch\.com/i, app: "Sinch Communications", category: "Telephony/Network" },

  // === DEVELOPER TOOLS ===
  { pattern: /speedtest\.net|speedtest.*\.id|speed.*\.id|ookla\..*|speedtest\..*/i, app: "Ookla Speedtest & Measurement", category: "IT & Developer Tools" },
  { pattern: /ipify\.org|myip\.com|icanhazip\.com|ip-api\.com|ipecho\.net|ifconfig\.me|ipinfo\.io/i, app: "IP Check Services", category: "IT & Developer Tools" },
  { pattern: /widgetable\.net/i, app: "Widgetable App Services", category: "IT & Developer Tools" },
  { pattern: /example\.com/i, app: "Example / Test Domain", category: "IT & Developer Tools" }
];

// ASN → Company friendly name mapping
export const asnMapping = {
  // === CLOUD & INFRASTRUCTURE (GLOBAL) ===
  15169: { company: "Google", type: "Cloud/Search" },
  396982: { company: "Google", type: "Cloud/CDN" },
  16509: { company: "Amazon AWS", type: "Cloud" },
  14618: { company: "Amazon AWS", type: "Cloud" },
  8075: { company: "Microsoft", type: "Cloud/Azure" },
  8068: { company: "Microsoft", type: "Cloud/Azure" },
  31898: { company: "Oracle", type: "Cloud" },
  14061: { company: "DigitalOcean", type: "Cloud" },
  15830: { company: "Linode", type: "Cloud" },
  20473: { company: "Vultr", type: "Cloud" },
  24940: { company: "Hetzner", type: "Hosting" },
  16276: { company: "OVH", type: "Cloud" },
  26347: { company: "DreamHost", type: "Hosting" },
  36351: { company: "SoftLayer (IBM)", type: "Cloud" },
  20013: { company: "CyrusOne", type: "Data Center" },

  // === CONTENT DELIVERY NETWORKS (CDN) & SECURITY ===
  13335: { company: "Cloudflare", type: "CDN/Security" },
  20940: { company: "Akamai", type: "CDN" },
  16625: { company: "Akamai", type: "CDN" },
  54113: { company: "Fastly", type: "CDN" },
  22822: { company: "Limelight Networks", type: "CDN" },
  34164: { company: "Edgio", type: "CDN" },
  19318: { company: "BunnyCDN", type: "CDN" },
  15133: { company: "EdgeCast (Verizon)", type: "CDN" },

  // === TECH GIANTS & SOCIAL MEDIA ===
  32934: { company: "Meta (Facebook)", type: "Social Media" },
  63293: { company: "Meta (Facebook)", type: "Social Media" },
  714: { company: "Apple", type: "Tech" },
  6185: { company: "Apple", type: "Tech" },
  13414: { company: "Twitter/X", type: "Social Media" },
  138699: { company: "ByteDance (TikTok)", type: "Social Media" },
  14413: { company: "LinkedIn", type: "Social Media" },
  12920: { company: "Pinterest", type: "Social Media" },
  14594: { company: "Snapchat", type: "Social Media" },
  12076: { company: "Reddit", type: "Social Media" },

  // === STREAMING & ENTERTAINMENT ===
  2906: { company: "Netflix", type: "Streaming" },
  40027: { company: "Netflix", type: "Streaming" },
  46489: { company: "Twitch", type: "Streaming" },
  40032: { company: "Disney", type: "Streaming" },
  19527: { company: "Spotify", type: "Streaming" },
  26514: { company: "Deezer", type: "Streaming" },

  // === GAMING ===
  32590: { company: "Valve (Steam)", type: "Gaming" },
  25369: { company: "Bandai Namco", type: "Gaming" },
  53123: { company: "Riot Games", type: "Gaming" },
  57169: { company: "Activision Blizzard", type: "Gaming" },
  21342: { company: "Electronic Arts", type: "Gaming" },
  12849: { company: "Sony Interactive (PlayStation)", type: "Gaming" },
  23311: { company: "Nintendo", type: "Gaming" },
  19679: { company: "Roblox", type: "Gaming" },
  62651: { company: "Epic Games", type: "Gaming" },
  22697: { company: "Ubisoft", type: "Gaming" },

  // === CHINESE TECH GIANTS ===
  45102: { company: "Alibaba", type: "Cloud" },
  37963: { company: "Alibaba", type: "Cloud" },
  132203: { company: "Tencent", type: "Cloud" },
  51430: { company: "Tencent", type: "Cloud" },
  24429: { company: "Baidu", type: "Search/Cloud" },

  // === MESSAGING & COMM ===
  49544: { company: "Discord", type: "Messaging" },
  62041: { company: "Telegram", type: "Messaging" },
  59930: { company: "Telegram", type: "Messaging" },
  22561: { company: "Zoom", type: "Video Conf" },
  14065: { company: "WhatsApp", type: "Messaging" },

  // === INDONESIAN ISPs & TELCOS (EXPANDED) ===
  17974: { company: "Telkom Indonesia (IndiHome)", type: "ISP" },
  7713: { company: "Telkomsel", type: "ISP" },
  24203: { company: "XL Axiata", type: "ISP" },
  9341: { company: "Indosat Ooredoo", type: "ISP" },
  10752: { company: "Indosat Ooredoo", type: "ISP" },
  135111: { company: "Indosat Ooredoo (IOH)", type: "ISP" },
  45731: { company: "Smartfren", type: "ISP" },
  38320: { company: "MyRepublic Indonesia", type: "ISP" },
  55699: { company: "Biznet Networks", type: "ISP" },
  23700: { company: "Link Net (First Media)", type: "ISP" },
  23947: { company: "MNC Play / Moratelindo", type: "ISP" },
  134314: { company: "CBN (Cyberindo Aditama)", type: "ISP" },
  131158: { company: "IndiHome (Telkom)", type: "ISP" },
  58774: { company: "Oxygen.id (Powertel)", type: "ISP" },
  55664: { company: "GIG Indosat", type: "ISP" },
  135990: { company: "NusaNet", type: "ISP" },
  136052: { company: "Bali Fiber", type: "ISP" },
  17451: { company: "Biznet (Global Node)", type: "ISP" },
  45727: { company: "First Media", type: "ISP" },

  // === GLOBAL TIER 1 CARRIERS & ISPs ===
  2914: { company: "NTT Communications", type: "Carrier" },
  3356: { company: "Lumen (Level 3)", type: "Carrier" },
  174: { company: "Cogent Communications", type: "Carrier" },
  7018: { company: "AT&T", type: "Carrier/ISP" },
  7922: { company: "Comcast", type: "ISP" },
  1239: { company: "Sprint (T-Mobile)", type: "Carrier" },
  6453: { company: "Tata Communications", type: "Carrier" },
  6762: { company: "Telecom Italia (Seabone)", type: "Carrier" },
  1299: { company: "Arelion (Telia)", type: "Carrier" },
  3257: { company: "GTT Communications", type: "Carrier" },
  4637: { company: "Telstra", type: "Carrier" },
  2516: { company: "KDDI", type: "ISP" },
  4134: { company: "China Telecom", type: "ISP" },
  4837: { company: "China Unicom", type: "ISP" },
  9808: { company: "China Mobile", type: "ISP" },
  17676: { company: "Softbank", type: "ISP" },

  // === VPN & PRIVACY (POPULAR NODES) ===
  136787: { company: "Mullvad VPN", type: "VPN" },
  60241: { company: "NordVPN", type: "VPN" },
  209242: { company: "Surfshark", type: "VPN" },
  9009: { company: "M247 (Often used by VPNs)", type: "Infrastructure" },
  212238: { company: "Datacamp (VPN Provider)", type: "Infrastructure" },

  // === FINANCIAL & PAYMENTS ===
  24478: { company: "Visa", type: "Finance" },
  52832: { company: "Mastercard", type: "Finance" },
  132892: { company: "PayPal", type: "Finance" },
  17032: { company: "American Express", type: "Finance" },
  4761: { company: "SWIFT", type: "Finance" },

  // === GOV & ACADEMIC ===
  14907: { company: "Wikimedia", type: "Non-Profit" },
  786: { company: "Jisc (UK Education)", type: "Academic" },
  2107: { company: "NASA", type: "Government" },
  11537: { company: "Internet2", type: "Academic" },

  // === MISC / INFRASTRUCTURE ===
  396574: { company: "Verisign", type: "DNS/Root" },
  42: { company: "PCH (Anycast DNS)", type: "DNS" },
  112: { company: "Root Name Servers", type: "DNS" },

  // === ADDITIONAL INDONESIAN ISPs ===
  132050: { company: "MNC Play", type: "ISP" },
  132034: { company: "Balifiber", type: "ISP" },
  136128: { company: "Transvision", type: "ISP" },
  9280: { company: "Lintasarta", type: "ISP" },
  131102: { company: "Iforte", type: "ISP" },
  131559: { company: "Moratelindo", type: "ISP" },
  132801: { company: "Hypernet", type: "ISP" },
  55688: { company: "Maxindo", type: "ISP" },
  4598: { company: "Berca", type: "ISP" },
  131744: { company: "Lintas Jaringan Nusantara", type: "ISP" },
  136125: { company: "D-Net", type: "ISP" },
  132205: { company: "Indonet", type: "ISP" },

  // === ADDITIONAL CLOUD & HOSTING ===
  141995: { company: "Niagahoster", type: "Hosting" },
  131758: { company: "IDCloudHost", type: "Hosting" },
  55990: { company: "Huawei Cloud", type: "Cloud" },
  136907: { company: "Huawei Cloud", type: "Cloud" },

  // === ADDITIONAL CYBERSECURITY & DNS ===
  30036: { company: "Mediacom", type: "ISP" },
  29788: { company: "Veepee", type: "Hosting" },

  // === MORE GLOBAL CARRIERS ===
  3320: { company: "Deutsche Telekom", type: "Carrier" },
  6830: { company: "Liberty Global", type: "Carrier" },
  5511: { company: "Orange S.A.", type: "Carrier" },
  3215: { company: "Orange S.A.", type: "Carrier" },
  1273: { company: "Vodafone", type: "Carrier" },
  2856: { company: "BT (British Telecom)", type: "Carrier" },
  13237: { company: "Euroweb", type: "Carrier" },

  // === HOSTING & CLOUD (MORE GLOBAL & REGIONAL) ===
  46606: { company: "Google", type: "Cloud/Edge" },
  22207: { company: "Google", type: "Cloud/Search" },
  16509: { company: "Amazon AWS", type: "Cloud" },
  396982: { company: "Amazon AWS", type: "Cloud/Edge" },
  5089: { company: "Virgin Media", type: "ISP" },
  5607: { company: "Sky Broadband", type: "ISP" },
  209: { company: "CenturyLink (Lumen)", type: "Carrier" },
  3856: { company: "Packet Clearing House", type: "DNS/Infra" },
  42: { company: "Packet Clearing House", type: "DNS/Infra" },
  53667: { company: "FranTech Solutions", type: "Hosting" },
  62282: { company: "Hostinger", type: "Hosting" },
  47583: { company: "Hostinger", type: "Hosting" },
  63949: { company: "Linode", type: "Cloud" },
  63023: { company: "G-Core Labs", type: "CDN/Hosting" },
  3462: { company: "Hinet (Chunghwa Telecom)", type: "ISP" },
  3786: { company: "LG Dacom", type: "ISP" },
  4766: { company: "Korea Telecom", type: "ISP" },
  9318: { company: "SK Broadband", type: "ISP" },
  10036: { company: "StarHub", type: "ISP" },
  4657: { company: "Singtel", type: "ISP" },
  45474: { company: "ViewQwest", type: "ISP" },

  // === GOVERNMENT & EDUCATIONAL TARGETS ===
  2107: { company: "NASA", type: "Government" },
  11537: { company: "Internet2", type: "Academic" },
  786: { company: "Jisc (UK Education)", type: "Academic" },
  680: { company: "DFN (German Education)", type: "Academic" },
  137: { company: "GARR (Italian Education)", type: "Academic" },

  // === ADDITIONAL ASIAN PROVIDERS ===
  17552: { company: "True Internet (Thailand)", type: "ISP" },
  7470: { company: "True Internet (Thailand)", type: "ISP" },
  45271: { company: "AIS (Thailand)", type: "ISP" },
  131090: { company: "Tencent Cloud (Jakarta)", type: "Cloud" },
  132061: { company: "Aliyun (Alibaba Cloud Jakarta)", type: "Cloud" },
  38266: { company: "Biznet (Bali Node)", type: "ISP" },
  132174: { company: "MNC Play (Media Nusantara Citra)", type: "ISP" },

  // === IoT, SMART TV & ELECTRONICS ===
  31110: { company: "Samsung Electronics", type: "Electronics/IoT" },
  19692: { company: "LG Electronics", type: "Electronics/IoT" },
  5615: { company: "Xiaomi", type: "Electronics/IoT" },
  140801: { company: "Sony", type: "Electronics/IoT" },
  58536: { company: "Tuya Smart", type: "IoT Cloud" },
  141152: { company: "Hikvision", type: "IoT/CCTV" },
  134015: { company: "Dahua Technology", type: "IoT/CCTV" },

  // === ADDITIONAL CLOUD PLATFORMS ===
  396998: { company: "Snowflake", type: "Cloud/Data" },
  394161: { company: "Datadog", type: "Cloud/Analytics" },
  140130: { company: "Twillio", type: "Cloud/Comms" },
  396986: { company: "FastButton (Fastly)", type: "CDN" },
  9002: { company: "RETN", type: "Carrier" },
  3491: { company: "PCCW Global", type: "Carrier" },
  58453: { company: "Telin (Telkom Indonesia Int)", type: "Carrier" },

  // === MASSIVE INFRASTRUCTURE & BACKBONE ===
  174: { company: "Cogent Communications", type: "Tier1 Carrier" },
  3356: { company: "CenturyLink (Level 3)", type: "Tier1 Carrier" },
  6453: { company: "TATA Communications", type: "Tier1 Carrier" },
  6762: { company: "Seabone (Telecom Italia)", type: "Tier1 Carrier" },
  2914: { company: "NTT America", type: "Tier1 Carrier" },
  3257: { company: "GTT Communications", type: "Tier1 Carrier" },
  1299: { company: "Arelion (Telia)", type: "Tier1 Carrier" },
  7018: { company: "AT&T Services", type: "Tier1 Carrier" },
  6830: { company: "Liberty Global", type: "Tier1 Carrier" },
  5511: { company: "Orange", type: "Tier1 Carrier" },
  4637: { company: "Telstra", type: "Tier1 Carrier" },
  6461: { company: "Zayo Bandwidth", type: "Tier1 Carrier" },

  // === MAJOR CLOUD REGIONS & SPECIFICS ===
  // Microsoft/Azure variations
  8075: { company: "Microsoft (Corp/Cloud)", type: "Cloud" },
  8068: { company: "Microsoft (Other)", type: "Cloud" },
  8069: { company: "Microsoft (Other)", type: "Cloud" },
  23468: { company: "Microsoft (Skype)", type: "Cloud / Comms" },
  // AWS variations
  16509: { company: "Amazon AWS (Core)", type: "Cloud" },
  14618: { company: "Amazon AWS (Regional)", type: "Cloud" },
  16591: { company: "Amazon AWS (Gov)", type: "Cloud" },
  8987: { company: "Amazon AWS (Edge)", type: "Cloud / Edge" },
  // Google variations
  15169: { company: "Google (Core)", type: "Cloud" },
  36492: { company: "Google (Cloud)", type: "Cloud" },
  31500: { company: "Google (Corporate)", type: "Cloud" },
  43515: { company: "Google (Corporate)", type: "Cloud" },
  396982: { company: "Google (Cloud Platform)", type: "Cloud" },

  // === GAMING INFRASTRUCTURE ===
  57169: { company: "Activision Blizzard", type: "Gaming" },
  57579: { company: "Blizzard Entertainment", type: "Gaming" },
  32590: { company: "Valve Corporation (Steam)", type: "Gaming" },
  55095: { company: "Valve Corporation (Steam)", type: "Gaming" },
  21342: { company: "Electronic Arts (EA)", type: "Gaming" },
  23311: { company: "Nintendo", type: "Gaming" },
  12849: { company: "Sony Interactive (PlayStation)", type: "Gaming" },
  25369: { company: "Bandai Namco", type: "Gaming" },
  53123: { company: "Riot Games", type: "Gaming" },
  62651: { company: "Epic Games", type: "Gaming" },
  19679: { company: "Roblox", type: "Gaming" },

  // === SECURITY & PROXY ASNs ===
  // Often used to map anonymous traffic or enterprise security proxies
  13335: { company: "Cloudflare", type: "CDN / Security" },
  394536: { company: "Cloudflare Warp", type: "VPN / Proxy" },
  398086: { company: "Zscaler (Proxy)", type: "Enterprise Security" },
  32029: { company: "Zscaler (Proxy)", type: "Enterprise Security" },
  22616: { company: "Forcepoint", type: "Enterprise Security" },
  25700: { company: "Palo Alto Networks", type: "Enterprise Security" },
  14080: { company: "Palo Alto Networks", type: "Enterprise Security" },
  12845: { company: "Fortinet", type: "Enterprise Security" },
  26735: { company: "Cisco Umbrella (OpenDNS)", type: "Enterprise Security" },
  46887: { company: "LightSpeed Web Filter", type: "Enterprise Security" },

  // === ASIAN REGIONAL ISPS & CLOUD ===
  // Japan
  4713: { company: "NTT Communications (Japan)", type: "ISP" },
  2516: { company: "KDDI Corporation (Japan)", type: "ISP" },
  17676: { company: "SoftBank (Japan)", type: "ISP" },
  // Korea
  4766: { company: "Korea Telecom", type: "ISP" },
  9318: { company: "SK Broadband", type: "ISP" },
  3786: { company: "LG Dacom", type: "ISP" },
  // Taiwan
  3462: { company: "Chunghwa Telecom (HiNet)", type: "ISP" },
  // China
  4134: { company: "China Telecom", type: "ISP" },
  4809: { company: "China Telecom (CN2)", type: "ISP" },
  4837: { company: "China Unicom", type: "ISP" },
  9808: { company: "China Mobile", type: "ISP" },
  132203: { company: "Tencent (Mainland)", type: "Cloud" },
  132525: { company: "Tencent (International)", type: "Cloud" },
  37963: { company: "Alibaba Cloud / AliCloud", type: "Cloud" },
  45102: { company: "Alibaba Cloud (Intl)", type: "Cloud" },
  // India
  9498: { company: "Airtel / Bharti", type: "ISP" },
  55836: { company: "Reliance Jio", type: "ISP" },
  17488: { company: "Hathway", type: "ISP" },

  // === CRYPTO / WEB3 INFRASTRUCTURE ===
  31898: { company: "Oracle (Often runs Solana/Validators)", type: "Cloud" }, // Oracle is big in Crypto nodes
  210644: { company: "AEZA International (Often Crypto/VPN)", type: "Hosting" },
  199616: { company: "Aoyun (Offshore Hosting)", type: "Hosting" },
  200020: { company: "Changex (Crypto/Offshore)", type: "Hosting" },

  // === EUROPEAN / GLOBAL HOSTING TARGETS ===
  24940: { company: "Hetzner Online (Germany)", type: "Hosting" },
  213230: { company: "Hetzner Online (Germany)", type: "Hosting" },
  16276: { company: "OVH SAS (France)", type: "Hosting" },
  35540: { company: "OVH SAS (France)", type: "Hosting" },
  12876: { company: "Scaleway (France)", type: "Cloud / Hosting" },
  5089: { company: "Virgin Media (UK)", type: "ISP" },
  2856: { company: "BT (UK)", type: "ISP" },
  3215: { company: "Orange S.A. (France)", type: "ISP" },

  // === LATAM ISPS ===
  8151: { company: "Uninet / Telmex (Mexico)", type: "ISP" },
  10429: { company: "Telefonica Brasil", type: "ISP" },
  28573: { company: "Claro (Brasil)", type: "ISP" },

  // === MOBILE CARRIERS (GLOBAL) ===
  21502: { company: "Verizon Wireless", type: "Provider/Mobile" },
  22394: { company: "Cellco (Verizon Wireless)", type: "Provider/Mobile" },
  21928: { company: "T-Mobile USA", type: "Provider/Mobile" },
  20057: { company: "AT&T Mobility", type: "Provider/Mobile" },
  3324: { company: "Telefónica (Spain/Global)", type: "Carrier" },
  3209: { company: "Vodafone GmbH (Germany)", type: "ISP/Mobile" },
  3243: { company: "MEO (Portugal Telecom)", type: "ISP" },
  15557: { company: "Societe Francaise du Radiotelephone (SFR)", type: "ISP/Mobile" },
  5410: { company: "Bouygues Telecom S.A.", type: "ISP/Mobile" },
  12859: { company: "BitGravity", type: "CDN" },

  // === DNS, REVERSE DNS & SECURITY SERVICES ===
  1516: { company: "OpenDNS (Cisco)", type: "DNS" },
  30103: { company: "Quad9 DNS", type: "DNS" },
  204481: { company: "NextDNS", type: "DNS" },
  32133: { company: "Yandex (Security / Cloud)", type: "Cloud/Search" },
  47869: { company: "NetActuate (Anycast/DNS infra)", type: "Infra" },
  19281: { company: "QuadraNet (Hosting, often VPN/Proxy)", type: "Hosting" },
  21859: { company: "Zenlayer (Hosting/Edge)", type: "Hosting/CDN" },
  30083: { company: "GoDaddy", type: "Hosting/DNS" },
  11808: { company: "HostGator", type: "Hosting" },
  394695: { company: "Public Interest Registry (PIR/.org DNS)", type: "DNS/Root" },

  // === MORE INDONESIAN / ASEAN ISPS (DEEP DIVE) ===
  // Regional ISPS
  132845: { company: "CBN (Cyberindo Aditama)", type: "ISP" },
  132174: { company: "MNC Play", type: "ISP" },
  131102: { company: "iForte / Indosat Group", type: "ISP" },
  131559: { company: "Moratelindo / Oxygen.id", type: "ISP" },
  4598: { company: "Berca Hardayaperkasa", type: "Enterprise ISP" },
  132205: { company: "Indonet (IDN)", type: "ISP / Cloud" },
  58453: { company: "Telin (Telkom International)", type: "Carrier/Infra" },

  // Thailand / Malaysia / Sing
  4780: { company: "Telekom Malaysia (TM)", type: "ISP" },
  9930: { company: "TIME dotCom (Malaysia)", type: "ISP" },
  10036: { company: "StarHub (Singapore)", type: "ISP" },
  45474: { company: "ViewQwest (Singapore)", type: "ISP" },
  24203: { company: "XL Axiata (Mobile/Home)", type: "ISP/Mobile" },
  7713: { company: "Telkomsel (Mobile/Orbits)", type: "ISP/Mobile" },

  // === CLOUD / BOT PROVIDERS / HEADLESS BROWSER TARGETS ===
  // Useful for detecting automated traffic/crawlers
  16509: { company: "Amazon Web Services (AWS)", type: "Cloud Server/Bot" },
  14618: { company: "Amazon Web Services (AWS)", type: "Cloud Server/Bot" },
  8075: { company: "Microsoft Corporation", type: "Cloud Server/Bot" },
  15169: { company: "Google LLC", type: "Cloud Server/Bot" },
  14061: { company: "DigitalOcean, LLC", type: "Cloud Server/Bot" },
  20473: { company: "The Constant Company (Vultr)", type: "Cloud Server/Bot" },
  24940: { company: "Hetzner Online GmbH", type: "Cloud Server/Bot" },
  63949: { company: "Linode, LLC", type: "Cloud Server/Bot" },
  396982: { company: "Google Cloud", type: "Cloud Server/Bot" },

  // === DEEPER INFRASTRUCTURE, PROXY, & EDGE ===
  40021: { company: "Twilio SendGrid (Mail Infra)", type: "Infrastructure" },
  34836: { company: "Atlassian", type: "Enterprise Cloud" },
  45090: { company: "Tencent Building (Shenzhen)", type: "Cloud" },
  55990: { company: "Huawei Cloud (Hong Kong/APAC)", type: "Cloud" },
  136907: { company: "Huawei Cloud (Jakarta/Singapore)", type: "Cloud" },
  45250: { company: "Palo Alto Networks (Prisma Access)", type: "Security Proxy" },
  14061: { company: "DigitalOcean (NYC)", type: "Cloud Server/VPN" },
  62567: { company: "DigitalOcean (Frankfurt)", type: "Cloud Server/VPN" },
  14086: { company: "DigitalOcean (San Francisco)", type: "Cloud Server/VPN" },
  9009: { company: "M247 Europe (VPN Hotspot)", type: "Infra/VPN" },
  60068: { company: "Datacamp (VPN Hotspot)", type: "Infra/VPN" },
  212238: { company: "Datacamp (VPN Hotspot)", type: "Infra/VPN" },
  9002: { company: "RETN (Russian/Euro Backbone)", type: "Carrier" },
  43289: { company: "Trabia (Moldova, Offshore/Bulletproof)", type: "Offshore/Bot" },
  200020: { company: "Changex (BVI/Offshore)", type: "Offshore/Bot" },
  206264: { company: "Amarutu Technology (IP Transit/Offshore)", type: "Offshore" },

  // === REGIONAL TELCOS (LATIN AMERICA & MIDDLE EAST) ===
  8151: { company: "UniNet (Telmex Mexico)", type: "ISP" },
  28573: { company: "Claro S.A. (Brazil)", type: "ISP" },
  27699: { company: "Telecom Argentina", type: "ISP" },
  20940: { company: "Akamai Technologies (Content Cache LATAM)", type: "CDN" },
  42020: { company: "Ooredoo (Qatar)", type: "ISP" },
  29975: { company: "Vodacom (South Africa)", type: "ISP" },
  3741: { company: "Internet Solutions (Dimension Data ZA)", type: "ISP" },
  // MEA Backbone
  8966: { company: "Emirates Telecommunications (Etisalat)", type: "ISP" },
  39386: { company: "Saudi Telecom Company (STC)", type: "ISP" },

  // === STREAMING, GAME SERVERS & OTT ASNs ===
  22822: { company: "Limelight Networks (CDN/Video)", type: "CDN" },
  12222: { company: "G-Core Labs (Game Servers/CDN)", type: "CDN / Gaming" },
  5580: { company: "AOL Transit Data Network", type: "Carrier" },
  36040: { company: "YouTube (Google Cache)", type: "Streaming CDN" }, // Regional Google Caches
  43515: { company: "YouTube (Google Cache)", type: "Streaming CDN" },
  38703: { company: "YouTube (Google Cache)", type: "Streaming CDN" },

  // === ANONYMITY, TOR & VPN BACKBONE ===
  // ASNs known for high concentration of exit nodes, seedboxes, and proxies
  51167: { company: "Contabo GmbH", type: "Hosting / Seedbox" },
  141995: { company: "Contabo GmbH", type: "Hosting / Seedbox" },
  202425: { company: "IP Volume (Often Scrapers/Proxies)", type: "Proxy / Infra" },
  20473: { company: "Choopa / Vultr", type: "Hosting / Proxy" },
  16276: { company: "OVH (Roubaix)", type: "Hosting / Proxy" },
  46844: { company: "Surfshark / ProtonVPN Nodes", type: "VPN Exit" },
  201011: { company: "Mullvad / Wireguard Nodes", type: "VPN Exit" },
  60068: { company: "Cdn77 / Datacamp (Proxy)", type: "CDN / VPN" },
  32588: { company: "Netrouting (Often Tor/Proxy)", type: "Hosting / Tor" },

  // === MORE GLOBAL ENTERPRISE & TECH ===
  17056: { company: "Salesforce.com", type: "Enterprise SaaS" },
  42910: { company: "Zendesk", type: "Enterprise SaaS" },
  32407: { company: "ServiceNow", type: "Enterprise SaaS" },
  394380: { company: "Atlassian", type: "Enterprise SaaS" },
  19262: { company: "Verizon Business", type: "Enterprise" },
  25700: { company: "Palo Alto Networks", type: "Enterprise Security" },

  // === DOMESTIC INDONESIA (TIER 2/3 ISPs & DATACENTERS) ===
  56118: { company: "Cyber Network Indonesia", type: "Datacenter" },
  131102: { company: "iForte Global / Indosat Group", type: "ISP Backbone" },
  55664: { company: "MNC Play (Data Center)", type: "Datacenter" },
  132845: { company: "CloudKilat / Infinys System", type: "Cloud Local" },
  4598: { company: "Berca Hardayaperkasa", type: "Enterprise ISP" },
  132205: { company: "Indonet (IDN)", type: "Enterprise ISP" },
  132801: { company: "Hypernet", type: "Enterprise ISP" },
  136128: { company: "Transvision / CT Corp", type: "ISP" },
  131744: { company: "Nusantara (Lintas Jaringan)", type: "ISP" },
  // Local Universities / Research
  1795: { company: "ITB (Institut Teknologi Bandung)", type: "Academic" },
  4594: { company: "UI (Universitas Indonesia)", type: "Academic" },
  4595: { company: "UGM (Universitas Gadjah Mada)", type: "Academic" },
  1797: { company: "IPB (Institut Pertanian Bogor)", type: "Academic" },

  // === BLOCKCHAIN & CRYPTO TARGET ASNS ===
  // Organizations known to host Ethereum/Bitcoin nodes, RPC servers, validators
  // (In reality, AWS/Hetzner but sometimes specific ASNs are purely crypto)
  133199: { company: "GCP (Asia-Southeast - Crypto heavy)", type: "Cloud/Crypto" },
  62240: { company: "Clouvider (DDoS Protection / Crypto)", type: "Security / Infra" },
  201206: { company: "Droplet (Often Crypto)", type: "Hosting" },
  396356: { company: "DDoS-Guard (Russia, Often Crypto/Darknet)", type: "Security/Offshore" },

  // === ADULT / TUBE NETWORKS ===
  // MindGeek and other massive adult content CDNs
  35994: { company: "MindGeek (Pornhub/Xvideos/Brazzers CDN)", type: "Adult CDN" },
  29789: { company: "MindGeek Networks", type: "Adult CDN" },
  15133: { company: "EdgeCast (Often used for adult content)", type: "CDN" }, // Warning: EdgeCast is generic but handles massive adult traffic
  38193: { company: "Tubecorporate (Xvideos CDN)", type: "Adult CDN" },

  // === ADDITIONAL INDO ISPs ===
  45727: { company: "First Media (Jakarta)", type: "ISP" },
  17451: { company: "Biznet (Core Routing)", type: "ISP" },
  55699: { company: "Biznet (Distributions)", type: "ISP" },
  135990: { company: "NusaNet (Medan/Sumatra)", type: "ISP" },
  136052: { company: "Bali Fiber", type: "ISP" },
  38320: { company: "MyRepublic Indonesia (Sinar Mas)", type: "ISP" },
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
