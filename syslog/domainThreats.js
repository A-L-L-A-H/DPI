import https from "https";

const FEEDS = {
  malware_domain: "https://urlhaus.abuse.ch/downloads/text/",
  phishing_domain: "https://phishing.army/download/phishing_army_blocklist.txt"
};

let store = {}; // category -> Set(domains)

function fetchText(url) {
  return new Promise((resolve, reject) => {
    https.get(url, res => {
      let data = "";
      res.on("data", d => data += d);
      res.on("end", () => resolve(data));
    }).on("error", reject);
  });
}

export async function loadDomainThreats() {
  const newstore = {};

  for (const [category, url] of Object.entries(FEEDS)) {
    try {
      const raw = await fetchText(url);
      newstore[category] = new Set(
        raw.split(/\r?\n/)
          .filter(l => l && !l.startsWith("#"))
          .map(d => d.trim().toLowerCase())
      );
      console.log(`[domain] loaded ${category}: ${newstore[category].size}`);
    } catch (e) {
      console.error(`[domain] failed to load ${category} from ${url}:`, e.message);
      newstore[category] = new Set();
    }
  }

  store = newstore;
  return store;
}

export function checkDomain(domain) {
  if (!domain) return [];
  domain = domain.toLowerCase();
  const hits = [];
  for (const [category, list] of Object.entries(store)) {
    if (list.has(domain)) hits.push(category);
  }
  return hits;
}

export function getDomainSummary() {
  const res = {};
  for (const [cat, list] of Object.entries(store)) {
    res[cat] = { domains: list.size };
  }
  return res;
}
