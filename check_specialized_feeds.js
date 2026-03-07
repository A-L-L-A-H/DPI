
import https from 'https';

const potentialUrls = {
    ransomware: 'https://blocklistproject.github.io/Lists/ransomware.txt',
    cryptomining: 'https://blocklistproject.github.io/Lists/crypto.txt',
    stalkerware: 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/stalkerware_domains.txt',
    spam: 'https://blocklistproject.github.io/Lists/spam.txt',
    hagezi_spam: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/spam.mails.txt'
};

async function checkUrl(name, url) {
    return new Promise((resolve) => {
        https.get(url, { headers: { 'User-Agent': 'Mozilla/5.0' } }, (res) => {
            console.log(`[${name}] Status: ${res.statusCode}, URL: ${url}`);
            if (res.statusCode === 200) {
                let data = '';
                res.on('data', (d) => { if (data.length < 500) data += d; });
                res.on('end', () => {
                    console.log(`[${name}] Preview: ${data.substring(0, 150).replace(/\r?\n/g, ' ')}...`);
                    resolve(true);
                });
            } else {
                resolve(false);
            }
        }).on('error', (e) => {
            console.log(`[${name}] Error: ${e.message}`);
            resolve(false);
        });
    });
}

async function run() {
    for (const [name, url] of Object.entries(potentialUrls)) {
        await checkUrl(name, url);
    }
}

run();
