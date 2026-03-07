
import https from 'https';

const urls = {
    ransomware: 'https://blocklistproject.github.io/Lists/ransomware.txt',
    cryptomining: 'https://blocklistproject.github.io/Lists/crypto.txt',
    stalkerware: 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/stalkerware_domains.txt',
    spam: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/spam.mails.txt',
    malware_alt: 'https://blocklistproject.github.io/Lists/malware.txt'
};

async function checkUrl(name, url) {
    return new Promise((resolve) => {
        https.get(url, (res) => {
            console.log(`[${name}] Status: ${res.statusCode}, Content-Type: ${res.headers['content-type']}`);
            if (res.statusCode === 200) {
                let chunk = '';
                res.on('data', (d) => { if (chunk.length < 100) chunk += d; });
                res.on('end', () => {
                    console.log(`[${name}] Preview: ${chunk.substring(0, 100).replace(/\r?\n/g, ' ')}...`);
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
    for (const [name, url] of Object.entries(urls)) {
        await checkUrl(name, url);
    }
}

run();
