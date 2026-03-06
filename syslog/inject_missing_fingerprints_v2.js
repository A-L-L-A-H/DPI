import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let lines = fs.readFileSync(path, 'utf8').split('\n');

const applyUpdate = (searchStr, replacementStr) => {
    let found = false;
    for (let i = 0; i < lines.length; i++) {
        if (lines[i].includes(searchStr)) {
            lines[i] = replacementStr;
            found = true;
            console.log(`Updated line ${i + 1}`);
        }
    }
    if (!found) console.log(`Not found: ${searchStr}`);
};

applyUpdate('pattern: /epicgames\\.com|epicgames\\.dev|unrealengine\\.com/i', '  { pattern: /epicgames\\.com|epicgames\\.dev|unrealengine\\.com|epicdn\\.net/i, app: "Epic Games", category: "Gaming" },');
applyUpdate('pattern: /tiktok\\.com|tiktokv\\.com|tiktokcdn\\.com|musical\\.ly|tiktokcdn-eu\\.com|tiktokcdn-us\\.com|tiktokpangle\\.us|i18n-pglstatp\\.com|ibyteimg\\.com|isnssdk\\.com|byteglb\\.com|byteoversea\\.net|ibytedtos\\.com|tiktokrow-cdn\\.com|ttlivecdn\\.com|byteeffecttos-g\\.com|ttwstatic\\.com|ovscdns\\.net|sgsnssdk\\.com/i', '  { pattern: /tiktok\\.com|tiktokv\\.com|tiktokcdn\\.com|musical\\.ly|tiktokcdn-eu\\.com|tiktokcdn-us\\.com|tiktokpangle\\.us|i18n-pglstatp\\.com|ibyteimg\\.com|isnssdk\\.com|byteglb\\.com|byteoversea\\.net|ibytedtos\\.com|tiktokrow-cdn\\.com|ttlivecdn\\.com|byteeffecttos-g\\.com|ttwstatic\\.com|ovscdns\\.net|sgsnssdk\\.com|tiktokglobalshop\\.com/i, app: "TikTok", category: "Video Streaming" },');
applyUpdate('pattern: /blizzard\\.com|battle\\.net|blzstatic\\.cn/i', '  { pattern: /blizzard\\.com|battle\\.net|blzstatic\\.cn|king\\.com/i, app: "Blizzard / King", category: "Gaming" },');

fs.writeFileSync(path, lines.join('\n'));
