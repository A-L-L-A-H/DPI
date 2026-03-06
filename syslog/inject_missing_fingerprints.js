import fs from 'fs';

let content = fs.readFileSync('x:/REPO/universe/dpi/syslog/fingerprints.js', 'utf8');

const updates = [
    {
        target: '/tiktok\\.com\\|tiktokv\\.com\\|tiktokcdn\\.com\\|musical\\.ly\\|tiktokcdn-eu\\.com\\|tiktokcdn-us\\.com\\|tiktokpangle\\.us\\|i18n-pglstatp\\.com\\|ibyteimg\\.com\\|isnssdk\\.com\\|byteglb\\.com\\|byteoversea\\.net\\|ibytedtos\\.com\\|tiktokrow-cdn\\.com\\|ttlivecdn\\.com\\|byteeffecttos-g\\.com\\|ttwstatic\\.com\\|ovscdns\\.net\\|sgsnssdk\\.com/i',
        replace: '/tiktok\\.com|tiktokv\\.com|tiktokcdn\\.com|musical\\.ly|tiktokcdn-eu\\.com|tiktokcdn-us\\.com|tiktokpangle\\.us|i18n-pglstatp\\.com|ibyteimg\\.com|isnssdk\\.com|byteglb\\.com|byteoversea\\.net|ibytedtos\\.com|tiktokrow-cdn\\.com|ttlivecdn\\.com|byteeffecttos-g\\.com|ttwstatic\\.com|ovscdns\\.net|sgsnssdk\\.com|tiktokglobalshop\\.com/i'
    },
    {
        target: '/epicgames\\.com\\|epicgames\\.dev\\|unrealengine\\.com/i',
        replace: '/epicgames\\.com|epicgames\\.dev|unrealengine\\.com|epicdn\\.net/i'
    },
    {
        target: '/blizzard\\.com\\|battle\\.net\\|blzstatic\\.cn/i',
        replace: '/blizzard\\.com|battle\\.net|blzstatic\\.cn|king\\.com/i'
    }
];

updates.forEach(upd => {
    content = content.replace(upd.target, upd.replace);
});

// Additional app entries
if (!content.includes('itunes.com')) {
    content = content.replace('/icloud\\.com\\|apple-cloudkit\\.com\\|aaplimg\\.com\\|apple\\.com/i', '/icloud.com|apple-cloudkit.com|aaplimg.com|apple.com|itunes.com|mzstatic.com/i');
}

fs.writeFileSync('x:/REPO/universe/dpi/syslog/fingerprints.js', content);
console.log('Updated fingerprints.js');
