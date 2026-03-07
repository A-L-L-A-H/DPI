import fs from 'fs';
import { domainFingerprints } from './fingerprints.js';

const otherPath = './other.json';
const extraPath = './extra.json'; // Extra manual classifications

const otherData = JSON.parse(fs.readFileSync(otherPath, 'utf8'));
let extraData = [];
if (fs.existsSync(extraPath)) {
    try {
        extraData = JSON.parse(fs.readFileSync(extraPath, 'utf8'));
    } catch (e) {
        console.error("Failed to parse extra.json:", e.message);
    }
}

const updatedData = otherData.map(item => {
    // 1. Check extra manual classifications first
    const extraMatch = extraData.find(e => e.domain === item.domain || item.domain.endsWith(`.${e.domain}`));
    if (extraMatch) {
        return { ...item, app: extraMatch.category };
    }

    // 2. Check general fingerprints
    const found = domainFingerprints.find(fp => fp.pattern.test(item.domain));
    if (found) {
        return {
            ...item,
            app: found.app
        };
    }
    return item;
});

const filteredData = updatedData
    .filter(item => !item.app)
    .map(item => ({ domain: item.domain, count: item.count }));

fs.writeFileSync(otherPath, JSON.stringify(filteredData, null, 4));
console.log(`Removed ${updatedData.length - filteredData.length} mapped domains from other.json`);
console.log(`Remaining unmapped: ${filteredData.length}`);
if (filteredData.length > 0) {
    console.log('Sample unmapped:', filteredData.slice(0, 5).map(i => i.domain));
}
