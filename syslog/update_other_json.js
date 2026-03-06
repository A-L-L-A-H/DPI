import fs from 'fs';
import { domainFingerprints } from './fingerprints.js';

const otherPath = '../other.json';
const otherData = JSON.parse(fs.readFileSync(otherPath, 'utf8'));

const updatedData = otherData.map(item => {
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
