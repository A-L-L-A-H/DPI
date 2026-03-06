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

fs.writeFileSync(otherPath, JSON.stringify(updatedData, null, 4));
console.log(`Updated ${updatedData.filter(i => i.app !== null).length} domains in other.json`);
const remaining = updatedData.filter(i => i.app === null);
console.log(`Remaining unmapped: ${remaining.length} / ${otherData.length}`);
if (remaining.length > 0) {
    console.log('Sample unmapped:', remaining.slice(0, 5).map(i => i.domain));
}
