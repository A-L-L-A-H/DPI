import fs from 'fs';
import { getAsnInfo } from './fingerprints.js';

const otherAsnPath = '../other-asn.json';
const otherData = JSON.parse(fs.readFileSync(otherAsnPath, 'utf8'));

if (otherData.unmappedASNs) {
    let unmappedCount = 0;
    const updatedASNs = otherData.unmappedASNs.map(item => {
        const found = getAsnInfo(item.asn);
        if (found) {
            return {
                asn: item.asn,
                org: item.org,
                count: item.count,
                app: found.company,
                category: found.type
            };
        }
        unmappedCount++;
        return {
            asn: item.asn,
            org: item.org,
            count: item.count,
            app: item.app || null,
            category: item.category || null
        };
    });

    otherData.unmappedASNs = updatedASNs;
    otherData.totalUnmapped = unmappedCount;

    fs.writeFileSync(otherAsnPath, JSON.stringify(otherData, null, 4));
    console.log(`Updated other-asn.json. Remaining unmapped ASNs: ${unmappedCount}`);
} else {
    console.log("Invalid format. Expected .unmappedASNs array.");
}
