import fs from 'fs';

const path = 'x:/REPO/universe/dpi/syslog/fingerprints.js';
let content = fs.readFileSync(path, 'utf8');

const finalSweepMappings = [
    { pattern: /jtexpress\.com/i, app: "J&T Express", category: "Logistics" },
    { pattern: /maple\.cloud/i, app: "Maple Cloud", category: "Cloud & Productivity" },
    { pattern: /storyly\.io/i, app: "Storyly (Marketing)", category: "Advertising" },
    { pattern: /craigslist\.org/i, app: "Craigslist", category: "Social Media" },
    { pattern: /instabridge\.com/i, app: "Instabridge", category: "Other" },
    { pattern: /wordpress\.org|wp\.com/i, app: "WordPress", category: "Cloud & Productivity" },
    { pattern: /gcloudcs\.com/i, app: "Google Cloud", category: "Cloud & Productivity" },
    { pattern: /gtimg\.cn|gtimg\.com/i, app: "Tencent Assets", category: "CDN & Infra" },
    { pattern: /waplog\.com/i, app: "Waplog Dating", category: "Dating" },
    { pattern: /muslimpro\.com/i, app: "Muslim Pro App", category: "Other" },
    { pattern: /rollic\.gs/i, app: "Rollic Games", category: "Gaming" },
    { pattern: /cmf\.co\.id/i, app: "CMF Fintech", category: "Fintech" },
    { pattern: /img-place\.com/i, app: "Image Hosting", category: "Other" },
    { pattern: /riauce\.com|obittolu\.com|eaizzxhro\.com/i, app: "Generic Ad/Tracker Network", category: "Advertising" }
];

finalSweepMappings.forEach(mapping => {
    if (!content.includes(mapping.app)) {
        const entryStr = `  { pattern: ${mapping.pattern.toString()}, app: "${mapping.app}", category: "${mapping.category}" },\n`;
        content = content.replace('];', entryStr + '];');
    }
});

fs.writeFileSync(path, content);
console.log('Final final sweep complete');
