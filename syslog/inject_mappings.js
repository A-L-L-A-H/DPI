import fs from 'fs';

const fingerprintsPath = 'fingerprints.js';
const newMappingsPath = 'new_mappings.js';

if (!fs.existsSync(newMappingsPath)) {
    console.error('new_mappings.js does not exist');
    process.exit(1);
}

let fingerprints = fs.readFileSync(fingerprintsPath, 'utf8');
const newMappings = fs.readFileSync(newMappingsPath, 'utf8');

// Find the last mapping entry or the closing brace of asnMapping
// We look for the last entry which looks like "1234: { ... },"
const lines = fingerprints.split('\n');
let insertLine = -1;

for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].includes('export const asnMapping = {')) {
        // Find the closing brace for this export
        for (let j = i; j < lines.length; j++) {
            if (lines[j].trim() === '};') {
                insertLine = j;
                break;
            }
        }
        break;
    }
}

if (insertLine === -1) {
    console.error('Could not find asnMapping object');
    process.exit(1);
}

lines.splice(insertLine, 0, newMappings);
fs.writeFileSync(fingerprintsPath, lines.join('\n'), 'utf8');
console.log('Successfully injected new mappings into fingerprints.js');
