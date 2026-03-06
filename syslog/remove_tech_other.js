const fs = require('fs');
const filePath = 'fingerprints.js';

let content = fs.readFileSync(filePath, 'utf8');

// Replace "Tech/Other" with "Tech"
const newContent = content.replace(/"Tech\/Other"/g, '"Tech"');

if (content !== newContent) {
    fs.writeFileSync(filePath, newContent, 'utf8');
    console.log('Successfully replaced "Tech/Other" with "Tech".');
} else {
    console.log('No instances of "Tech/Other" found or no changes needed.');
}
