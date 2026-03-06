import fs from 'fs';
const data = JSON.parse(fs.readFileSync('../other.json', 'utf8'));
const unmapped = data.filter(d => !d.app).sort((a, b) => b.count - a.count);
console.log(JSON.stringify(unmapped.slice(0, 100), null, 2));
