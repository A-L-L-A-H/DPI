import fs from 'fs';

const otherAsnPath = '../other-asn.json';
const otherData = JSON.parse(fs.readFileSync(otherAsnPath, 'utf8'));
const unmapped = otherData.unmappedASNs.filter(a => !a.app);

function classify(orgName) {
    const org = orgName.toLowerCase();
    if (/pt |pt\.|cv |cv\.|indonesia|telekomunikasi|nusantara|abadi|lintas/i.test(org)) return 'ISP';
    if (/cloud|hosting|server|data center|datacenter|idc|leaseweb|web|host/i.test(org)) return 'Cloud/Hosting';
    if (/cdn|network|transit|infrastructure/i.test(org)) return 'Network';
    if (/mobile|cellular|telecom|communications|broadband/i.test(org)) return 'Telecommunications';
    if (/university|education|institute|school|research/i.test(org)) return 'Education';
    if (/bank|finance|capital/i.test(org)) return 'Finance';
    if (/security|defense/i.test(org)) return 'Security';
    if (/gaming|games|entertainment/i.test(org)) return 'Gaming';
    return 'Tech/Other';
}

let out = `\n  // === NEW BATCH ASNs (Auto-heuristics) ===\n`;
unmapped.forEach(a => {
    let type = classify(a.org);
    let name = a.org.replace(/"/g, '').replace(/\n/g, ' ').trim();
    if (name.length > 50) name = name.substring(0, 47) + '...';
    out += `  ${a.asn}: { company: "${name}", type: "${type}" },\n`;
});

fs.writeFileSync('new_mappings.js', out, 'utf8');
console.log(`Wrote ${unmapped.length} auto-mapped ASNs to new_mappings.js`);
