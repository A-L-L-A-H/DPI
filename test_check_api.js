import http from 'http';

http.get('http://127.0.0.1:3000/api/v1/category/Threats/domains', (res) => {
    let data = '';
    res.on('data', chunk => data += chunk);
    res.on('end', () => {
        const json = JSON.parse(data);
        console.log("Threats Domains:");
        console.log(JSON.stringify(json, null, 2));
    });
});

http.get('http://127.0.0.1:3000/api/v1/category/unknown/domains', (res) => {
    let data = '';
    res.on('data', chunk => data += chunk);
    res.on('end', () => {
        const json = JSON.parse(data);
        console.log("\nUnknown Domains:");
        console.log(JSON.stringify(json, null, 2));
    });
});
