const http = require('http');

http.get('http://127.0.0.1:3000/api/v1/stats', (res) => {
    let data = '';
    res.on('data', chunk => { data += chunk; });
    res.on('end', () => {
        try {
            const parsed = JSON.parse(data);
            console.log("Stats Keys:", Object.keys(parsed));
            if (parsed.status) {
                console.log("Status Keys:", Object.keys(parsed.status));
                console.log("Sample Memory:", parsed.status.memory);
                console.log("QPS:", parsed.status.qps);
                console.log("Total Queries:", parsed.status.totalQueries);
            }
        } catch (e) {
            console.error(e.message);
        }
    });
}).on('error', err => console.error(err.message));
