const http = require('http');

http.get('http://127.0.0.1:3000/api/v1/stats', (res) => {
    let data = '';
    res.on('data', chunk => { data += chunk; });
    res.on('end', () => {
        try {
            const parsed = JSON.parse(data);
            console.log(JSON.stringify(parsed.status, null, 2));
        } catch (e) {
            console.error(e.message);
        }
    });
});
