import dgram from 'dgram';
import fs from 'fs';

// simple .env parser
function getPort() {
    try {
        const content = fs.readFileSync('./syslog/.env', 'utf-8');
        const match = content.match(/UDP_PORT=(\d+)/);
        if (match) return parseInt(match[1]);
    } catch (e) { }
    return 514;
}

const port = getPort();
const client = dgram.createSocket('udp4');

const msg1 = "query from 192.168.1.10: #99999 v2z.ru. A";
const msg2 = "done query: #99999 v2z.ru. 8.8.8.8";

client.send(msg1, port, '127.0.0.1', (err) => {
    if (err) console.error("Error msg1:", err);
    else console.log(`Sent query log to port ${port}`);

    setTimeout(() => {
        client.send(msg2, port, '127.0.0.1', (err) => {
            if (err) console.error("Error msg2:", err);
            else console.log(`Sent done query log to port ${port} -> DONE.`);
            client.close();
        });
    }, 100);
});
