import dgram from "dgram";
const server = dgram.createSocket("udp4");
server.on("message", (msg, rinfo) => {

  const log = msg.toString();
  console.log(log);
  const match = log.match(/query from ([\d.]+): ([\w.-]+)/);
  if (!match) return;

  const clientIP = match[1];
  const domain = match[2];

  console.log({
    time: new Date().toISOString(),
    clientIP,
    domain
  });
});
server.bind(514, () => {
  console.log("DNS Syslog listener running on UDP 514");
});
