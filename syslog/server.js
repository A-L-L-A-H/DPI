import dgram from "dgram";

const server = dgram.createSocket("udp4");

// Simpan query sementara: id -> { clientIP, domain }
const pendingQueries = {};

server.on("message", (msg) => {
  const log = msg.toString().trim();

  // --- Tangkap query awal ---
  const queryMatch = log.match(/query from ([\d.]+): #(\d+) ([\w\.-]+)\. A/);
  if (queryMatch) {
    const clientIP = queryMatch[1];
    const id = queryMatch[2];
    const domain = queryMatch[3];
    pendingQueries[id] = { clientIP, domain };
    // console.log("Query saved:", id, clientIP, domain);
    return;
  }

  // --- Tangkap done query / hasil resolve ---
  const doneMatch = log.match(/done query: #(\d+) ([\w\.-]+)\. ([\d.]+)/);
  if (doneMatch) {
    const id = doneMatch[1];
    const domain = doneMatch[2];
    const dstIP = doneMatch[3];

    if (pendingQueries[id]) {
      const clientIP = pendingQueries[id].clientIP;

      console.log({
        time: new Date().toISOString(),
        clientIP,
        domain,
        dstIP
      });

      // Hapus dari pending agar memory tidak membengkak
      delete pendingQueries[id];
    }
    return;
  }
});

server.bind(514, () => {
  console.log("DNS Syslog listener running on UDP 514");
});
