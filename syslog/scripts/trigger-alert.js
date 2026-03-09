import dgram from "dgram";

const args = Object.fromEntries(
  process.argv.slice(2).map((arg) => {
    const [k, ...rest] = arg.split("=");
    return [k.replace(/^--/, ""), rest.join("=")];
  }),
);

const apiBase = args.api || "http://127.0.0.1:3000";
const udpHost = args.udpHost || "127.0.0.1";
const udpPort = Number(args.udpPort || 514);
const srcIP = args.srcIP || "192.168.56.10";
const domain = args.domain || "trigger-alert.test";
const threatDstIP = args.threatDstIP || "185.220.101.1";
const clearRedis = args.clearRedis !== "false";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sendUdp(message) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket("udp4");
    const buf = Buffer.from(message);
    socket.send(buf, udpPort, udpHost, (err) => {
      socket.close();
      if (err) reject(err);
      else resolve();
    });
  });
}

async function req(path, method = "GET") {
  const res = await fetch(`${apiBase}${path}`, { method });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data };
}

async function main() {
  const list = await req("/api/v1/webhooks");
  if (!list.ok) {
    throw new Error(`Gagal akses webhook API (${list.status})`);
  }

  const enabled = (list.data?.webhooks || []).filter((w) => w.enabled !== false);
  if (enabled.length === 0) {
    console.log("Tidak ada webhook aktif. Log tetap dikirim, tapi alert tidak terkirim ke tujuan.");
  } else {
    console.log(`Webhook aktif: ${enabled.length}`);
  }

  if (clearRedis) {
    const clearRes = await fetch(`${apiBase}/api/v1/redis/clear`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const clear = { ok: clearRes.ok, status: clearRes.status };
    console.log(`Clear redis: ${clear.ok ? "ok" : `gagal (${clear.status})`}`);
  }

  const del = await req("/api/v1/senders/hosts/127.0.0.1", "DELETE");
  console.log(`Reset sender 127.0.0.1: ${del.ok ? "ok" : `skip (${del.status})`}`);

  const id = String(Date.now()).slice(-6);
  const queryLine = `query from ${srcIP}: #${id} ${domain}. A`;
  const doneLine = `done query: #${id} ${domain}. ${threatDstIP}`;

  console.log(`Kirim query: ${queryLine}`);
  await sendUdp(queryLine);
  await sleep(120);
  console.log(`Kirim done:  ${doneLine}`);
  await sendUdp(doneLine);

  await sleep(800);

  const stats = await req("/api/v1/stats");
  if (stats.ok) {
    const threats = stats.data?.threats?.totalEvents ?? 0;
    const senders = stats.data?.senders?.total ?? 0;
    console.log(`Stats ringkas -> senders=${senders}, totalThreatEvents=${threats}`);
  }

  console.log("Selesai. Cek tabel Webhook Alerts atau Telegram untuk hasil alert.");
}

main().catch((e) => {
  console.error("Gagal trigger alert:", e.message);
  process.exit(1);
});
