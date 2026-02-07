import dgram from 'dgram';

const s = dgram.createSocket('udp4');
const src = '10.10.7.90';

// clean domains + common apps
const clean = [
  'www.google.com','safebrowsing.google.com','content-autofill.googleapis.com','fonts.gstatic.com',
  'www.facebook.com','connect.facebook.net','gew4-spclient.spotify.com','login5.spotify.com',
  'api.gcp.example.com','cdn.example-cdn.com'
];

// phishing domain samples (from phishing feed)
const phishing = [
  '0.paypal-order.antimoney-laundering.org','00-202828spas.cfd','0-230-23.rest','00-coopb144.com'
];

// Tor / bad IP samples (from Tor blocklist sample)
const badIps = [
  '2.58.56.35','2.56.10.36','5.2.67.226','5.34.182.203','5.45.98.162'
];

function randChoice(arr){ return arr[Math.floor(Math.random()*arr.length)]; }

(async function run(){
  const total = 200;
  for(let i=0;i<total;i++){
    // decide type: 60% clean, 20% phishing, 20% IP threat
    const r = Math.random();
    let domain, dst;
    if (r < 0.6) {
      domain = randChoice(clean);
      dst = '35.186.' + (200 + (i%50)) + '.' + (10 + (i%200));
    } else if (r < 0.8) {
      domain = randChoice(phishing);
      dst = '1.2.' + ((i%250)+1) + '.' + ((i%250)+1);
    } else {
      // random bad ip
      domain = 'malicious-' + i + '.example';
      dst = randChoice(badIps);
    }
    const id = 40000 + i;
    await new Promise((res) => {
      s.send(`query from ${src}: #${id} ${domain}. A`, 514, '127.0.0.1', (err)=>{
        setTimeout(()=>{
          s.send(`done query: #${id} ${domain}. ${dst}`, 514, '127.0.0.1', (err)=>{
            setTimeout(res, 20);
          });
        }, 10);
      });
    });
  }
  console.log('sent large mixed test events:', total);
  s.close();
})();
