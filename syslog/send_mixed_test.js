import dgram from 'dgram';

const s = dgram.createSocket('udp4');
const src = '10.10.122.210';

const events = [
  // clean-ish sample
  { id: '30001', domain: 'gew4-dealer.g2.spotify.com', dst: '35.186.224.34' },
  // phishing domain (known)
  { id: '30002', domain: '0.paypal-order.antimoney-laundering.org', dst: '1.2.3.4' },
  // tor exit IP (known) -- domain can be any
  { id: '30003', domain: 'example-bad.dst', dst: '2.58.56.35' }
];

(async function run(){
  for(const e of events){
    await new Promise((res) => {
      s.send(`query from ${src}: #${e.id} ${e.domain}. A`, 514, '127.0.0.1', (err)=>{
        setTimeout(()=>{
          s.send(`done query: #${e.id} ${e.domain}. ${e.dst}`, 514, '127.0.0.1', (err)=>{
            setTimeout(res, 120);
          });
        }, 100);
      });
    });
  }
  console.log('sent mixed test events');
  s.close();
})();
