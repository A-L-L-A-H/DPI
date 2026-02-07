import dgram from 'dgram';

const s = dgram.createSocket('udp4');
const src = '10.10.122.210';
const samples = [
  { id: '20001', domain: 'gew4-dealer.g2.spotify.com', dst: '35.186.224.34' },
  { id: '20002', domain: 'gew4-spclient.spotify.com', dst: '35.186.224.28' },
  { id: '20003', domain: 'login5.spotify.com', dst: '35.186.224.24' },
  { id: '20004', domain: 'apresolve.spotify.com', dst: '35.186.224.24' },
  { id: '20005', domain: 'spclient.wg.spotify.com', dst: '35.186.224.24' },
  { id: '20006', domain: 'graph.facebook.com', dst: '57.144.100.141' },
  { id: '20007', domain: 'col.bestcdns.net', dst: '104.21.26.48' },
  { id: '20008', domain: 'api-gcp.xlskff.com', dst: '34.120.128.117' },
  { id: '20009', domain: 'gamecn.gotooem.com', dst: '138.113.49.18' },
  { id: '20010', domain: 'firebaseremoteconfigrealtime.googleapis.com', dst: '74.125.130.95' }
];

(async function run(){
  for(const sitem of samples){
    await new Promise((res) => {
      s.send(`query from ${src}: #${sitem.id} ${sitem.domain}. A`, 514, '127.0.0.1', (err)=>{
        setTimeout(()=>{
          s.send(`done query: #${sitem.id} ${sitem.domain}. ${sitem.dst}`, 514, '127.0.0.1', (err)=>{
            // small delay between pairs
            setTimeout(res, 100);
          });
        }, 80);
      });
    });
  }
  console.log('sent all client samples');
  s.close();
})();
