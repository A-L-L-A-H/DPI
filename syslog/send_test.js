import dgram from 'dgram';

const s = dgram.createSocket('udp4');
const src = '10.0.0.5';
const id = '99999';
const domain = '0.paypal-order.antimoney-laundering.org';
const dst = '2.58.56.35';

s.send(`query from ${src}: #${id} ${domain}. A`, 514, '127.0.0.1', (err) => {
  if (err) console.error('send error', err);
  setTimeout(() => {
    s.send(`done query: #${id} ${domain}. ${dst}`, 514, '127.0.0.1', (err) => {
      if (err) console.error('send error', err);
      console.log('sent test query/done');
      s.close();
    });
  }, 200);
});
