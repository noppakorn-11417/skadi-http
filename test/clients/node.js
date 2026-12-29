// node node.js <folder> <port>: twice for each name, and the second time with a ticket.
const https = require('https'), fs = require('fs');
const [folder, port] = process.argv.slice(2);
const ca = ['0', '1'].map(n => fs.readFileSync(`${folder}/${n}.pem`));
const agent = new https.Agent({ keepAlive: false, maxCachedSessions: 10 });
const says = (what, good, got) => console.log((good ? 'ok' : 'WRONG').padEnd(8) + `Node ${process.version}, ${what}`.padEnd(46) + ' ' + got);
const ask = servername => new Promise((ok, bad) => https.get({ host: '127.0.0.1', port, servername, path: '/big/300000/5', ca, agent }, r => {
  let size = 0;
  r.on('data', d => size += d.length);
  r.on('end', () => ok({ size, protocol: r.socket.getProtocol(), again: r.socket.isSessionReused(), trusted: r.socket.authorized }));
}).on('error', bad));
process.exitCode = 1;                   // Node ends without a word when nobody waits for anything any more, also in the middle
(async () => {
  for (const name of ['localhost', 'c.test']) for (const again of [false, true]) {
    const r = await ask(name);
    says(name + (again ? ' with a ticket' : ''), r.size === 300000 && r.protocol === 'TLSv1.3' && r.again === again && r.trusted, JSON.stringify(r));
  }
  process.exitCode = 0;
})().catch(e => { says('nothing', false, e.message); });
