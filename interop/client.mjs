// Runs the wisp-js client against a Wisp server and checks TCP and UDP echoes.
// Usage: node client.mjs <wisp-js package dir> <wisp url> <tcp echo port> <udp echo port>
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [dir, url, tcpPort, udpPort] = process.argv.slice(2);
const { client } = await import(pathToFileURL(join(dir, "src/entrypoints/client.mjs")).href);

const conn = new client.ClientConnection(url);
await new Promise((resolve, reject) => {
  conn.onopen = resolve;
  conn.onerror = () => reject(new Error("wisp connection failed"));
});

function echo(type, port, chunks) {
  return new Promise((resolve, reject) => {
    const stream = conn.create_stream("127.0.0.1", Number(port), type);
    const expected = Buffer.concat(chunks);
    const received = [];
    let size = 0;
    stream.onmessage = (data) => {
      received.push(Buffer.from(data));
      size += data.length;
      if (size >= expected.length) {
        stream.close(0x02);
        Buffer.concat(received).equals(expected) ? resolve() : reject(new Error(`${type} echo differs`));
      }
    };
    stream.onclose = (reason) => {
      if (size < expected.length) reject(new Error(`${type} stream closed early with reason ${reason}`));
    };
    for (const chunk of chunks) stream.send(new Uint8Array(chunk));
  });
}

const tcpChunks = () => Array.from({ length: 64 }, () => randomBytes(16 * 1024));
await Promise.all([echo("tcp", tcpPort, tcpChunks()), echo("tcp", tcpPort, tcpChunks()), echo("tcp", tcpPort, tcpChunks())]);
await echo("udp", udpPort, [randomBytes(512)]);
conn.close();
console.log("ok");
process.exit(0);
