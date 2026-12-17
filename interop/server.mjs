// Runs the wisp-js server on a random loopback port and prints "PORT <n>".
// Usage: node server.mjs <wisp-js package dir>
import http from "node:http";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [dir] = process.argv.slice(2);
const { server, logging } = await import(pathToFileURL(join(dir, "src/entrypoints/server.mjs")).href);

logging.set_level(logging.NONE);
server.options.allow_loopback_ips = true;
server.options.allow_private_ips = true;

const httpServer = http.createServer();
httpServer.on("upgrade", (req, socket, head) => server.routeRequest(req, socket, head));
httpServer.listen(0, "127.0.0.1", () => {
  console.log(`PORT ${httpServer.address().port}`);
});
