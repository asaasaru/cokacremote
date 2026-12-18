import net from "node:net";
import { lookup } from "node:dns/promises";
export function isPublicIPv4(address: string): boolean {
  if (net.isIP(address) !== 4) return false;
  const [a, b, c] = address.split(".").map(Number) as [number, number, number, number];
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113));
}

type Resolver = (hostname: string) => Promise<string[]>;
const resolveIPv4: Resolver = async hostname => (await lookup(hostname, {family: 4, all: true})).map(record => record.address);
export async function resolvePublicTarget(raw: string, resolve: Resolver = resolveIPv4) {
  if (raw.length > 8192 || /[\s\\]/.test(raw)) throw new Error("invalid target");
  const url = new URL(raw);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.hash || !url.hostname || url.hostname.includes(":")) {
    throw new Error("invalid target");
  }
  const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
  if (port !== 80 && port !== 443) throw new Error("port denied");
  let timeout: NodeJS.Timeout | undefined;
  const addresses = net.isIP(url.hostname) === 4 ? [url.hostname] : await Promise.race([
    resolve(url.hostname),
    new Promise<never>((_, reject) => { timeout = setTimeout(() => reject(new Error("DNS timeout")), 5000); timeout.unref(); }),
  ]).finally(() => clearTimeout(timeout));
  if (!addresses.length || addresses.some(address => !isPublicIPv4(address))) throw new Error("destination denied");
  return {url, port, address: addresses[0]!};
}
