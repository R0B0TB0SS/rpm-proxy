// Client de l'assistant root (deploy/rpm-proxy-helper.mjs) : une requête JSON par connexion au socket Unix.
import net from 'node:net';
import { config } from './config.js';

export const helperEnabled = () => !!config.helperSocket;

export function helperCall(req, timeoutMs = 120e3) {
  return new Promise((resolve, reject) => {
    const c = net.connect(config.helperSocket);
    let buf = '';
    const timer = setTimeout(() => {
      c.destroy();
      reject(new Error("l'assistant root ne répond pas"));
    }, timeoutMs);
    c.setEncoding('utf8');
    c.on('connect', () => c.write(JSON.stringify(req) + '\n'));
    c.on('data', (d) => (buf += d));
    c.on('error', (e) => {
      clearTimeout(timer);
      reject(new Error(`assistant root injoignable (${config.helperSocket}) : ${e.message}`));
    });
    c.on('close', () => {
      clearTimeout(timer);
      try {
        resolve(JSON.parse(buf.trim().split('\n').pop()));
      } catch {
        reject(new Error("réponse invalide de l'assistant root"));
      }
    });
  });
}
