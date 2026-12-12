// Conexiones SSH reutilizables hacia las VMs del laboratorio.
// Usa la misma clave que ya configuraste en Windows (~/.ssh/id_ed25519).
import { Client } from 'ssh2';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';

const env = process.env;

// Si en .mcp.json se usa ${VAR} y la variable no existe en Windows, Claude Code pasa el texto literal: se ignora.
for (const k of Object.keys(env)) {
  if (k.startsWith('LAB_') && /^\$\{[^}]+\}$/.test(env[k])) delete env[k];
}

export function labHosts() {
  return {
    backend: env.LAB_HOST_BACKEND || '192.168.56.10',
    redis: env.LAB_HOST_REDIS || '192.168.56.11',
    postgres: env.LAB_HOST_POSTGRES || '192.168.56.12',
  };
}

// Acepta un alias (backend, redis, postgres, vm1, vm2, vm3) o una IPv4 de la red del laboratorio.
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function resolveHost(target) {
  const hosts = labHosts();
  const alias = String(target || '').trim().toLowerCase();
  const map = {
    backend: hosts.backend, 'vm-backend': hosts.backend, vm1: hosts.backend,
    redis: hosts.redis, 'vm-redis': hosts.redis, vm2: hosts.redis,
    postgres: hosts.postgres, 'vm-postgres': hosts.postgres, vm3: hosts.postgres, pg: hosts.postgres,
  };
  if (map[alias]) return map[alias];
  const allowedPrefix = env.LAB_ALLOWED_NETWORK || '192.168.56.';
  // Debe ser una IPv4 completa y válida, no un nombre que solo empiece igual (192.168.56.x.ejemplo.com).
  if (IPV4.test(alias) && alias.startsWith(allowedPrefix)) return alias;
  throw new Error(`Host no permitido: "${target}". Usa backend, redis, postgres o una IPv4 que empiece por ${allowedPrefix}`);
}

// Verificación de la huella del servidor SSH (evita conectarse a una VM suplantada).
// - Si LAB_SSH_FINGERPRINTS define "IP=SHA256:xxxx,IP2=SHA256:yyyy", se exige esa huella.
// - Si no, la primera conexión guarda la huella en ~/.lab-mcp/known_hosts.json y las siguientes deben coincidir.
const KNOWN_FILE = env.LAB_KNOWN_HOSTS_FILE || path.join(os.homedir(), '.lab-mcp', 'known_hosts.json');
const hostKeyErrors = new Map();

function pinnedFingerprints() {
  const out = {};
  for (const pair of String(env.LAB_SSH_FINGERPRINTS || '').split(',')) {
    const [ip, fp] = pair.split('=').map((x) => x && x.trim());
    if (ip && fp) out[ip] = fp;
  }
  return out;
}

function readKnown() {
  try { return JSON.parse(fs.readFileSync(KNOWN_FILE, 'utf8')); } catch { return {}; }
}

export function fingerprint(keyBuffer) {
  return 'SHA256:' + crypto.createHash('sha256').update(keyBuffer).digest('base64').replace(/=+$/, '');
}

function verifyHostKey(host, keyBuffer) {
  const fp = fingerprint(keyBuffer);
  const pinned = pinnedFingerprints()[host];
  if (pinned) {
    if (pinned === fp) return true;
    hostKeyErrors.set(host, `La huella SSH de ${host} es ${fp}, pero LAB_SSH_FINGERPRINTS exige ${pinned}.`);
    return false;
  }
  const known = readKnown();
  if (!known[host]) {
    try {
      fs.mkdirSync(path.dirname(KNOWN_FILE), { recursive: true });
      known[host] = fp;
      fs.writeFileSync(KNOWN_FILE, JSON.stringify(known, null, 2), { mode: 0o600 });
    } catch { /* si no se puede guardar, se acepta esta vez */ }
    return true;
  }
  if (known[host] === fp) return true;
  hostKeyErrors.set(host,
    `La huella SSH de ${host} cambió (guardada ${known[host]}, ahora ${fp}). ` +
    'Si reinstalaste la VM, borra esa entrada de ' + KNOWN_FILE + '. Si no, alguien podría estar suplantándola: no continúes.');
  return false;
}

function sshConfig(host) {
  const username = env.LAB_SSH_USER || 'estudiante';
  const keyPath = env.LAB_SSH_KEY || path.join(os.homedir(), '.ssh', 'id_ed25519');
  const cfg = {
    host,
    port: Number(env.LAB_SSH_PORT || 22),
    username,
    readyTimeout: 15000,
    keepaliveInterval: 15000,
    hostVerifier: (key) => verifyHostKey(host, key),
  };
  if (fs.existsSync(keyPath)) {
    cfg.privateKey = fs.readFileSync(keyPath);
    if (env.LAB_SSH_KEY_PASSPHRASE) cfg.passphrase = env.LAB_SSH_KEY_PASSPHRASE;
  } else if (env.LAB_SSH_PASSWORD) {
    cfg.password = env.LAB_SSH_PASSWORD;
  } else {
    throw new Error(`No encuentro la clave SSH en ${keyPath}. Define LAB_SSH_KEY o LAB_SSH_PASSWORD.`);
  }
  return cfg;
}

const pool = new Map();

export function getConnection(host) {
  const cached = pool.get(host);
  if (cached) return cached;
  const promise = new Promise((resolve, reject) => {
    const conn = new Client();
    conn
      .on('ready', () => resolve(conn))
      .on('error', (err) => {
        pool.delete(host);
        const hk = hostKeyErrors.get(host);
        hostKeyErrors.delete(host);
        reject(new Error(`SSH a ${host}: ${hk || err.message}`));
      })
      .on('close', () => pool.delete(host))
      .connect(sshConfig(host));
  });
  pool.set(host, promise);
  return promise;
}

export function shq(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

const MAX_OUTPUT = Number(env.LAB_MAX_OUTPUT || 30000);

function clip(text) {
  if (text.length <= MAX_OUTPUT) return text;
  return text.slice(0, MAX_OUTPUT) + `\n... [salida recortada: ${text.length - MAX_OUTPUT} caracteres más]`;
}

export async function exec(target, command, { timeoutMs = 120000, stdin } = {}) {
  const host = resolveHost(target);
  const conn = await getConnection(host);
  return new Promise((resolve, reject) => {
    conn.exec(command, (err, stream) => {
      if (err) return reject(err);
      let stdout = '';
      let stderr = '';
      const timer = setTimeout(() => {
        stream.close();
        reject(new Error(`Tiempo agotado (${timeoutMs / 1000}s) ejecutando en ${host}`));
      }, timeoutMs);
      stream
        .on('close', (code, signal) => {
          clearTimeout(timer);
          // Si el proceso murió por una señal no hay código: no se reporta como éxito.
          if (code === null || code === undefined) {
            stderr += `\n[MCP] El comando terminó sin código de salida${signal ? ` (señal ${signal})` : ''}.`;
            code = -1;
          }
          resolve({ host, code, stdout: clip(stdout), stderr: clip(stderr) });
        })
        .on('data', (d) => { stdout += d.toString(); })
        .stderr.on('data', (d) => { stderr += d.toString(); });
      if (stdin !== undefined) stream.end(stdin);
    });
  });
}

// sudo: con LAB_SUDO_PASSWORD usa sudo -S; si no, sudo -n (requiere NOPASSWD).
export async function sudoExec(target, command, opts = {}) {
  if (env.LAB_SUDO_PASSWORD) {
    return exec(target, `sudo -S -p '' bash -c ${shq(command)}`, { ...opts, stdin: env.LAB_SUDO_PASSWORD + '\n' });
  }
  const r = await exec(target, `sudo -n bash -c ${shq(command)}`, opts);
  if (r.code !== 0 && /a password is required/i.test(r.stderr)) {
    r.stderr += '\n[MCP] sudo pide contraseña. Define LAB_SUDO_PASSWORD en la configuración del MCP o configura NOPASSWD (ver README).';
  }
  return r;
}

export async function run(target, command, { sudo = false, ...opts } = {}) {
  return sudo ? sudoExec(target, command, opts) : exec(target, command, opts);
}

export async function sftp(target) {
  const host = resolveHost(target);
  const conn = await getConnection(host);
  return new Promise((resolve, reject) => conn.sftp((err, s) => (err ? reject(err) : resolve(s))));
}

// Túnel local -> (SSH) -> remoteHost:remotePort visto desde la VM.
// Así el host Windows llega a Redis/PostgreSQL sin abrir el firewall.
export async function createTunnel(target, remoteHost, remotePort) {
  const host = resolveHost(target);
  const server = net.createServer(async (socket) => {
    try {
      const conn = await getConnection(host);
      conn.forwardOut('127.0.0.1', 0, remoteHost, remotePort, (err, stream) => {
        if (err) { socket.destroy(err); return; }
        socket.pipe(stream).pipe(socket);
        socket.on('error', () => stream.close());
        stream.on('error', () => socket.destroy());
      });
    } catch (e) {
      socket.destroy(e);
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address();
  return { host, port, close: () => server.close() };
}

export function formatResult(r) {
  const parts = [`[${r.host}] código de salida: ${r.code}`];
  if (r.stdout.trim()) parts.push(r.stdout.trimEnd());
  if (r.stderr.trim()) parts.push(`--- stderr ---\n${r.stderr.trimEnd()}`);
  return parts.join('\n');
}
