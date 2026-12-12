#!/usr/bin/env node
// MCP "lab-ssh": administra las 3 VMs del laboratorio por SSH.
// Red, firewall (ufw), netplan, servicios systemd, archivos y comandos.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import net from 'node:net';
import fs from 'node:fs/promises';
import path from 'node:path';
import { labHosts, resolveHost, exec, run, sftp, shq, formatResult } from './lib/ssh.js';
import { text, safe, needsConfirm } from './lib/util.js';

const server = new McpServer({ name: 'lab-ssh', version: '1.1.0' });

const HOST = z.string().describe('Alias de la VM: backend (192.168.56.10), redis (.11), postgres (.12), o una IP de la red Host-Only');

// Esta lista es una ayuda, no una barrera de seguridad: un comando puede disfrazarse.
// La protección real es que Claude Code te pida aprobar cada llamada; no la desactives.
const DANGEROUS = [
  /\brm\b[^;&|\n]*\s(-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b/,          // cualquier rm recursivo
  /\bfind\b[^;&|\n]*\s-(delete|exec\s+rm)\b/i,
  /\b(mkfs|wipefs|fdisk|parted|sfdisk)\b/i, /\bdd\s+[^;&|\n]*\bof=/i, />\s*\/dev\/(sd|vd|nvme|xvd)/i,
  /\b(shutdown|reboot|poweroff|halt)\b/i, /\binit\s+[06]\b/,
  /\bufw\b(?!\s+(status|app\s+list|show)\b)/i, /\b(iptables|ip6tables|nft)\b/i,   // cualquier cambio de firewall
  /\b(userdel|usermod|useradd|passwd|chpasswd|deluser|visudo)\b/i, /\/etc\/sudoers/i,
  /\b(chmod|chown)\s+-R\b/i, /:\(\)\s*\{/,
  /\bsystemctl\s+(stop|disable|mask|kill|isolate)\b/i, /\b(kill|pkill|killall)\b/i,
  /\bnetplan\s+apply\b/i, /\bip\s+(link\s+set\s+\S+\s+down|addr\s+(del|flush)|route\s+(del|flush))\b/i,
  /\bapt(-get)?\s+(remove|purge|autoremove)\b/i, /\bdpkg\s+(-r|-P|--remove|--purge)\b/i,
  /\bdropdb\b/i, /\bDROP\s+(DATABASE|ROLE|USER|TABLE|SCHEMA)\b/i, /\bTRUNCATE\b/i, /\bFLUSH(ALL|DB)\b/i,
  /\bdocker\s+(system\s+prune|volume\s+(rm|prune)|rm\s+-f|compose\s+down\s+-v)\b/i,
  /\bcrontab\s+-r\b/i,
  /(\btee\b|\bsed\s+-i\b|>>?)\s*[^;&|\n]*\/(etc|boot|usr|var\/lib\/(postgresql|redis))\//i,   // escribir en rutas del sistema
  /\|\s*(sudo\s+)?(ba|z|da)?sh\b/i, /\bbase64\s+(-d|--decode)\b/i, /\beval\b/,            // ejecutar código descargado u ofuscado
  /\.ssh\/(authorized_keys|id_)/i, /\/etc\/(shadow|gshadow)\b/i,
];

function isDangerous(cmd) {
  return DANGEROUS.some((re) => re.test(cmd));
}

// Archivos que nunca deberían leerse ni copiarse sin aprobación explícita.
const SENSITIVE_PATH = /(\/etc\/(shadow|gshadow|sudoers)|\/\.ssh\/|\.pem$|\.key$|\/private\/|id_(rsa|ed25519|ecdsa)|\.pgpass$|\.env$)/i;

// Rutas del host Windows: solo dentro de las carpetas permitidas (LAB_PROJECT_ROOT y LAB_TRANSFER_DIRS).
// shq() pone comillas simples, y entre comillas el shell no expande "~": se traduce aquí.
const remotePath = (p) => (p.startsWith('~/') ? `/home/${process.env.LAB_SSH_USER || 'estudiante'}/${p.slice(2)}` : p);

function localAllowed(p) {
  const full = path.resolve(p);
  const roots = [process.env.LAB_PROJECT_ROOT, ...String(process.env.LAB_TRANSFER_DIRS || '').split(';')]
    .filter(Boolean).map((r) => path.resolve(r));
  return roots.some((r) => { const rel = path.relative(r, full); return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)); });
}

server.registerTool('lab_hosts', {
  title: 'Estado de las VMs',
  description: 'Lista las VMs configuradas y comprueba por SSH si responden (hostname, uptime, memoria, disco).',
  inputSchema: {},
}, safe(async () => {
  const hosts = labHosts();
  const out = [];
  for (const [alias, ip] of Object.entries(hosts)) {
    try {
      const r = await exec(ip, "hostname; uptime -p; free -h | awk '/Mem/{print \"RAM: \"$3\" / \"$2}'; df -h / | awk 'NR==2{print \"Disco: \"$3\" / \"$2\" (\"$5\")\"}'", { timeoutMs: 20000 });
      out.push(`## ${alias} (${ip}) ✅\n${r.stdout.trim()}`);
    } catch (e) {
      out.push(`## ${alias} (${ip}) ❌\n${e.message}`);
    }
  }
  return text(out.join('\n\n'));
}));

server.registerTool('ssh_exec', {
  title: 'Ejecutar comando',
  description: 'Ejecuta un comando de shell en una VM. Comandos destructivos o que cambian la seguridad (rm -r, cambios de ufw/iptables, usuarios, systemctl stop, netplan apply, escribir en /etc, | sh...) exigen confirm: true, que solo se pone si el usuario lo aprueba en el chat.',
  inputSchema: {
    host: HOST,
    command: z.string().describe('Comando bash a ejecutar'),
    sudo: z.boolean().optional().describe('Ejecutar con sudo'),
    timeout_s: z.number().int().min(1).max(1800).optional().describe('Tiempo máximo en segundos (por defecto 120)'),
    confirm: z.boolean().optional().describe('Confirmación explícita del usuario para comandos destructivos'),
  },
}, safe(async ({ host, command, sudo, timeout_s, confirm }) => {
  if (isDangerous(command) && !confirm) return needsConfirm(`ejecutar "${command}" en ${host}`);
  const r = await run(host, command, { sudo, timeoutMs: (timeout_s || 120) * 1000 });
  return text(formatResult(r));
}));

server.registerTool('system_info', {
  title: 'Información del sistema',
  description: 'Versión de Ubuntu, CPU, RAM, disco, procesos que más consumen y puertos en escucha de una VM.',
  inputSchema: { host: HOST },
}, safe(async ({ host }) => {
  const cmd = [
    'echo "== SO =="; . /etc/os-release; echo "$PRETTY_NAME"; uname -r',
    'echo; echo "== CPU =="; nproc; uptime',
    'echo; echo "== Memoria =="; free -h',
    'echo; echo "== Disco =="; df -h -x tmpfs -x devtmpfs',
    'echo; echo "== Top procesos (memoria) =="; ps -eo pid,user,%mem,%cpu,comm --sort=-%mem | head -8',
    'echo; echo "== Puertos en escucha =="; ss -tlnH | awk \'{print $4}\' | sort -u',
  ].join('; ');
  return text(formatResult(await exec(host, cmd)));
}));

server.registerTool('network_info', {
  title: 'Configuración de red',
  description: 'Interfaces, IPs, rutas, DNS, archivos de netplan y puertos con el proceso que escucha.',
  inputSchema: { host: HOST },
}, safe(async ({ host }) => {
  const cmd = [
    'echo "== Interfaces =="; ip -br a',
    'echo; echo "== Rutas =="; ip route',
    'echo; echo "== DNS =="; resolvectl status 2>/dev/null | grep -E "DNS Servers|Current DNS" | head -5',
    'echo; echo "== Netplan =="; for f in /etc/netplan/*.yaml; do echo "--- $f"; cat "$f"; done',
    'echo; echo "== Puertos (proceso) =="; ss -tlnp',
  ].join('; ');
  return text(formatResult(await run(host, cmd, { sudo: true })));
}));

server.registerTool('port_check', {
  title: 'Probar conectividad a un puerto',
  description: 'Comprueba si se llega a IP:puerto. from="local" prueba desde Windows (el host); si no, desde la VM indicada con nc. Útil para verificar el firewall (el host NO debe llegar a 6379/5432; la VM backend sí).',
  inputSchema: {
    from: z.string().describe('"local" (host Windows) o alias de VM (backend, redis, postgres)'),
    target_ip: z.string().describe('IP destino, p. ej. 192.168.56.11'),
    port: z.number().int().min(1).max(65535),
  },
}, safe(async ({ from, target_ip, port }) => {
  if (from === 'local') {
    const ok = await new Promise((resolve) => {
      const s = net.connect({ host: target_ip, port, timeout: 3000 });
      s.on('connect', () => { s.destroy(); resolve(true); });
      s.on('timeout', () => { s.destroy(); resolve(false); });
      s.on('error', () => resolve(false));
    });
    return text(`Desde el host Windows a ${target_ip}:${port}: ${ok ? 'ABIERTO (conecta)' : 'CERRADO / filtrado'}`);
  }
  const r = await exec(from, `nc -zv -w 3 ${shq(target_ip)} ${port} 2>&1; echo "exit=$?"`);
  const open = /succeeded|open|Connected/i.test(r.stdout);
  return text(`Desde ${from} a ${target_ip}:${port}: ${open ? 'ABIERTO (conecta)' : 'CERRADO / filtrado'}\n${r.stdout.trim()}`);
}));

server.registerTool('firewall_status', {
  title: 'Estado del firewall',
  description: 'Muestra las reglas de ufw numeradas de una VM.',
  inputSchema: { host: HOST },
}, safe(async ({ host }) => text(formatResult(await run(host, 'ufw status numbered verbose', { sudo: true })))));

server.registerTool('firewall_rule', {
  title: 'Agregar o quitar regla de firewall',
  description: 'Agrega (allow/deny/limit) o borra (delete por número) una regla de ufw. Siempre exige confirm: true. Ej.: permitir 6379 solo desde 192.168.56.10.',
  inputSchema: {
    host: HOST,
    action: z.enum(['allow', 'deny', 'limit', 'delete']),
    port: z.number().int().min(1).max(65535).optional(),
    proto: z.enum(['tcp', 'udp', 'any']).optional(),
    from: z.string().optional().describe('IP o red de origen (p. ej. 192.168.56.10 o 192.168.56.0/24). Vacío = cualquiera'),
    rule_number: z.number().int().optional().describe('Para delete: número de regla según firewall_status'),
    comment: z.string().optional(),
    confirm: z.boolean().optional(),
  },
}, safe(async ({ host, action, port, proto = 'tcp', from, rule_number, comment, confirm }) => {
  let cmd;
  if (action === 'delete') {
    if (!rule_number) throw new Error('Para delete indica rule_number');
    cmd = `ufw --force delete ${rule_number}`;
  } else {
    if (!port) throw new Error('Indica port');
    cmd = `ufw ${action}`;
    if (from) cmd += ` from ${shq(from)} to any`;
    cmd += from ? ` port ${port}` : ` ${port}`;
    if (proto !== 'any') cmd += from ? ` proto ${proto}` : `/${proto}`;
    if (comment) cmd += ` comment ${shq(comment)}`;
  }
  if (!confirm) return needsConfirm(`en ${host} (${resolveHost(host)}): sudo ${cmd}`);
  const r = await run(host, `${cmd} && ufw status numbered`, { sudo: true });
  return text(formatResult(r));
}));

server.registerTool('netplan_write', {
  title: 'Escribir y aplicar netplan',
  description: 'Escribe un archivo en /etc/netplan (con copia de respaldo), valida con netplan generate y opcionalmente aplica. Cambiar la IP de la interfaz por la que entras puede cortar la conexión SSH. Exige confirm: true.',
  inputSchema: {
    host: HOST,
    file_name: z.string().regex(/^[\w.-]+\.yaml$/).describe('Ej.: 60-hostonly.yaml'),
    content: z.string().describe('Contenido YAML completo'),
    apply: z.boolean().optional().describe('Aplicar con netplan apply tras validar (por defecto false)'),
    confirm: z.boolean().optional(),
  },
}, safe(async ({ host, file_name, content, apply, confirm }) => {
  const dest = `/etc/netplan/${file_name}`;
  if (!confirm) return needsConfirm(`escribir ${dest} en ${host}${apply ? ' y ejecutar netplan apply' : ''}`);
  const tmp = `/tmp/mcp-netplan-${Date.now()}.yaml`;
  await writeRemote(host, tmp, content);
  const ts = Date.now();
  const cmd = [
    `[ -f ${dest} ] && cp ${dest} ${dest}.bak-${ts} || true`,
    `mv ${tmp} ${dest}`, `chown root:root ${dest}`, `chmod 600 ${dest}`,
    'netplan generate && echo "netplan generate: OK"',
    apply ? 'nohup sh -c "sleep 1; netplan apply" >/dev/null 2>&1 & echo "netplan apply lanzado"' : 'echo "No aplicado (apply=false)"',
  ].join(' && ');
  return text(formatResult(await run(host, cmd, { sudo: true })));
}));

server.registerTool('service_control', {
  title: 'Controlar servicio systemd',
  description: 'status, start, stop, restart, reload, enable, disable o logs (journalctl) de un servicio: redis-server, valkey-server, postgresql, docker, ssh, nginx... stop/disable exigen confirm.',
  inputSchema: {
    host: HOST,
    service: z.string().regex(/^[\w@.-]+$/),
    action: z.enum(['status', 'start', 'stop', 'restart', 'reload', 'enable', 'disable', 'logs']),
    lines: z.number().int().min(1).max(2000).optional().describe('Líneas de log (por defecto 100)'),
    confirm: z.boolean().optional(),
  },
}, safe(async ({ host, service, action, lines = 100, confirm }) => {
  if (['stop', 'disable'].includes(action) && !confirm) return needsConfirm(`systemctl ${action} ${service} en ${host}`);
  const cmd = action === 'logs'
    ? `journalctl -u ${service} -n ${lines} --no-pager`
    : action === 'status'
      ? `systemctl status ${service} --no-pager -l | head -40`
      : `systemctl ${action} ${service} && systemctl is-active ${service}; systemctl is-enabled ${service}`;
  return text(formatResult(await run(host, cmd, { sudo: true })));
}));

async function writeRemote(host, destino, content, mode = 0o600) {
  const s = await sftp(host);
  await new Promise((resolve, reject) => {
    const ws = s.createWriteStream(destino, { mode });
    ws.on('close', resolve).on('error', reject);
    ws.end(content);
  });
}

server.registerTool('ssh_read_file', {
  title: 'Leer archivo remoto',
  description: 'Lee un archivo de texto de una VM (con sudo para archivos de sistema como /etc/redis/redis.conf o pg_hba.conf).',
  inputSchema: {
    host: HOST,
    path: z.string(),
    sudo: z.boolean().optional(),
    max_lines: z.number().int().min(1).max(20000).optional(),
    grep: z.string().optional().describe('Filtrar solo las líneas que coincidan (grep -nE)'),
    confirm: z.boolean().optional().describe('Necesario para archivos con credenciales (.env, claves, /etc/shadow...)'),
  },
}, safe(async ({ host, path: rawPath, sudo, max_lines = 2000, grep, confirm }) => {
  const p = remotePath(rawPath);
  if (SENSITIVE_PATH.test(p) && !confirm) return needsConfirm(`leer ${p} en ${host} (archivo con credenciales o claves)`);
  const cmd = grep ? `grep -nE ${shq(grep)} ${shq(p)} | head -n ${max_lines}` : `head -n ${max_lines} ${shq(p)}`;
  return text(formatResult(await run(host, cmd, { sudo })));
}));

server.registerTool('ssh_write_file', {
  title: 'Escribir archivo remoto',
  description: 'Escribe un archivo en una VM. Si ya existe, guarda copia .bak-<fecha>. Con sudo para rutas de sistema. Exige confirm fuera de /tmp y /home, y para .ssh, .env o claves.',
  inputSchema: {
    host: HOST,
    path: z.string(),
    content: z.string(),
    sudo: z.boolean().optional(),
    mode: z.string().regex(/^[0-7]{3,4}$/).optional().describe('Permisos, ej. 644 o 600'),
    owner: z.string().optional().describe('usuario:grupo, ej. redis:redis'),
    confirm: z.boolean().optional(),
  },
}, safe(async ({ host, path: rawPath, content, sudo, mode, owner, confirm }) => {
  const p = remotePath(rawPath);
  const libre = (p.startsWith('/tmp/') || p.startsWith('/home/')) && !SENSITIVE_PATH.test(p);
  if (!libre && !confirm) return needsConfirm(`escribir ${p} en ${host}`);
  const tmp = `/tmp/mcp-write-${Date.now()}`;
  await writeRemote(host, tmp, content);
  const ts = Date.now();
  // Si ya existe: copia de respaldo y se reescribe el contenido conservando dueño y permisos.
  const steps = [
    `if [ -f ${shq(p)} ]; then cp -p ${shq(p)} ${shq(p + '.bak-' + ts)} && cat ${tmp} > ${shq(p)} && rm -f ${tmp}; else mv ${tmp} ${shq(p)} && chmod 644 ${shq(p)}; fi`,
  ];
  if (mode) steps.push(`chmod ${mode} ${shq(p)}`);
  if (owner) steps.push(`chown ${shq(owner)} ${shq(p)}`);
  steps.push(`ls -l ${shq(p)}`);
  return text(formatResult(await run(host, steps.join(' && '), { sudo })));
}));

server.registerTool('ssh_upload', {
  title: 'Subir archivo',
  description: 'Copia un archivo del host Windows a una VM (como scp). Sin confirm solo acepta archivos dentro de LAB_PROJECT_ROOT o LAB_TRANSFER_DIRS.',
  inputSchema: { host: HOST, local_path: z.string(), remote_path: z.string(), confirm: z.boolean().optional() },
}, safe(async ({ host, local_path, remote_path, confirm }) => {
  if ((!localAllowed(local_path) || SENSITIVE_PATH.test(local_path)) && !confirm) {
    return needsConfirm(`subir ${local_path} (fuera de LAB_PROJECT_ROOT/LAB_TRANSFER_DIRS o con credenciales) a ${host}:${remote_path}`);
  }
  const data = await fs.readFile(path.resolve(local_path));
  await writeRemote(host, remotePath(remote_path), data, 0o644);
  return text(`Subido ${local_path} → ${resolveHost(host)}:${remote_path} (${data.length} bytes)`);
}));

server.registerTool('ssh_download', {
  title: 'Descargar archivo',
  description: 'Copia un archivo de una VM al host Windows. Sin confirm solo escribe dentro de LAB_PROJECT_ROOT o LAB_TRANSFER_DIRS.',
  inputSchema: { host: HOST, remote_path: z.string(), local_path: z.string(), confirm: z.boolean().optional() },
}, safe(async ({ host, remote_path, local_path, confirm }) => {
  if ((!localAllowed(local_path) || SENSITIVE_PATH.test(remote_path)) && !confirm) {
    return needsConfirm(`descargar ${host}:${remote_path} a ${local_path} (fuera de las carpetas permitidas o con credenciales)`);
  }
  const s = await sftp(host);
  const dest = path.resolve(local_path);
  await fs.mkdir(path.dirname(dest), { recursive: true });
  await new Promise((resolve, reject) => s.fastGet(remotePath(remote_path), dest, (err) => (err ? reject(err) : resolve())));
  return text(`Descargado ${resolveHost(host)}:${remote_path} → ${dest}`);
}));

server.registerTool('lab_verify', {
  title: 'Verificar el laboratorio',
  description: 'Chequeo completo: SSH a las 3 VMs, servicios activos, firewall, que el host NO llegue a Redis/PostgreSQL y que la VM backend SÍ llegue.',
  inputSchema: {},
}, safe(async () => {
  const h = labHosts();
  const lines = [];
  const check = async (label, fn) => {
    try { lines.push(`${(await fn()) ? '✅' : '❌'} ${label}`); } catch (e) { lines.push(`❌ ${label} — ${e.message}`); }
  };
  const localPort = (ip, port) => new Promise((resolve) => {
    const s = net.connect({ host: ip, port, timeout: 3000 });
    s.on('connect', () => { s.destroy(); resolve(true); });
    s.on('timeout', () => { s.destroy(); resolve(false); });
    s.on('error', () => resolve(false));
  });
  for (const [alias, ip] of Object.entries(h)) await check(`SSH a ${alias} (${ip})`, async () => (await exec(ip, 'true', { timeoutMs: 15000 })).code === 0);
  // "inactive" también contiene "active": se compara la línea completa.
  const activo = (out) => /^active$/m.test(out);
  await check('Docker activo en backend', async () => activo((await exec(h.backend, 'systemctl is-active docker')).stdout));
  await check('Redis/Valkey activo en redis', async () => activo((await exec(h.redis, 'systemctl is-active redis-server valkey-server 2>/dev/null')).stdout));
  // En Ubuntu "postgresql" es un servicio paraguas que sale active aunque el clúster esté caído: se usa pg_isready.
  await check('PostgreSQL activo en postgres', async () => {
    const r = await exec(h.postgres, 'pg_isready -q 2>/dev/null && echo active || echo inactive');
    return activo(r.stdout);
  });
  await check('Host llega al gateway :80', () => localPort(h.backend, 80));
  await check('Host NO llega a Redis :6379 (firewall OK)', async () => !(await localPort(h.redis, 6379)));
  await check('Host NO llega a PostgreSQL :5432 (firewall OK)', async () => !(await localPort(h.postgres, 5432)));
  await check('Backend llega a Redis :6379', async () => (await exec(h.backend, `nc -z -w 3 ${h.redis} 6379`)).code === 0);
  await check('Backend llega a PostgreSQL :5432', async () => (await exec(h.backend, `nc -z -w 3 ${h.postgres} 5432`)).code === 0);
  return text(lines.join('\n'));
}));

// Termina limpio cuando Claude Code cierra el MCP (no dejar conexiones SSH colgadas).
const salir = () => process.exit(0);
process.stdin.on('end', salir);
process.stdin.on('close', salir);
process.on('SIGTERM', salir);
process.on('SIGINT', salir);

await server.connect(new StdioServerTransport());
