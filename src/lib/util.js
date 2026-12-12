// Utilidades comunes para las herramientas MCP del laboratorio.
// Copia idéntica en los 5 MCP. Si la cambias, copia el archivo a los demás
// (ver README: "Archivos compartidos").

// Oculta secretos en cualquier texto que vaya a volver al modelo.
// Se desactiva solo si el usuario define LAB_REVEAL_SECRETS=1.
// Ojo: no incluye "clave" a secas porque las herramientas de Redis usan "clave" para el nombre de la key.
const SECRET_NAME = '(?:PASSWORD|PASSWD|PWD|CONTRASE(?:N|Ñ)A|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?|_URL|DSN)';
const REDACTIONS = [
  // URLs con credenciales: redis://:clave@host, postgresql://user:clave@host
  [/([a-z][a-z0-9+.-]*:\/\/[^\s:@/'"]*:)[^\s@/'"]+@/gi, '$1***@'],
  // CLAVE=valor, CLAVE: valor, "clave": "valor" cuando el nombre parece secreto
  // (deja pasar marcadores como \${REDIS_URL}, <password> o CAMBIAR_..., que no son secretos)
  [new RegExp(`(["']?[A-Za-z0-9_.-]*${SECRET_NAME}[A-Za-z0-9_.-]*["']?\\s*[=:]\\s*)("[^"]*"|'[^']*'|[^\\s,}]+)`, 'gi'),
    (m, nombre, valor) => (/\$\{|<[^>]*>|\*\*\*|CAMBIAR/.test(valor) ? m : `${nombre}***`)],
  // Directivas de redis.conf
  [/^(\s*(?:requirepass|masterauth)\s+)\S+/gim, '$1***'],
  [/(\buser\s+\S+.*?\s>)\S+/gi, '$1***'],
  // Cabeceras y JWT
  [/(Authorization:\s*Bearer\s+)\S+/gi, '$1***'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '<jwt-oculto>'],
  // Hashes de contraseñas
  [/\$(2[aby]|argon2(?:id|i|d))\$[^\s"']+/g, '<hash-oculto>'],
  [/SCRAM-SHA-256\$[^\s"']+/g, '<scram-oculto>'],
  // Bloques de clave privada
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '<clave-privada-oculta>'],
];

export function revealSecrets() {
  return process.env.LAB_REVEAL_SECRETS === '1';
}

export function redact(value) {
  if (revealSecrets()) return value;
  let t = String(value);
  for (const [re, rep] of REDACTIONS) t = t.replace(re, rep);
  return t;
}

export function text(value) {
  const t = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  return { content: [{ type: 'text', text: redact(t) }] };
}

export function error(message) {
  return { content: [{ type: 'text', text: `Error: ${redact(message)}` }], isError: true };
}

// Envuelve un handler para que cualquier excepción vuelva como error legible.
export function safe(handler) {
  return async (args, extra) => {
    try {
      return await handler(args ?? {}, extra);
    } catch (e) {
      return error(e?.message || String(e));
    }
  };
}

export function needsConfirm(what) {
  return error(
    `Esta acción es destructiva o cambia la configuración: ${what}.\n` +
    'Muéstrale al usuario exactamente lo que se va a hacer y, si lo aprueba en el chat, repite la llamada con confirm: true. ' +
    'No pongas confirm: true por tu cuenta.'
  );
}
