# lab-ssh-mcp

MCP para administrar por SSH las 3 VMs del laboratorio desde Claude Code: red, firewall, netplan, servicios, archivos y verificación completa.

**No hace falta abrir ningún puerto nuevo**: usa el SSH (puerto 22) que ya está permitido desde la red Host-Only y tu clave `id_ed25519`.

## Instalación (Windows, PowerShell)

```powershell
mkdir C:\mcp -Force
Expand-Archive $env:USERPROFILE\Downloads\lab-ssh-mcp.zip -DestinationPath C:\mcp
cd C:\mcp\lab-ssh-mcp
npm install
```

Requiere Node.js 20 o superior (ya lo tienes para el proyecto).

## Permiso de sudo

Las herramientas de red, firewall y servicios necesitan `sudo`. Elige una opción:

**A (recomendada):** guarda la contraseña de `estudiante` como variable de usuario en Windows. El MCP la usa con `sudo -S` y nunca la muestra:
```powershell
setx LAB_SUDO_PASSWORD "tu_contraseña_de_estudiante"
```
(Cierra y vuelve a abrir la terminal después de `setx`.)

**B:** sudo sin contraseña en cada VM (más cómodo, menos seguro):
```bash
echo 'estudiante ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/estudiante-mcp
sudo chmod 440 /etc/sudoers.d/estudiante-mcp
```

## Configurar en Claude Code

Copia el bloque de `mcp.json.ejemplo` dentro del `.mcp.json` de la raíz de tu proyecto (`C:\proyectos\lab-microservicios\.mcp.json`). Al abrir `claude`, te pedirá aprobar el servidor. Comprueba con `claude mcp list` o `/mcp`.

Las contraseñas no se escriben en `.mcp.json`: se guardan como variables de usuario de Windows (`setx`) y el archivo las referencia con `${VAR}`.

| Variable | Valor |
|---|---|
| `LAB_SUDO_PASSWORD` | Opción A de arriba |
| `LAB_ALLOWED_NETWORK` | Prefijo de IPs permitidas, por defecto `192.168.56.` |

Variables comunes a los MCP que usan SSH: `LAB_HOST_BACKEND` (192.168.56.10), `LAB_HOST_REDIS` (.11), `LAB_HOST_POSTGRES` (.12), `LAB_SSH_USER` (estudiante), `LAB_SSH_KEY` (por defecto `%USERPROFILE%\.ssh\id_ed25519`, la clave que ya creaste en la guía).

## Herramientas

| Herramienta | Qué hace |
|---|---|
| `lab_hosts` | Estado de las 3 VMs (hostname, uptime, RAM, disco) |
| `lab_verify` | Chequeo completo: SSH, servicios, firewall (el host NO llega a 6379/5432; la VM 1 sí) |
| `ssh_exec` | Ejecuta un comando (con sudo opcional) |
| `system_info` | SO, CPU, RAM, disco, procesos, puertos |
| `network_info` | Interfaces, rutas, DNS, netplan, puertos con proceso |
| `port_check` | Prueba un puerto desde Windows o desde una VM |
| `firewall_status` / `firewall_rule` | Ver y cambiar reglas de ufw |
| `netplan_write` | Escribe y valida netplan (con respaldo) y opcionalmente aplica |
| `service_control` | status/start/stop/restart/enable/disable/logs de systemd |
| `ssh_read_file` / `ssh_write_file` | Leer y editar archivos (respaldo `.bak-<fecha>`, conserva permisos) |
| `ssh_upload` / `ssh_download` | Copiar archivos entre Windows y las VMs |

## Seguridad

- Solo acepta los alias `backend`, `redis`, `postgres` (o `vm1/vm2/vm3`) o IPv4 completas `192.168.56.x`.
- Reboot, cualquier `rm -r`, cambios de firewall, `systemctl stop`, `netplan apply`, `DROP`, `FLUSHALL`... exigen `confirm: true`: Claude debe mostrarte la acción y esperar tu aprobación.
- Todo cambio de firewall exige confirmación.

## Ejemplos de prompts

- "Usa lab_verify y dime si el laboratorio está listo para la demo."
- "Muéstrame el firewall de la VM de Redis y explícame cada regla."
- "Revisa los logs de postgresql en la VM 3 de los últimos 10 minutos."
- "Agrega en pg_hba.conf de la VM 3 una línea para materias_db desde la VM 1 y recarga PostgreSQL."

## Seguridad común (v1.1.0)

- **La protección real es la aprobación de Claude Code.** Las listas de comandos peligrosos y el parámetro `confirm` son una ayuda: Claude solo debe poner `confirm: true` cuando tú lo apruebas en el chat. No actives la aprobación automática para estos MCP.
- **Secretos ocultos en las respuestas:** contraseñas, URLs con credenciales (`redis://:clave@...`), `requirepass`, JWT, hashes y claves privadas salen como `***`. Solo para depurar en el laboratorio: `LAB_REVEAL_SECRETS=1`.
- `src/lib/util.js` es idéntico en los 5 MCP (y `src/lib/ssh.js` en los 4 que usan SSH). Si corriges uno, copia el archivo a los demás.
- **Huella SSH de las VMs:** la primera conexión guarda la huella de cada VM en `%USERPROFILE%\.lab-mcp\known_hosts.json`; si luego cambia, el MCP se niega a conectar (posible suplantación). Si reinstalaste una VM, borra su línea de ese archivo. También puedes fijarlas con `LAB_SSH_FINGERPRINTS=192.168.56.10=SHA256:...,192.168.56.11=SHA256:...` (las ves con `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` en cada VM).
- Solo se aceptan los alias o **IPv4 completas** de la red del laboratorio (ya no pasa `192.168.56.1.otro-dominio.com`).
- Un comando que muere por una señal ya no se reporta como éxito.

### Cambios de lab-ssh en v1.1.0
- `lab_verify` ya no da falsos positivos: antes "inactive" contaba como activo. PostgreSQL se comprueba con `pg_isready`, porque en Ubuntu `postgresql.service` sale "active" aunque el clúster esté caído.
- `ssh_exec` pide confirmación para cualquier `rm -r`, cualquier cambio de `ufw`/`iptables`, usuarios, `kill`, escribir en `/etc`, `| sh`, `base64 -d`, `eval` y claves SSH.
- `ssh_read_file` pide confirmación para `.env`, claves, `/etc/shadow` y similares. `ssh_write_file` la pide fuera de `/tmp` y `/home`. `~/` ahora se expande bien.
- `ssh_upload` / `ssh_download` sin confirmación solo trabajan dentro de `LAB_PROJECT_ROOT` o de `LAB_TRANSFER_DIRS` (varias carpetas separadas por `;`).
