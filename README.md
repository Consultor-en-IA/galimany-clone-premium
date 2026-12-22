# Galimany Clone Premium

![WordPress](https://img.shields.io/badge/WordPress-6.0%20--%206.8-21759b?logo=wordpress&logoColor=white)
![PHP](https://img.shields.io/badge/PHP-8.1%2B-777bb4?logo=php&logoColor=white)
![Version](https://img.shields.io/badge/Version-2.1.0-success)
![License](https://img.shields.io/badge/License-GPL--2.0--or--later-blue)
![Website](https://img.shields.io/badge/Website-meridianset.com-0f172a)

[English](#english) · [Español](#español)

![Galimany Clone Premium — Admin Interface](docs/clone-panel.png)
*Tools > Galimany Clone — AES-256 encrypted backups, InnoDB staging swap & server security preflight.*

---

## English

**Galimany Clone Premium** is a security-focused WordPress backup, migration, and cloning plugin for single-site installations. It pairs **out-of-webroot private storage**, optional **AES-256 ZIP encryption**, **per-file SHA-256 verification**, and **InnoDB staging-table swaps** with a dedicated recovery mode that protects the destination site during restores.

> **Note:** Cloning and restoring are destructive operations and no backup tool guarantees 100% data safety under every hosting failure; always keep independent off-site backups and pause site writes during export.

### Key Features

- **Out-of-Webroot Private Storage**
  - Backups are stored outside `ABSPATH` and `DOCUMENT_ROOT` (`galimany-clone-private-<id>`) and work files live inside PHP's temp directory.
  - Override with `define('MCP_BACKUP_DIR', '/private/path');` in `wp-config.php` when required by your hosting layout.
  - Downloads stream through authenticated PHP (`manage_options` + nonce).
- **Optional AES-256 Encryption & Strict Integrity Checks**
  - Encrypt `.mcp.zip` archives with **AES-256** (14+ char password never stored in WordPress or inside the ZIP).
  - Generates a **per-file SHA-256 manifest** plus `database.sql` SHA-256 verification; rejects unsafe ZIP paths, symlinks, and unverified archives.
  - Excludes `wp-config.php`, `.env`, private keys, logs, and cache directories automatically.
- **InnoDB Staging Database Swap**
  - SQL dumps are validated before touching the live database.
  - Imports into temporary staging tables with **transactional checkpoints** and performs an atomic **`RENAME TABLE`** swap only at the end.
  - Safe domain URL and PHP serialized data replacement (nested up to 64 levels; rejects unsafe `C:` objects).
- **Protected Recovery Mode**
  - Installs a temporary MU-plugin and minimal theme during restore, returning `HTTP 503` maintenance responses so the restore engine stays reachable even as plugins, themes, and database tables change.
  - Preserves destination `wp-config.php`, `.htaccess`, `web.config`, `.user.ini`, `php.ini`, environment drop-ins, WordPress core, and **Galimany Clone Premium** itself.
  - Includes browser-session recovery (`Recuperar restauración pendiente`) and rollback controls before commit.
- **Backward Compatibility**
  - Reads existing v2 `.mcp.zip` archives created under the previous `meridian-clone-premium` manifest format and migrates legacy storage directories outside the webroot.

### Deliberate Operational Limits

- Requires **PHP 8.1+**, `ZipArchive`, and a **single-site** WordPress installation (Multisite, views, triggers, and non-transactional tables are intentionally blocked).
- Tables using the WordPress prefix must be **InnoDB with primary keys** for safe URL migration.
- `WP_CONTENT_DIR` must reside inside `ABSPATH`.
- Default max single-file size is **64 MiB** (adjustable via `MCP_MAX_FILE_BYTES`).

### Installation

1. Upload the `galimany-clone-premium` folder to `wp-content/plugins/` (or install the release ZIP via **Plugins > Add New > Upload Plugin**).
2. Activate **Galimany Clone Premium**.
3. Open **Tools > Galimany Clone** to run server preflight checks, create backups, or restore/clone a site.

### Official Website & Support

For documentation, updates, and WordPress / AI consulting, visit **[meridianset.com](https://meridianset.com)**.

### License

This project is licensed under the **GNU General Public License v2.0 or later (`GPL-2.0-or-later`)** — see the [`LICENSE`](LICENSE) file for details.

---

## Español

**Galimany Clone Premium** es un plugin de copia de seguridad, migración y clonación segura para instalaciones WordPress de sitio único. Combina **almacenamiento privado fuera del webroot**, cifrado opcional **AES-256**, verificación **SHA-256 por archivo** e intercambio de base de datos mediante **tablas staging InnoDB**.

> **Aviso:** Clonar y restaurar son operaciones destructivas y ninguna herramienta garantiza seguridad absoluta ante cualquier fallo del hosting; mantén siempre copias externas independientes y evita escrituras durante la exportación.

### Características principales

- **Almacenamiento privado fuera del webroot:** guarda las copias en `galimany-clone-private-<id>` fuera de `ABSPATH` y `DOCUMENT_ROOT` (configurable con `MCP_BACKUP_DIR` en `wp-config.php`) con descargas autenticadas por PHP (`manage_options` + nonce).
- **Cifrado AES-256 e integridad SHA-256:** cifrado opcional con contraseña de 14+ caracteres (nunca almacenada), inventario SHA-256 por archivo y verificación de `database.sql`; bloquea rutas inseguras, symlinks y excluye `wp-config.php`, `.env`, claves, logs y cachés.
- **Base de datos por staging e intercambio final:** valida el SQL antes de tocar nada, importa en tablas temporales con checkpoints transaccionales y realiza el cambio mediante `RENAME TABLE` al final. Sustitución segura de URLs y datos serializados (hasta 64 niveles).
- **Modo de recuperación protegido:** MU-plugin y tema temporal (`HTTP 503`) que mantienen estable el motor durante la restauración; conserva `wp-config.php`, reglas del servidor, drop-ins, núcleo WordPress del destino y el propio plugin.
- **Compatibilidad con copias v2 previas:** sigue pudiendo restaurar archivos `.mcp.zip` con el formato anterior `meridian-clone-premium`.

### Limitaciones deliberadas

- PHP **8.1+**, `ZipArchive` y WordPress de **sitio único** (no admite Multisite, vistas, triggers ni tablas no transaccionales).
- Las tablas del prefijo deben ser **InnoDB con clave primaria** para migrar URLs.
- `WP_CONTENT_DIR` dentro de `ABSPATH`; tamaño máximo por archivo por defecto: **64 MiB** (`MCP_MAX_FILE_BYTES`).

### Instalación

1. Sube la carpeta `galimany-clone-premium` a `wp-content/plugins/` (o instala el ZIP desde **Plugins > Añadir plugin > Subir plugin**).
2. Activa **Galimany Clone Premium**.
3. Abre **Herramientas > Galimany Clone** para revisar el preflight del servidor, crear copias o restaurar/clonar.

### Web oficial y soporte

Para soporte, actualizaciones y consultoría WordPress / IA, visita **[meridianset.com](https://meridianset.com)**.

### Licencia

Este proyecto se distribuye bajo la licencia **GNU General Public License v2.0 or later (`GPL-2.0-or-later`)**. Consulta el archivo [`LICENSE`](LICENSE) para más detalles.

---

**Francesc Galimany** · [meridianset.com](https://meridianset.com) · 657 833 081
