=== Galimany Clone Premium ===
Contributors: francescgaly
Tags: backup, migration, clone, aes-256, staging, recovery
Requires at least: 6.0
Tested up to: 6.8
Requires PHP: 8.1
Stable tag: 2.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Copia, migración y clonación segura entre instalaciones WordPress de sitio único: almacenamiento privado fuera del webroot, cifrado AES-256 opcional, manifiesto SHA-256 por archivo e intercambio de base de datos por staging.

== Installation ==

1. Sube la carpeta `galimany-clone-premium` a `/wp-content/plugins/` o instala el ZIP desde **Plugins > Añadir plugin > Subir plugin**.
2. Activa **Galimany Clone Premium**.
3. Abre **Herramientas > Galimany Clone**.

== Flujo recomendado ==

* **Origen:** crea la copia con AES-256 activado (contraseña de 14+ caracteres), evita escrituras durante la generación y descarga el `.mcp.zip`.
* **Destino:** instala WordPress (igual o más reciente que el origen) y Galimany Clone Premium, sube el ZIP o colócalo por SFTP/FTP en la carpeta privada, introduce la contraseña, escribe `CLONAR` y ejecuta la restauración.

== Seguridad y protecciones ==

* Almacenamiento privado fuera de `ABSPATH` y `DOCUMENT_ROOT` (`galimany-clone-private-<id>`). Si el hosting lo requiere, define `MCP_BACKUP_DIR` en `wp-config.php`.
* Descarga autenticada por PHP (`manage_options` + nonce).
* Inventario SHA-256 por archivo y validación estricta de SQL antes de modificar el destino.
* Importación de base de datos en tablas staging con intercambio final mediante `RENAME TABLE`.
* MU-plugin y tema temporal de recuperación (HTTP 503 durante la restauración).
* Conserva `wp-config.php`, `.htaccess`, `web.config`, `.user.ini`, `php.ini`, drop-ins de entorno, núcleo WordPress del destino y la propia instalación del plugin.
* Bloquea rutas ZIP inseguras, symlinks y excluye `wp-config.php`, `.env`, claves, logs y cachés.
* Compatible con copias anteriores creadas en formato `meridian-clone-premium` v2.

== Limitaciones operativas ==

* PHP 8.1+, extensión `ZipArchive` y WordPress de sitio único (no compatible con Multisite, vistas, triggers ni tablas no transaccionales).
* Tablas del prefijo deben ser InnoDB con clave primaria para migrar URLs.
* `WP_CONTENT_DIR` debe residir dentro de `ABSPATH`.
* Archivos limitados por defecto a 64 MiB (`MCP_MAX_FILE_BYTES`).
* Serialización anidada limitada a 64 niveles.
* Mantén siempre copias externas independientes antes de restaurar o clonar.

== Changelog ==

= 2.1.0 =
* Renombrado y unificación de marca a Galimany Clone Premium (`MCP_ADMIN_SLUG`, `galimany-clone-private-<id>`, formato `galimany-clone-premium` con compatibilidad de lectura para copias previas `meridian-clone-premium`).
* Manejo seguro de errores de validación de almacenamiento privado en la pantalla de administración.
* Almacenamiento privado, descarga autenticada, inventario SHA-256 por archivo, validación SQL restringida, checkpoints transaccionales de importación, rollback de archivos/tablas y sustitución segura de URLs y datos serializados.
