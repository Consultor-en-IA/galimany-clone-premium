<?php
/**
 * Plugin Name: Galimany Clone Premium
 * Plugin URI: https://meridianset.com/
 * Description: Copia, migración y clonación segura entre instalaciones WordPress. Incluye archivos, base de datos por staging, ZIP privado, AES-256 opcional, verificación de integridad y adaptación segura de dominio y datos serializados.
 * Version: 2.1.0
 * Author: Francesc Galimany
 * Author URI: https://meridianset.com/
 * Requires at least: 6.0
 * Requires PHP: 8.1
 * Text Domain: galimany-clone-premium
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('MCP_VERSION')) {
    define('MCP_VERSION', '2.1.0');
    define('MCP_FILE', __FILE__);
    define('MCP_DIR', plugin_dir_path(__FILE__));
    define('MCP_URL', plugin_dir_url(__FILE__));
    define('MCP_BASENAME', plugin_basename(__FILE__));
    define('MCP_ADMIN_SLUG', 'galimany-clone-premium');

    require_once MCP_DIR . 'includes/class-mcp-guard.php';
    require_once MCP_DIR . 'includes/class-mcp-security.php';
    require_once MCP_DIR . 'includes/class-mcp-backup.php';
    require_once MCP_DIR . 'includes/class-mcp-restore.php';
    require_once MCP_DIR . 'includes/class-mcp-admin.php';

    register_activation_hook(__FILE__, ['MCP_Security', 'activate']);

    add_action('plugins_loaded', static function () {
        MCP_Security::bootstrap();
        MCP_Backup::bootstrap();
        MCP_Restore::bootstrap();
        MCP_Admin::bootstrap();
    });
}
