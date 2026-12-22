<?php
if (!defined('ABSPATH')) {
    exit;
}

final class MCP_Admin {
    public static function bootstrap(): void {
        add_action('admin_menu', [__CLASS__, 'menu']);
        add_action('admin_enqueue_scripts', [__CLASS__, 'assets']);
        add_filter('plugin_action_links_' . MCP_BASENAME, [__CLASS__, 'action_links']);
    }

    public static function menu(): void {
        add_management_page(
            'Galimany Clone Premium',
            'Galimany Clone',
            MCP_Security::CAPABILITY,
            MCP_ADMIN_SLUG,
            [__CLASS__, 'render']
        );
    }

    public static function action_links(array $links): array {
        array_unshift($links, '<a href="' . esc_url(admin_url('tools.php?page=' . MCP_ADMIN_SLUG)) . '">Abrir</a>');
        return $links;
    }

    public static function assets(string $hook): void {
        if ($hook !== 'tools_page_' . MCP_ADMIN_SLUG) {
            return;
        }
        wp_enqueue_style('mcp-admin', MCP_URL . 'assets/admin.css', [], MCP_VERSION);
        wp_enqueue_script('mcp-admin', MCP_URL . 'assets/admin.js', ['jquery'], MCP_VERSION, true);
        wp_localize_script('mcp-admin', 'MCP_DATA', [
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce(MCP_Security::NONCE_ACTION),
            'maxUpload' => wp_max_upload_size(),
            'maxUploadHuman' => size_format(wp_max_upload_size()),
        ]);
    }

    public static function render(): void {
        if (!current_user_can(MCP_Security::CAPABILITY)) {
            wp_die('No autorizado.');
        }
        $activate_error = '';
        try {
            MCP_Security::activate();
        } catch (Throwable $e) {
            $activate_error = $e->getMessage();
        }
        $backups = MCP_Security::list_backups();
        $aes = MCP_Backup::aes_supported();
        $free = @disk_free_space(MCP_Security::backup_dir());
        $backup_inside_webroot = MCP_Security::path_is_within(MCP_Security::backup_dir(), ABSPATH);
        $php_memory = ini_get('memory_limit') ?: 'desconocido';
        $max_exec = ini_get('max_execution_time');
        $max_exec_label = ((int) $max_exec === 0) ? 'Sin límite PHP' : ((int) $max_exec . ' s');
        ?>
        <div class="wrap mcp-wrap">
            <div class="mcp-hero">
                <div>
                    <span class="mcp-kicker">GALIMANY</span>
                    <h1>Clone Premium</h1>
                    <p>Copia, migración y clonación segura de WordPress con ZIP privado, AES-256 opcional, importación de base de datos por staging y adaptación segura del dominio.</p>
                </div>
                <div class="mcp-badge">v<?php echo esc_html(MCP_VERSION); ?></div>
            </div>

            <?php if ($activate_error !== ''): ?>
                <div class="notice notice-error inline"><p><strong>Configuración privada pendiente:</strong> <?php echo esc_html($activate_error); ?></p></div>
            <?php endif; ?>

            <?php if (is_multisite()): ?>
                <div class="notice notice-error inline"><p><strong>Multisite no compatible.</strong> El plugin se bloquea deliberadamente para evitar una restauración parcial o insegura.</p></div>
            <?php endif; ?>

            <div class="mcp-grid">
                <section class="mcp-card">
                    <div class="mcp-card-head"><span class="dashicons dashicons-database-export"></span><div><h2>Crear copia completa</h2><p>Archivos del sitio + tablas de WordPress + manifiesto de integridad.</p></div></div>
                    <div class="mcp-field mcp-check">
                        <label><input type="checkbox" id="mcp-encrypt" <?php checked($aes); ?> <?php disabled(!$aes); ?>> Cifrar ZIP con AES-256</label>
                        <small><?php echo $aes ? 'Recomendado. La contraseña no se guarda en WordPress ni en el ZIP.' : 'AES-256 no está disponible en este servidor.'; ?></small>
                    </div>
                    <div class="mcp-field" id="mcp-backup-password-wrap">
                        <label for="mcp-backup-password">Contraseña del ZIP</label>
                        <input type="password" id="mcp-backup-password" minlength="14" autocomplete="new-password" placeholder="Mínimo 14 caracteres">
                    </div>
                    <p class="description mcp-tip"><strong>Consistencia:</strong> para una copia lo más exacta posible, evita publicar, actualizar plugins o recibir pedidos mientras se genera el ZIP.</p>
                    <button class="button button-primary button-hero" id="mcp-backup-start" <?php disabled(is_multisite()); ?>>Crear copia ahora</button>
                    <div class="mcp-progress-wrap" id="mcp-backup-progress-wrap" hidden>
                        <div class="mcp-progress"><span id="mcp-backup-progress"></span></div>
                        <p id="mcp-backup-status">Preparando…</p>
                    </div>
                    <div id="mcp-backup-result" aria-live="polite"></div>
                </section>

                <section class="mcp-card mcp-danger-card">
                    <div class="mcp-card-head"><span class="dashicons dashicons-image-rotate"></span><div><h2>Restaurar / clonar</h2><p>Prepara la nueva base de datos sin borrar la activa y la intercambia al final.</p></div></div>
                    <div class="mcp-warning"><strong>Operación destructiva.</strong> Se reemplazarán los datos y el contenido del destino. Por seguridad se conservan <code>wp-config.php</code>, reglas del servidor, drop-ins de entorno, este plugin y el núcleo WordPress instalado en el destino.</div>
                    <div class="mcp-tabs" role="tablist">
                        <button type="button" class="mcp-tab is-active" data-mode="upload">Subir ZIP</button>
                        <button type="button" class="mcp-tab" data-mode="server">Usar copia del servidor</button>
                    </div>
                    <div id="mcp-mode-upload">
                        <div class="mcp-field"><label for="mcp-restore-file">Archivo de copia</label><input type="file" id="mcp-restore-file" accept=".zip,.mcp.zip"><small>Límite PHP actual: <?php echo esc_html(size_format(wp_max_upload_size())); ?>. Para copias mayores, súbelas por FTP/SFTP a la carpeta privada y usa la otra pestaña.</small></div>
                    </div>
                    <div id="mcp-mode-server" hidden>
                        <div class="mcp-field"><label for="mcp-server-file">Copia disponible</label><select id="mcp-server-file"><option value="">Selecciona…</option><?php foreach ($backups as $b): ?><option value="<?php echo esc_attr($b['name']); ?>"><?php echo esc_html($b['name'] . ' · ' . size_format($b['size'])); ?></option><?php endforeach; ?></select></div>
                        <small>Ruta privada: <code><?php echo esc_html(MCP_Security::backup_dir()); ?></code></small>
                    </div>
                    <div class="mcp-field"><label for="mcp-restore-password">Contraseña del ZIP</label><input type="password" id="mcp-restore-password" autocomplete="current-password" placeholder="Déjala vacía si no está cifrado"></div>
                    <div class="mcp-field mcp-check mcp-prune-box">
                        <label><input type="checkbox" id="mcp-prune" checked> Clon exacto de archivos</label>
                        <small>Elimina del destino archivos que no existen en el origen, excepto núcleo de WordPress y archivos de entorno protegidos. Desmárcalo si quieres conservar archivos adicionales del destino.</small>
                    </div>
                    <div class="mcp-field"><label for="mcp-confirm">Confirmación</label><input type="text" id="mcp-confirm" autocomplete="off" placeholder="Escribe CLONAR"><small>Durante el proceso se activa un modo de recuperación temporal que mantiene disponible el motor de clonación aunque cambien usuarios, plugins o base de datos.</small></div>
                    <p><button type="button" class="button" id="mcp-restore-resume">Recuperar restauración pendiente</button></p>
                    <button class="button button-secondary button-hero mcp-danger" id="mcp-restore-start" <?php disabled(is_multisite()); ?>>Restaurar y clonar</button>
                    <div class="mcp-progress-wrap" id="mcp-restore-progress-wrap" hidden>
                        <div class="mcp-progress"><span id="mcp-restore-progress"></span></div>
                        <p id="mcp-restore-status">Preparando…</p>
                    </div>
                    <div id="mcp-restore-result" aria-live="polite"></div>
                </section>
            </div>

            <section class="mcp-card mcp-wide">
                <div class="mcp-card-head"><span class="dashicons dashicons-shield-alt"></span><div><h2>Estado y seguridad</h2><p>Preflight del servidor antes de trabajar con copias.</p></div></div>
                <div class="mcp-status-grid">
                    <?php self::status('ZipArchive', class_exists('ZipArchive'), class_exists('ZipArchive') ? 'Disponible' : 'No disponible'); ?>
                    <?php self::status('Cifrado AES-256', $aes, $aes ? 'Disponible' : 'No disponible'); ?>
                    <?php self::status('Carpeta privada', is_writable(MCP_Security::backup_dir()), is_writable(MCP_Security::backup_dir()) ? 'Escribible' : 'Sin permisos'); ?>
                    <?php self::status('Espacio libre', $free === false || $free > 0, $free === false ? 'No medible' : size_format($free)); ?>
                    <?php self::status('HTTPS', is_ssl(), is_ssl() ? 'Activo' : 'No detectado'); ?>
                    <?php self::status('Memoria PHP', true, $php_memory); ?>
                    <?php self::status('Tiempo PHP', true, $max_exec_label); ?>
                    <?php self::status('Modo', !is_multisite(), is_multisite() ? 'Multisite bloqueado' : 'Sitio único'); ?>
                    <?php self::status('Ruta de copias', true, MCP_Security::backup_dir()); ?>
                    <?php self::status('Webroot', !$backup_inside_webroot, $backup_inside_webroot ? 'Dentro del webroot' : 'Fuera del webroot'); ?>
                </div>
                <?php if ($backup_inside_webroot): ?>
                    <p class="description mcp-security-note"><strong>Recomendación:</strong> la carpeta incluye bloqueo para Apache/IIS, pero en Nginx la protección máxima es definir <code>MCP_BACKUP_DIR</code> en <code>wp-config.php</code> apuntando a una ruta escribible fuera del document root.</p>
                <?php else: ?>
                    <p class="description mcp-security-note">La carpeta de copias está fuera del webroot: es la configuración más segura.</p>
                <?php endif; ?>
            </section>

            <section class="mcp-card mcp-wide">
                <div class="mcp-card-head"><span class="dashicons dashicons-archive"></span><div><h2>Copias almacenadas</h2><p>Se conservan automáticamente las 5 copias más recientes.</p></div></div>
                <?php if (!$backups): ?>
                    <p>No hay copias todavía.</p>
                <?php else: ?>
                    <div class="mcp-table-wrap"><table class="widefat striped"><thead><tr><th>Archivo</th><th>Fecha</th><th>Tamaño</th><th></th></tr></thead><tbody>
                    <?php foreach ($backups as $b):
                        $download = wp_nonce_url(admin_url('admin-post.php?action=mcp_download_backup&file=' . rawurlencode($b['name'])), 'mcp_download_backup');
                        $delete = wp_nonce_url(admin_url('admin-post.php?action=mcp_delete_backup&file=' . rawurlencode($b['name'])), 'mcp_delete_backup');
                    ?>
                        <tr><td><code><?php echo esc_html($b['name']); ?></code></td><td><?php echo esc_html(wp_date('d/m/Y H:i', $b['mtime'])); ?></td><td><?php echo esc_html(size_format($b['size'])); ?></td><td class="mcp-actions"><a class="button" href="<?php echo esc_url($download); ?>">Descargar</a> <a class="button-link-delete" href="<?php echo esc_url($delete); ?>" onclick="return confirm('¿Eliminar esta copia?');">Eliminar</a></td></tr>
                    <?php endforeach; ?>
                    </tbody></table></div>
                <?php endif; ?>
            </section>
        </div>
        <?php
    }

    private static function status(string $label, bool $ok, string $value): void {
        echo '<div class="mcp-status"><span class="mcp-dot ' . ($ok ? 'ok' : 'bad') . '"></span><div><strong>' . esc_html($label) . '</strong><span>' . esc_html($value) . '</span></div></div>';
    }
}
