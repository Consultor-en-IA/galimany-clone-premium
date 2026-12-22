<?php
if (!defined('ABSPATH')) {
    exit;
}

final class MCP_Security {
    const CAPABILITY = 'manage_options';
    const NONCE_ACTION = 'mcp_admin_action';
    const MAX_JOB_AGE = 43200; // 12 horas.
    const MAX_STATE_BYTES = 2097152; // 2 MB.
    const MAX_WARNINGS = 100;

    public static function bootstrap(): void {
        add_action('admin_post_mcp_download_backup', [__CLASS__, 'download_backup']);
        add_action('admin_post_mcp_delete_backup', [__CLASS__, 'delete_backup']);
    }

    public static function activate(): void {
        MCP_Guard::assert_private(self::backup_dir());
        MCP_Guard::assert_private(self::work_dir());
        MCP_Guard::secure_legacy_storage();
        self::ensure_private_dir(self::backup_dir());
        self::ensure_private_dir(self::work_dir());
    }

    public static function backup_dir(): string {
        if (defined('MCP_BACKUP_DIR') && MCP_BACKUP_DIR) {
            return rtrim(wp_normalize_path((string) MCP_BACKUP_DIR), '/');
        }
        return MCP_Guard::private_base();
    }

    public static function work_dir(): string {
        return MCP_Guard::private_base(true);
    }

    public static function ensure_private_dir(string $dir): bool {
        if ($dir === '') {
            return false;
        }
        if (!is_dir($dir) && !wp_mkdir_p($dir)) {
            return false;
        }

        @chmod($dir, 0700);

        $files = [
            'index.php' => "<?php\nhttp_response_code(403);\nexit;\n",
            '.htaccess' => "Options -Indexes\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n",
            'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><security><authorization><remove users=\"*\" roles=\"\" verbs=\"\"/><add accessType=\"Deny\" users=\"*\"/></authorization></security></system.webServer></configuration>\n",
        ];

        foreach ($files as $name => $contents) {
            $path = $dir . '/' . $name;
            if (!file_exists($path)) {
                $written = @file_put_contents($path, $contents, LOCK_EX);
                if ($written !== false) {
                    @chmod($path, 0600);
                }
            }
        }

        return is_dir($dir) && is_writable($dir);
    }

    public static function require_admin_ajax(): void {
        if (!current_user_can(self::CAPABILITY)) {
            wp_send_json_error(['message' => 'No tienes permisos suficientes.'], 403);
        }
        check_ajax_referer(self::NONCE_ACTION, 'nonce');
    }

    public static function safe_job_id(string $job): string {
        return preg_match('/^[a-f0-9]{32}$/', $job) ? $job : '';
    }

    public static function job_dir(string $job): string {
        $job = self::safe_job_id($job);
        return $job ? self::work_dir() . '/' . $job : '';
    }

    public static function state_path(string $job): string {
        $dir = self::job_dir($job);
        return $dir ? $dir . '/state.json' : '';
    }

    public static function read_state(string $job): array {
        $path = self::state_path($job);
        if (!$path || !is_file($path) || !is_readable($path)) {
            return [];
        }
        $size = @filesize($path);
        if ($size !== false && $size > self::MAX_STATE_BYTES) {
            return [];
        }
        $raw = @file_get_contents($path, false, null, 0, self::MAX_STATE_BYTES + 1);
        if (!is_string($raw) || strlen($raw) > self::MAX_STATE_BYTES) {
            return [];
        }
        $state = json_decode($raw, true);
        return is_array($state) ? $state : [];
    }

    public static function write_state(string $job, array $state): bool {
        $dir = self::job_dir($job);
        if (!$dir || !self::ensure_private_dir($dir)) {
            return false;
        }

        $state['updated_at'] = time();
        $json = wp_json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json) || strlen($json) > self::MAX_STATE_BYTES) {
            return false;
        }

        $path = self::state_path($job);
        $tmp = $path . '.tmp-' . substr(self::new_token(), 0, 12);
        $ok = @file_put_contents($tmp, $json, LOCK_EX);
        if ($ok === false) {
            @unlink($tmp);
            return false;
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            return false;
        }
        @chmod($path, 0600);
        @touch($dir);
        return true;
    }

    public static function new_job_id(): string {
        try {
            return bin2hex(random_bytes(16));
        } catch (Throwable $e) {
            return md5(wp_generate_uuid4() . microtime(true) . wp_salt('auth'));
        }
    }

    public static function new_token(): string {
        try {
            return bin2hex(random_bytes(32));
        } catch (Throwable $e) {
            return hash('sha256', wp_generate_uuid4() . wp_salt('auth') . microtime(true));
        }
    }

    public static function token_hash(string $token): string {
        return hash_hmac('sha256', $token, wp_salt('secure_auth'));
    }

    public static function validate_job_token(string $job, string $token, ?array $state = null): bool {
        if (!self::safe_job_id($job) || strlen($token) < 32) {
            return false;
        }
        $state = $state ?: self::read_state($job);
        if (!$state || empty($state['token_hash']) || empty($state['created_at'])) {
            return false;
        }
        $last_activity = (int) ($state['updated_at'] ?? $state['created_at']);
        if ((time() - $last_activity) > self::MAX_JOB_AGE && !(($state['type'] ?? '') === 'restore' && !in_array($state['phase'] ?? '', ['done', 'released'], true))) {
            return false;
        }
        return hash_equals((string) $state['token_hash'], self::token_hash($token));
    }

    public static function acquire_job_lock(string $job) {
        $dir = self::job_dir($job);
        if (!$dir || !self::ensure_private_dir($dir)) {
            return false;
        }
        $fp = @fopen($dir . '/job.lock', 'c');
        if (!$fp) {
            return false;
        }
        if (!@flock($fp, LOCK_EX | LOCK_NB)) {
            fclose($fp);
            return false;
        }
        return $fp;
    }

    public static function release_job_lock($fp): void {
        if (is_resource($fp)) {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    public static function add_warning(array &$state, string $message): void {
        if (!isset($state['warnings']) || !is_array($state['warnings'])) {
            $state['warnings'] = [];
        }
        if (count($state['warnings']) >= self::MAX_WARNINGS) {
            return;
        }
        if (!in_array($message, $state['warnings'], true)) {
            $state['warnings'][] = $message;
        }
    }

    public static function normalize_relative_path(string $path): string {
        $path = str_replace('\\', '/', $path);
        $path = preg_replace('#/+#', '/', $path);
        return ltrim((string) $path, '/');
    }

    public static function is_safe_relative_path(string $path): bool {
        if ($path === '' || strpos($path, "\0") !== false) {
            return false;
        }
        $raw = str_replace('\\', '/', $path);
        if (strpos($raw, '/') === 0 || preg_match('#^[A-Za-z]:/#', $raw)) {
            return false;
        }
        $path = self::normalize_relative_path($raw);
        if ($path === '' || $path === '..' || strpos($path, '../') !== false || preg_match('#^[A-Za-z]:/#', $path)) {
            return false;
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return false;
            }
        }
        return true;
    }

    public static function path_is_within(string $path, string $base): bool {
        $path = rtrim(wp_normalize_path($path), '/');
        $base = rtrim(wp_normalize_path($base), '/');
        if (PHP_OS_FAMILY === 'Windows') { $path = strtolower($path); $base = strtolower($base); }
        return $path === $base || strpos($path . '/', $base . '/') === 0;
    }

    public static function target_path_is_safe(string $target, string $base): bool {
        $target = wp_normalize_path($target);
        $base = rtrim(wp_normalize_path($base), '/');
        if (!self::path_is_within($target, $base)) {
            return false;
        }

        $relative = ltrim(substr($target, strlen($base)), '/');
        if ($relative === '' || !self::is_safe_relative_path($relative)) {
            return false;
        }

        $cursor = $base;
        $segments = explode('/', $relative);
        array_pop($segments); // El archivo final puede no existir todavía.
        foreach ($segments as $segment) {
            $cursor .= '/' . $segment;
            if (is_link($cursor)) {
                return false;
            }
            if (file_exists($cursor)) {
                $real = @realpath($cursor);
                if ($real && !self::path_is_within($real, $base)) {
                    return false;
                }
            }
        }
        return !is_link($target);
    }

    public static function list_backups(): array {
        self::ensure_private_dir(self::backup_dir());
        $items = [];
        $files = glob(self::backup_dir() . '/*.mcp.zip') ?: [];
        foreach ($files as $file) {
            if (!is_file($file)) {
                continue;
            }
            $items[] = [
                'name' => basename($file),
                'path' => $file,
                'size' => (int) (@filesize($file) ?: 0),
                'mtime' => (int) (@filemtime($file) ?: 0),
            ];
        }
        usort($items, static fn($a, $b) => $b['mtime'] <=> $a['mtime']);
        return $items;
    }

    public static function safe_backup_path(string $name): string {
        $name = (string) wp_unslash($name);
        if ($name !== wp_basename($name) || strpos($name, '\\') !== false || preg_match('/[\x00-\x1f]/', $name)) { return ''; }
        if (!preg_match('/\.mcp\.zip$/i', $name)) {
            return '';
        }
        $path = self::backup_dir() . '/' . $name;
        $real_dir = realpath(self::backup_dir());
        $real_file = realpath($path);
        if (!$real_dir || !$real_file || !is_file($real_file) || is_link($path) || !self::path_is_within($real_file, $real_dir)) {
            return '';
        }
        return $real_file;
    }

    public static function download_backup(): void {
        if (!current_user_can(self::CAPABILITY)) {
            wp_die('No autorizado.', 'No autorizado', ['response' => 403]);
        }
        check_admin_referer('mcp_download_backup');
        $path = self::safe_backup_path((string) ($_GET['file'] ?? ''));
        if (!$path || !is_readable($path)) {
            wp_die('Archivo no válido.', 'No encontrado', ['response' => 404]);
        }

        while (ob_get_level()) {
            @ob_end_clean();
        }
        nocache_headers();
        header('X-Content-Type-Options: nosniff');
        header('Content-Type: application/zip');
        $filename = basename($path);
        header('Content-Disposition: attachment; filename="' . str_replace('"', '', $filename) . '"; filename*=UTF-8\'\'' . rawurlencode($filename));
        $size = @filesize($path);
        if ($size !== false) {
            header('Content-Length: ' . (string) $size);
        }
        header('Content-Transfer-Encoding: binary');

        $fp = @fopen($path, 'rb');
        if (!$fp) {
            wp_die('No se pudo abrir el archivo.', 'Error', ['response' => 500]);
        }
        @set_time_limit(0);
        // Stream through the SAPI without repeatedly forcing socket flushes.
        fpassthru($fp);
        fclose($fp);
        exit;
    }

    public static function delete_backup(): void {
        if (!current_user_can(self::CAPABILITY)) {
            wp_die('No autorizado.', 'No autorizado', ['response' => 403]);
        }
        check_admin_referer('mcp_delete_backup');
        $path = self::safe_backup_path((string) ($_GET['file'] ?? ''));
        if ($path && is_file($path)) {
            @unlink($path);
        }
        wp_safe_redirect(admin_url('tools.php?page=' . MCP_ADMIN_SLUG));
        exit;
    }

    public static function rrmdir(string $dir): void {
        if (!is_dir($dir) || is_link($dir)) {
            if (is_link($dir)) {
                @unlink($dir);
            }
            return;
        }
        try {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($it as $file) {
                $path = $file->getPathname();
                if ($file->isDir() && !$file->isLink()) {
                    @rmdir($path);
                } else {
                    @unlink($path);
                }
            }
        } catch (Throwable $e) {
            // Mejor esfuerzo de limpieza; no debe romper la web.
        }
        @rmdir($dir);
    }

    public static function clean_old_jobs(): void {
        self::ensure_private_dir(self::work_dir());
        $dirs = glob(self::work_dir() . '/*', GLOB_ONLYDIR) ?: [];
        foreach ($dirs as $dir) {
            $job = basename($dir);
            if (!self::safe_job_id($job)) {
                continue;
            }
            $state = self::read_state($job);
            $last = (int) ($state['updated_at'] ?? $state['created_at'] ?? (@filemtime($dir) ?: time()));
            if (($state['type'] ?? '') === 'restore' && !in_array($state['phase'] ?? '', ['done', 'released'], true)) { continue; }
            if ((time() - $last) > self::MAX_JOB_AGE) {
                self::cleanup_expired_restore_artifacts($state);
                self::rrmdir($dir);
            }
        }
    }

    private static function cleanup_expired_restore_artifacts(array $state): void {
        if (($state['type'] ?? '') !== 'restore') {
            return;
        }

        $mu = isset($state['recovery_mu']) ? wp_normalize_path((string) $state['recovery_mu']) : '';
        $mu_dir = defined('WPMU_PLUGIN_DIR') ? wp_normalize_path(WPMU_PLUGIN_DIR) : wp_normalize_path(WP_CONTENT_DIR . '/mu-plugins');
        if ($mu !== '' && (strpos(basename($mu), 'galimany-clone-recovery-') === 0 || strpos(basename($mu), 'meridian-clone-recovery-') === 0) && self::path_is_within($mu, $mu_dir) && is_file($mu)) {
            @unlink($mu);
        }

        $theme = isset($state['recovery_theme']) ? wp_normalize_path((string) $state['recovery_theme']) : '';
        $themes_dir = wp_normalize_path(WP_CONTENT_DIR . '/themes');
        if ($theme !== '' && strpos(basename($theme), 'mcp-recovery-') === 0 && self::path_is_within($theme, $themes_dir) && is_dir($theme)) {
            self::rrmdir($theme);
        }

        // Si nunca se activó la nueva base de datos, las tablas mcpstg_* son descartables.
        if (empty($state['swapped']) && !empty($state['table_map']) && is_array($state['table_map'])) {
            global $wpdb;
            foreach ($state['table_map'] as $meta) {
                $table = is_array($meta) ? (string) ($meta['staging'] ?? '') : '';
                if (!preg_match('/^mcpstg_[a-f0-9]{32}_[0-9]+$/', $table)) {
                    continue;
                }
                $wpdb->query('DROP TABLE IF EXISTS `' . str_replace('`', '``', $table) . '`');
            }
        }
    }

    public static function php_size_to_bytes(string $value): int {
        $value = trim($value);
        if ($value === '' || $value === '-1') {
            return PHP_INT_MAX;
        }
        $unit = strtolower(substr($value, -1));
        $n = (float) $value;
        switch ($unit) {
            case 'g': $n *= 1024;
            case 'm': $n *= 1024;
            case 'k': $n *= 1024;
        }
        return (int) min($n, PHP_INT_MAX);
    }
}
