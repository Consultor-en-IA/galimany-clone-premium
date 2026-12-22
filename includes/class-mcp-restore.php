<?php
if (!defined('ABSPATH')) {
    exit;
}

final class MCP_Restore {
    const FILES_PER_STEP = 70;
    const SQL_STATEMENTS_PER_STEP = 150;
    const REPLACE_ROWS_PER_STEP = 100;
    const PRUNE_FILES_PER_STEP = 120;
    const DROP_TABLES_PER_STEP = 25;
    const MAX_ZIP_ENTRIES = 500000;
    const MAX_PRUNE_INDEX_FILES = 150000;
    const MAX_SQL_LINE_BYTES = 67108864; // 64 MB por sentencia.
    const MAX_COMPRESSION_RATIO = 1000;

    public static function bootstrap(): void {
        add_action('wp_ajax_mcp_restore_start', [__CLASS__, 'ajax_start']);
        add_action('wp_ajax_mcp_restore_recover', [__CLASS__, 'ajax_recover']);
        add_action('wp_ajax_mcp_restore_step', [__CLASS__, 'ajax_step']);
        add_action('wp_ajax_nopriv_mcp_restore_step', [__CLASS__, 'ajax_step']);
        add_action('wp_ajax_mcp_restore_release', [__CLASS__, 'ajax_release']);
        add_action('wp_ajax_nopriv_mcp_restore_release', [__CLASS__, 'ajax_release']);
    }

    public static function ajax_recover(): void {
        MCP_Security::require_admin_ajax();
        foreach (glob(MCP_Security::work_dir() . '/*/state.json') ?: [] as $path) {
            $job = basename(dirname($path)); $state = MCP_Security::read_state($job);
            if (($state['type'] ?? '') !== 'restore' || in_array($state['phase'] ?? '', ['done', 'released'], true)) { continue; }
            $lock = MCP_Security::acquire_job_lock($job);
            if (!$lock) { wp_send_json_error(['message' => 'El trabajo sigue ejecutándose. Reintenta en unos segundos.'], 409); }
            try {
                $state = MCP_Security::read_state($job);
                $token = MCP_Security::new_token(); $state['token_hash'] = MCP_Security::token_hash($token);
                MCP_Guard::save($job, $state);
            } finally { MCP_Security::release_job_lock($lock); }
            wp_send_json_success(['job' => $job, 'token' => $token, 'phase' => $state['phase'], 'progress' => 1, 'message' => 'Restauración pendiente recuperada.']);
        }
        wp_send_json_error(['message' => 'No hay una restauración pendiente.']);
    }


    public static function ajax_start(): void {
        MCP_Security::require_admin_ajax();
        MCP_Guard::begin_operation();
        MCP_Security::clean_old_jobs();

        if (is_multisite()) {
            wp_send_json_error(['message' => 'Esta versión no restaura instalaciones Multisite.']);
        }
        if (!class_exists('ZipArchive')) {
            wp_send_json_error(['message' => 'El servidor no tiene activa la extensión PHP ZipArchive.']);
        }
        if (!MCP_Security::path_is_within(WP_CONTENT_DIR, ABSPATH)) {
            wp_send_json_error(['message' => 'WP_CONTENT_DIR está fuera de ABSPATH. La restauración se bloquea para no producir un clon incompleto.']);
        }

        $confirmed = isset($_POST['confirm']) ? strtoupper(trim((string) wp_unslash($_POST['confirm']))) : '';
        if ($confirmed !== 'CLONAR') {
            wp_send_json_error(['message' => 'Escribe CLONAR exactamente para autorizar una restauración destructiva.']);
        }

        $password = isset($_POST['password']) ? (string) wp_unslash($_POST['password']) : '';
        $source_mode = sanitize_key((string) ($_POST['source_mode'] ?? 'upload'));
        $prune = !empty($_POST['prune']);
        $job = MCP_Security::new_job_id();
        $job_dir = MCP_Security::job_dir($job);
        if (!MCP_Security::ensure_private_dir($job_dir)) {
            wp_send_json_error(['message' => 'No se pudo crear el directorio temporal de restauración.']);
        }

        $archive_path = '';
        if ($source_mode === 'server') {
            $archive_path = MCP_Security::safe_backup_path((string) ($_POST['server_file'] ?? ''));
            if (!$archive_path) {
                MCP_Security::rrmdir($job_dir);
                wp_send_json_error(['message' => 'La copia seleccionada no es válida.']);
            }
        } else {
            if (empty($_FILES['archive']) || !is_array($_FILES['archive'])) {
                MCP_Security::rrmdir($job_dir);
                wp_send_json_error(['message' => 'No se recibió ningún archivo ZIP.']);
            }
            $upload_error = (int) ($_FILES['archive']['error'] ?? UPLOAD_ERR_NO_FILE);
            if ($upload_error !== UPLOAD_ERR_OK) {
                MCP_Security::rrmdir($job_dir);
                wp_send_json_error(['message' => self::upload_error_message($upload_error)]);
            }
            if (empty($_FILES['archive']['tmp_name']) || !is_uploaded_file($_FILES['archive']['tmp_name'])) {
                MCP_Security::rrmdir($job_dir);
                wp_send_json_error(['message' => 'La subida no es válida.']);
            }
            $original = sanitize_file_name((string) ($_FILES['archive']['name'] ?? 'backup.zip'));
            if (!preg_match('/\.zip$/i', $original)) {
                MCP_Security::rrmdir($job_dir);
                wp_send_json_error(['message' => 'Solo se admiten archivos ZIP creados por Galimany Clone Premium.']);
            }
            $archive_path = $job_dir . '/restore.mcp.zip';
            if (!@move_uploaded_file($_FILES['archive']['tmp_name'], $archive_path)) {
                MCP_Security::rrmdir($job_dir);
                wp_send_json_error(['message' => 'No se pudo mover el ZIP subido a la carpeta privada.']);
            }
            @chmod($archive_path, 0600);
        }

        $entries_path = $job_dir . '/entries.ndjson';
        $prune_path = $job_dir . '/prune.ndjson';
        $sql_target = $job_dir . '/database.sql';

        try {
            $validation = self::validate_archive($archive_path, $password, $entries_path, $prune ? $prune_path : '');
            self::extract_sql($archive_path, $password, $sql_target);
            self::validate_sql_dump($sql_target, (array) $validation['manifest']);
            self::validate_database_hash($sql_target, (array) $validation['manifest']);
            $validation['warnings'] = array_merge((array) ($validation['warnings'] ?? []), self::validate_compatibility((array) $validation['manifest']));
        } catch (Throwable $e) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => $e->getMessage()]);
        }

        $manifest = (array) $validation['manifest'];
        $table_map = self::build_table_map($job, $manifest);
        if (is_wp_error($table_map)) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => $table_map->get_error_message()]);
        }

        $token = MCP_Security::new_token();
        $state = [
            'type' => 'restore',
            'created_at' => time(),
            'token_hash' => MCP_Security::token_hash($token),
            'phase' => 'prepare',
            'archive_path' => $archive_path,
            'archive_is_server_copy' => $source_mode === 'server',
            'manifest' => $manifest,
            'entries_path' => $entries_path,
            'entry_total' => (int) $validation['entry_count'],
            'file_index' => 0,
            'file_offset' => 0,
            'sql_path' => $sql_target,
            'sql_offset' => 0,
            'sql_initialized' => false,
            'replace_table_index' => 0,
            'replace_offset' => 0,
            'table_map' => $table_map,
            'warnings' => array_values(array_unique((array) ($validation['warnings'] ?? []))),
            'new_home' => trailingslashit(home_url('/')),
            'new_site' => trailingslashit(site_url('/')),
            'prune_enabled' => $prune && !empty($validation['prune_safe']),
            'prune_path' => ($prune && !empty($validation['prune_safe'])) ? $prune_path : '',
            'prune_total' => (int) ($validation['prune_total'] ?? 0),
            'prune_index' => 0,
            'prune_offset' => 0,
            'old_table_map' => [],
            'cleanup_index' => 0,
            'swapped' => false,
            'recovery_mu' => '',
            'recovery_theme' => '',
        ];
        if (!MCP_Guard::save($job, $state)) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => 'No se pudo guardar el estado seguro de restauración.']);
        }

        wp_send_json_success([
            'job' => $job,
            'token' => $token,
            'phase' => 'prepare',
            'progress' => 1,
            'message' => 'Copia validada. Preparando una restauración protegida…',
            'source_home' => (string) ($manifest['source']['home_url'] ?? ''),
            'new_home' => $state['new_home'],
            'files' => (int) $validation['entry_count'],
            'prune_total' => (int) ($validation['prune_total'] ?? 0),
        ]);
    }

    public static function ajax_step(): void {
        $job = MCP_Security::safe_job_id((string) ($_POST['job'] ?? ''));
        $token = isset($_POST['token']) ? (string) wp_unslash($_POST['token']) : '';
        $password = isset($_POST['password']) ? (string) wp_unslash($_POST['password']) : '';
        $state = MCP_Security::read_state($job);
        if (!$state || ($state['type'] ?? '') !== 'restore' || !MCP_Security::validate_job_token($job, $token, $state)) {
            wp_send_json_error(['message' => 'Token de restauración inválido o caducado.'], 403);
        }

        $lock = MCP_Security::acquire_job_lock($job);
        if (!$lock) {
            wp_send_json_error(['message' => 'La restauración ya está procesando otro bloque. Reintenta en unos segundos.'], 409);
        }

        $state = MCP_Security::read_state($job);
        try {
            switch ($state['phase']) {
                case 'prepare':
                    $result = self::step_prepare($job, $state);
                    break;
                case 'database':
                    $result = self::step_database($job, $state);
                    break;
                case 'replace':
                    $result = self::step_replace($job, $state);
                    break;
                case 'files':
                    $result = self::step_files($job, $state, $password);
                    break;
                case 'swap':
                    $result = self::step_swap($job, $state);
                    break;
                case 'prune':
                    $result = self::step_prune($job, $state);
                    break;
                case 'cleanup':
                    $result = self::step_cleanup($job, $state);
                    break;
                case 'finalize':
                    $result = self::step_finalize($job, $state);
                    break;
                case 'commit':
                case 'done':
                    $result = self::step_commit($job, $state);
                    break;
                case 'legacy_done':
                    $result = [
                        'phase' => 'done',
                        'progress' => 100,
                        'message' => 'Restauración completada.',
                        'login_url' => wp_login_url(),
                        'warnings' => (array) ($state['warnings'] ?? []),
                    ];
                    break;
                default:
                    throw new RuntimeException('Fase de restauración desconocida.');
            }
            MCP_Security::release_job_lock($lock);
            wp_send_json_success($result);
        } catch (Throwable $e) {
            $state = MCP_Security::read_state($job) ?: $state;
            MCP_Security::add_warning($state, 'ERROR: ' . $e->getMessage());
            $state['last_error'] = $e->getMessage();
            MCP_Security::write_state($job, $state);
            MCP_Security::release_job_lock($lock);
            wp_send_json_error([
                'message' => $e->getMessage(),
                'phase' => (string) ($state['phase'] ?? ''),
                'database_swapped' => !empty($state['swapped']),
            ]);
        }
    }


    public static function ajax_release(): void {
        $job = MCP_Security::safe_job_id((string) ($_POST['job'] ?? ''));
        $token = isset($_POST['token']) ? (string) wp_unslash($_POST['token']) : '';
        $state = MCP_Security::read_state($job);
        if (!$state || ($state['type'] ?? '') !== 'restore' || !MCP_Security::validate_job_token($job, $token, $state)) {
            wp_send_json_error(['message' => 'Token de restauración inválido o caducado.'], 403);
        }

        $lock = MCP_Security::acquire_job_lock($job);
        if (!$lock) {
            wp_send_json_error(['message' => 'Hay un bloque de restauración todavía en ejecución. Reintenta en unos segundos.'], 409);
        }

        try {
            $state = MCP_Security::read_state($job);
            if (!$state || !MCP_Security::validate_job_token($job, $token, $state)) { throw new RuntimeException('El contexto de restauración ha cambiado. Recupera el trabajo.'); }
            if (($state['phase'] ?? '') === 'done') { throw new RuntimeException('La restauración ya está completada.'); }
            if (empty($state['swapped']) && !empty($state['old_table_map'])) {
                $staging_exists = false;
                foreach ($state['table_map'] as $meta) { $staging_exists = $staging_exists || self::table_exists($meta['staging']); }
                if (!$staging_exists) { $state['swapped'] = true; }
            }
            if (!empty($state['swapped'])) {
                $renames = [];
                foreach ((array) $state['table_map'] as $meta) { $renames[] = self::quote_identifier($meta['target']) . ' TO ' . self::quote_identifier($meta['staging']); }
                foreach ((array) $state['old_table_map'] as $meta) {
                    if (!self::table_exists($meta['old'])) { throw new RuntimeException('No se puede deshacer: falta una tabla original. Conserva el modo seguro y reanuda.'); }
                    $renames[] = self::quote_identifier($meta['old']) . ' TO ' . self::quote_identifier($meta['target']);
                }
                MCP_Guard::query('SET FOREIGN_KEY_CHECKS=0'); MCP_Guard::query('RENAME TABLE ' . implode(', ', $renames));
                $state['swapped'] = false; MCP_Guard::save($job, $state);
            }
            MCP_Guard::rollback_files($job);
            if (empty($state['swapped'])) {
                foreach ((array) ($state['table_map'] ?? []) as $meta) {
                    $staging = (string) ($meta['staging'] ?? '');
                    if ($staging !== '' && self::table_exists($staging)) {
                        self::drop_table_if_exists($staging);
                    }
                }
            }
            self::drop_table_if_exists(MCP_Guard::checkpoint_table($job));
            self::remove_recovery_mode($state);
            @unlink(rtrim(ABSPATH, '/\\') . '/.maintenance');
            $state['phase'] = 'released';
            MCP_Security::add_warning($state, 'El modo seguro se desactivó manualmente tras una interrupción.');
            MCP_Guard::save($job, $state);
            foreach (['sql_path', 'entries_path', 'prune_path'] as $key) { if (!empty($state[$key])) { @unlink($state[$key]); } }
            if (empty($state['archive_is_server_copy']) && !empty($state['archive_path'])) { @unlink($state['archive_path']); }
            MCP_Security::rrmdir(MCP_Security::job_dir($job) . '/rollback');
            MCP_Security::release_job_lock($lock);
            wp_send_json_success([
                'message' => !empty($state['swapped'])
                    ? 'Modo seguro desactivado. La nueva base de datos ya estaba activa; revisa la web antes de borrar tablas mcpold_* manualmente.'
                    : 'Se han recuperado la base de datos y los archivos originales del destino.',
                'database_swapped' => !empty($state['swapped']),
            ]);
        } catch (Throwable $e) {
            MCP_Security::release_job_lock($lock);
            wp_send_json_error(['message' => 'No se pudo liberar el modo seguro: ' . $e->getMessage()]);
        }
    }

    private static function validate_archive(string $archive_path, string $password, string $entries_path, string $prune_path): array {
        if (!is_file($archive_path) || !is_readable($archive_path)) {
            throw new RuntimeException('El archivo de copia no es legible.');
        }

        $archive_size = (int) (@filesize($archive_path) ?: 0);
        if ($archive_size <= 0) {
            throw new RuntimeException('El ZIP está vacío.');
        }

        $zip = new ZipArchive();
        $res = $zip->open($archive_path);
        if ($res !== true) {
            throw new RuntimeException('El ZIP no se puede abrir. Código: ' . (string) $res);
        }
        if ($zip->numFiles > self::MAX_ZIP_ENTRIES) {
            $zip->close();
            throw new RuntimeException('La copia contiene demasiadas entradas para procesarla de forma segura.');
        }
        if ($password !== '') {
            $zip->setPassword($password);
        }

        $manifest_raw = $zip->getFromName('manifest.json');
        if ($manifest_raw === false) {
            $zip->close();
            throw new RuntimeException('No se puede leer manifest.json. La contraseña puede ser incorrecta o el ZIP no es compatible.');
        }
        $manifest = json_decode($manifest_raw, true);
        if (!is_array($manifest) || !in_array($manifest['format'] ?? '', ['galimany-clone-premium', 'meridian-clone-premium'], true) || !in_array((int) ($manifest['format_version'] ?? 0), [1, 2], true)) {
            $zip->close();
            throw new RuntimeException('El archivo no es una copia compatible de Galimany Clone Premium.');
        }
        if (!empty($manifest['source']['is_multisite'])) {
            $zip->close();
            throw new RuntimeException('La copia procede de Multisite y esta versión no la restaurará.');
        }
        if (!empty($manifest['backup']['encrypted']) && $password === '') {
            $zip->close();
            throw new RuntimeException('Esta copia está cifrada. Introduce su contraseña.');
        }

        MCP_Guard::validate_files($zip, $manifest, $password);
        $entries_fh = @fopen($entries_path, 'wb');
        if (!$entries_fh) {
            $zip->close();
            throw new RuntimeException('No se pudo crear el índice temporal de archivos.');
        }

        $entry_count = 0;
        $uncompressed = 0;
        $sql_found = false;
        $source_set = [];
        $warnings = [];
        $prune_collect = ($prune_path !== '');
        $target_content_rel = trim(MCP_Security::normalize_relative_path(str_replace(rtrim(wp_normalize_path(ABSPATH), '/'), '', wp_normalize_path(WP_CONTENT_DIR))), '/');
        $source_content_rel = trim(MCP_Security::normalize_relative_path((string) ($manifest['source']['content_dir_relative'] ?? 'wp-content')), '/');

        for ($i = 0; $i < $zip->numFiles; $i++) {
            $stat = $zip->statIndex($i);
            if (!is_array($stat) || empty($stat['name'])) {
                continue;
            }
            $name = (string) $stat['name'];
            if (!MCP_Security::is_safe_relative_path($name) || MCP_Security::normalize_relative_path($name) !== $name) {
                fclose($entries_fh);
                $zip->close();
                throw new RuntimeException('ZIP rechazado: contiene una ruta insegura o no canónica.');
            }

            $size = max(0, (int) ($stat['size'] ?? 0));
            $comp_size = max(0, (int) ($stat['comp_size'] ?? 0));
            $uncompressed += $size;
            if ($size > 50 * MB_IN_BYTES && $comp_size > 0 && ($size / $comp_size) > self::MAX_COMPRESSION_RATIO) {
                fclose($entries_fh);
                $zip->close();
                throw new RuntimeException('ZIP rechazado: relación de compresión anómala en ' . $name . '.');
            }

            if ($name === 'database.sql') {
                $sql_found = true;
                continue;
            }
            if (strpos($name, 'files/') !== 0 || substr($name, -1) === '/') {
                continue;
            }
            if (self::zip_entry_is_symlink($zip, $i)) {
                fclose($entries_fh);
                $zip->close();
                throw new RuntimeException('ZIP rechazado: contiene enlaces simbólicos.');
            }

            $rel = substr($name, 6);
            if ($rel === '' || !MCP_Security::is_safe_relative_path($rel)) {
                continue;
            }
            $target_rel = self::map_content_relative_path($rel, $source_content_rel, $target_content_rel);
            if ($target_rel === '' || !MCP_Security::is_safe_relative_path($target_rel)) {
                fclose($entries_fh);
                $zip->close();
                throw new RuntimeException('No se pudo mapear de forma segura una ruta de contenido del origen.');
            }
            $line = wp_json_encode([
                'name' => $name,
                'rel' => $target_rel,
                'size' => $size,
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
            if (@fwrite($entries_fh, $line) !== strlen($line)) {
                fclose($entries_fh);
                $zip->close();
                throw new RuntimeException('No se pudo crear el índice de restauración.');
            }
            $entry_count++;
            if ($prune_collect) {
                if ($entry_count <= self::MAX_PRUNE_INDEX_FILES) {
                    $source_set[$target_rel] = true;
                } else {
                    $source_set = [];
                    $prune_collect = false;
                    $warnings[] = 'La limpieza exacta de archivos se ha desactivado por volumen (> ' . number_format_i18n(self::MAX_PRUNE_INDEX_FILES) . ' archivos) para evitar agotar la memoria PHP.';
                }
            }
        }
        fclose($entries_fh);
        @chmod($entries_path, 0600);

        if (!$sql_found) {
            $zip->close();
            throw new RuntimeException('El ZIP no contiene database.sql.');
        }
        $zip->close();

        $max_uncompressed = defined('MCP_MAX_UNCOMPRESSED_BYTES') ? (int) MCP_MAX_UNCOMPRESSED_BYTES : (50 * GB_IN_BYTES);
        if ($uncompressed > $max_uncompressed) {
            throw new RuntimeException('La copia supera el límite seguro de tamaño descomprimido (' . size_format($max_uncompressed) . ').');
        }

        $free_work = @disk_free_space(MCP_Security::work_dir());
        if ($free_work !== false) {
            $sql_estimate = 0;
            $sql_stat = self::zip_stat_by_name($archive_path, 'database.sql');
            if ($sql_stat) {
                $sql_estimate = (int) ($sql_stat['size'] ?? 0);
            }
            $required = (int) ($uncompressed * 3 + $sql_estimate * 2 + (100 * MB_IN_BYTES));
            $free_target = @disk_free_space(ABSPATH);
            if ($free_target !== false && $free_target < $required) { throw new RuntimeException('Espacio insuficiente en destino para archivos y recuperación.'); }
            if ($free_work < $required) {
                throw new RuntimeException('No hay espacio libre suficiente para preparar la restauración.');
            }
        }

        $declared_files = (int) ($manifest['backup']['files'] ?? 0);
        $prune_safe = ($prune_path === '' || $prune_collect);
        if ($declared_files > 0 && $declared_files !== $entry_count) {
            $warnings[] = 'El número de archivos del manifiesto no coincide exactamente con el ZIP; se usará el contenido real validado.';
            $warnings[] = 'La limpieza exacta de archivos se ha desactivado porque la copia puede estar incompleta.';
            $prune_safe = false;
        }

        $prune_total = 0;
        if ($prune_path !== '' && $prune_safe) {
            $prune_total = self::build_prune_list($source_set, $prune_path);
        } elseif ($prune_path !== '') {
            @unlink($prune_path);
        }

        return [
            'manifest' => $manifest,
            'entry_count' => $entry_count,
            'uncompressed' => $uncompressed,
            'prune_total' => $prune_total,
            'prune_safe' => $prune_safe,
            'warnings' => $warnings,
        ];
    }

    private static function zip_stat_by_name(string $archive_path, string $name): array {
        $zip = new ZipArchive();
        $res = $zip->open($archive_path);
        if ($res !== true) {
            return [];
        }
        $stat = $zip->statName($name);
        $zip->close();
        return is_array($stat) ? $stat : [];
    }

    private static function build_prune_list(array $source_set, string $prune_path): int {
        $fh = @fopen($prune_path, 'wb');
        if (!$fh) {
            throw new RuntimeException('No se pudo preparar la lista de limpieza exacta.');
        }

        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        $count = 0;
        try {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::LEAVES_ONLY
            );
            foreach ($it as $info) {
                if ($info->isLink() || !$info->isFile()) {
                    continue;
                }
                $path = wp_normalize_path($info->getPathname());
                $rel = ltrim(substr($path, strlen($root)), '/');
                if ($rel === '' || !MCP_Security::is_safe_relative_path($rel)) {
                    continue;
                }
                if (isset($source_set[$rel]) || self::should_preserve_target_file($rel)) {
                    continue;
                }
                $line = wp_json_encode($rel, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
                if (@fwrite($fh, $line) !== strlen($line)) {
                    throw new RuntimeException('No se pudo completar la lista de limpieza.');
                }
                $count++;
            }
        } catch (Throwable $e) {
            fclose($fh);
            @unlink($prune_path);
            throw $e;
        }
        fclose($fh);
        @chmod($prune_path, 0600);
        return $count;
    }

    private static function map_content_relative_path(string $rel, string $source_content_rel, string $target_content_rel): string {
        $rel = MCP_Security::normalize_relative_path($rel);
        $source_content_rel = trim(MCP_Security::normalize_relative_path($source_content_rel), '/');
        $target_content_rel = trim(MCP_Security::normalize_relative_path($target_content_rel), '/');
        if ($source_content_rel !== '' && $target_content_rel !== '' && $source_content_rel !== $target_content_rel) {
            if ($rel === $source_content_rel) {
                return $target_content_rel;
            }
            if (strpos($rel, $source_content_rel . '/') === 0) {
                return $target_content_rel . '/' . substr($rel, strlen($source_content_rel) + 1);
            }
        }
        return $rel;
    }

    private static function zip_entry_is_symlink(ZipArchive $zip, int $index): bool {
        if (!method_exists($zip, 'getExternalAttributesIndex')) {
            return false;
        }
        $opsys = 0;
        $attr = 0;
        if (!$zip->getExternalAttributesIndex($index, $opsys, $attr)) {
            return false;
        }
        $mode = ($attr >> 16) & 0xF000;
        return $mode === 0xA000;
    }

    private static function extract_sql(string $archive_path, string $password, string $target): void {
        $zip = new ZipArchive();
        $res = $zip->open($archive_path);
        if ($res !== true) {
            throw new RuntimeException('No se pudo reabrir el ZIP.');
        }
        if ($password !== '') {
            $zip->setPassword($password);
        }
        $stat = $zip->statName('database.sql');
        $expected = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
        $stream = $zip->getStream('database.sql');
        if (!$stream) {
            $zip->close();
            throw new RuntimeException('No se pudo descifrar database.sql. Comprueba la contraseña.');
        }
        $out = @fopen($target, 'wb');
        if (!$out) {
            fclose($stream);
            $zip->close();
            throw new RuntimeException('No se pudo crear el SQL temporal.');
        }
        $copied = stream_copy_to_stream($stream, $out);
        if (function_exists('fsync')) {
            @fsync($out);
        }
        fclose($out);
        fclose($stream);
        $zip->close();
        if ($copied === false || ($expected > 0 && (int) $copied !== $expected)) {
            @unlink($target);
            throw new RuntimeException('database.sql está incompleto o corrupto.');
        }
        @chmod($target, 0600);
    }

    private static function validate_database_hash(string $sql_path, array $manifest): void {
        $expected = strtolower((string) ($manifest['backup']['database_sha256'] ?? ''));
        if ($expected === '') {
            throw new RuntimeException('La copia no contiene un hash SQL verificable.');
        }
        if (!preg_match('/^[a-f0-9]{64}$/', $expected)) {
            throw new RuntimeException('El hash de integridad de database.sql del manifiesto no es válido.');
        }
        $actual = hash_file('sha256', $sql_path);
        if (!$actual || !hash_equals($expected, strtolower($actual))) {
            throw new RuntimeException('database.sql no supera la verificación SHA-256.');
        }
    }

    private static function validate_compatibility(array $manifest): array {
        global $wp_version;
        $warnings = [];
        $source_wp = (string) ($manifest['source']['wp_version'] ?? '');
        if ($source_wp !== '' && version_compare($source_wp, $wp_version, '>')) {
            throw new RuntimeException('La copia procede de WordPress ' . $source_wp . ' y el destino usa ' . $wp_version . '. Actualiza primero WordPress en el destino.');
        }
        $source_php = (string) ($manifest['source']['php_version'] ?? '');
        if ($source_php !== '' && version_compare(PHP_VERSION, $source_php, '<')) {
            $warnings[] = 'El destino usa PHP ' . PHP_VERSION . ' y la copia se creó con PHP ' . $source_php . '. Revisa la compatibilidad de plugins y tema después de clonar.';
        }
        return $warnings;
    }

    private static function validate_sql_dump(string $sql_path, array $manifest): void {
        $allowed_tokens = [];
        foreach ((array) ($manifest['backup']['tables'] ?? []) as $meta) {
            if (!is_array($meta)) {
                continue;
            }
            $suffix = (string) ($meta['suffix'] ?? '');
            $name = (string) ($meta['name'] ?? '');
            if ($suffix !== '') {
                $allowed_tokens['{MCP_PREFIX}' . $suffix] = true;
            }
            if ($name !== '') {
                $allowed_tokens['{MCP_TABLE}' . base64_encode($name)] = true;
                $allowed_tokens[$name] = true;
            }
        }
        if (!$allowed_tokens) {
            throw new RuntimeException('El manifiesto no contiene ninguna tabla válida.');
        }

        $fh = @fopen($sql_path, 'rb');
        if (!$fh) {
            throw new RuntimeException('No se puede validar database.sql.');
        }
        $line_no = 0;
        while (!feof($fh)) {
            $line = fgets($fh, self::MAX_SQL_LINE_BYTES + 2);
            if ($line === false) {
                break;
            }
            $line_no++;
            if (strlen($line) > self::MAX_SQL_LINE_BYTES || (substr($line, -1) !== "\n" && !feof($fh))) {
                fclose($fh);
                throw new RuntimeException('database.sql contiene una sentencia excesivamente grande en la línea ' . $line_no . '.');
            }
            $trim = trim($line);
            if ($trim === '' || strpos($trim, '--') === 0) {
                continue;
            }
            MCP_Guard::validate_statement($trim, $allowed_tokens);
            if (preg_match('/^SET\s+(SQL_MODE|FOREIGN_KEY_CHECKS)\s*=.+;$/i', $trim)) {
                continue;
            }
            if (!preg_match('/^(DROP TABLE IF EXISTS|CREATE TABLE|INSERT INTO)\s+`([^`]+)`/i', $trim, $m)) {
                fclose($fh);
                throw new RuntimeException('database.sql contiene una instrucción no permitida en la línea ' . $line_no . '.');
            }
            $token = (string) $m[2];
            if (empty($allowed_tokens[$token])) {
                fclose($fh);
                throw new RuntimeException('database.sql intenta operar sobre una tabla no declarada en el manifiesto.');
            }
        }
        fclose($fh);
    }

    private static function build_table_map(string $job, array $manifest) {
        global $wpdb;
        $map = []; $seen = [];
        $i = 0;
        foreach ((array) ($manifest['backup']['tables'] ?? []) as $meta) {
            if (!is_array($meta)) {
                continue;
            }
            $suffix = (string) ($meta['suffix'] ?? '');
            $source_name = (string) ($meta['name'] ?? '');
            if ($suffix === '') {
                continue;
            }
            if (!preg_match('/^[A-Za-z0-9_]+$/', $suffix) || isset($seen[strtolower($suffix)]) || $source_name !== (string) ($manifest['source']['table_prefix'] ?? '') . $suffix) { return new WP_Error('invalid_table', 'El manifiesto contiene tablas duplicadas o no válidas.'); }
            $seen[strtolower($suffix)] = true;
            $target = $wpdb->prefix . $suffix;
            if (strlen($target) > 64) {
                return new WP_Error('table_name_too_long', 'El prefijo del destino hace que la tabla ' . $target . ' supere el límite de MySQL de 64 caracteres.');
            }
            $staging = 'mcpstg_' . $job . '_' . $i;
            $map[] = [
                'suffix' => $suffix,
                'source_name' => $source_name,
                'staging' => $staging,
                'target' => $target,
            ];
            $i++;
        }
        if (!$map) {
            return new WP_Error('no_tables', 'La copia no contiene tablas restaurables.');
        }
        return $map;
    }

    private static function step_prepare(string $job, array $state): array {
        $recovery = self::install_recovery_mode($job);
        $state['recovery_mu'] = $recovery['mu'];
        $state['recovery_theme'] = $recovery['theme'];
        $state['phase'] = 'database';
        if (!MCP_Guard::save($job, $state)) {
            self::remove_recovery_mode($state);
            throw new RuntimeException('No se pudo activar el modo seguro de restauración.');
        }
        return [
            'job' => $job,
            'phase' => 'database',
            'progress' => 3,
            'message' => 'Modo seguro activado. Importando la base de datos en tablas temporales…',
        ];
    }

    private static function install_recovery_mode(string $job): array {
        $mu_dir = defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
        if (!is_dir($mu_dir) && !wp_mkdir_p($mu_dir)) {
            throw new RuntimeException('No se pudo crear mu-plugins para el modo seguro de restauración.');
        }
        $theme_slug = 'mcp-recovery-' . substr($job, 0, 8);
        $theme_dir = rtrim(WP_CONTENT_DIR, '/\\') . '/themes/' . $theme_slug;
        if (!is_dir($theme_dir) && !wp_mkdir_p($theme_dir)) {
            throw new RuntimeException('No se pudo crear el tema temporal de recuperación.');
        }
        $style = "/*\nTheme Name: Galimany Clone Recovery\nVersion: 1.0\n*/\n";
        $functions = "<?php\nif (!defined('ABSPATH')) { exit; }\n";
        if (@file_put_contents($theme_dir . '/style.css', $style, LOCK_EX) === false || @file_put_contents($theme_dir . '/functions.php', $functions, LOCK_EX) === false) {
            MCP_Security::rrmdir($theme_dir);
            throw new RuntimeException('No se pudo preparar el tema temporal de recuperación.');
        }

        $mu_path = rtrim($mu_dir, '/\\') . '/galimany-clone-recovery-' . substr($job, 0, 8) . '.php';
        $expires = time() + MCP_Security::MAX_JOB_AGE;
        $plugin_file = wp_normalize_path(MCP_FILE);
        $plugin_basename = MCP_BASENAME;
        $loader = "<?php\n"
            . "if (!defined('ABSPATH')) { exit; }\n"
            . "define('MCP_RECOVERY_MODE', true);\n"
            . "add_filter('option_active_plugins', static function(\$plugins){ return [" . var_export($plugin_basename, true) . "]; }, -9999);\n"
            . "add_filter('pre_option_template', static function(){ return " . var_export($theme_slug, true) . "; }, -9999);\n"
            . "add_filter('pre_option_stylesheet', static function(){ return " . var_export($theme_slug, true) . "; }, -9999);\n"
            . "add_filter('pre_option_cron', static function(){ return []; }, -9999);\n"
            . "add_filter('pre_update_option_cron', static function(){ return []; }, -9999);\n"
            . "\$mcp_action = isset(\$_REQUEST['action']) ? (string) \$_REQUEST['action'] : '';\n"
            . "\$mcp_restore_actions = ['mcp_restore_step','mcp_restore_release','mcp_restore_recover'];\n"
            . "if (in_array(\$mcp_action, \$mcp_restore_actions, true) && is_file(" . var_export($plugin_file, true) . ")) { require_once " . var_export($plugin_file, true) . "; }\n"
            . "add_action('admin_init', static function() use (\$mcp_action, \$mcp_restore_actions){ if (!in_array(\$mcp_action, \$mcp_restore_actions, true) && !(current_user_can('manage_options') && (\$_GET['page'] ?? '') === " . var_export(MCP_ADMIN_SLUG, true) . ")) { wp_die('Restauración Galimany Clone en curso.', 'Restauración en curso', ['response'=>503]); } }, -9999);\n"
            . "add_action('template_redirect', static function(){ status_header(503); nocache_headers(); wp_die('Restauración Galimany Clone en curso. Vuelve a intentarlo en unos minutos.', 'Mantenimiento', ['response'=>503]); }, -9999);\n"
            . "add_filter('rest_authentication_errors', static function(\$result){ return is_wp_error(\$result) ? \$result : new WP_Error('mcp_restore_in_progress','Restauración en curso.',['status'=>503]); }, -9999);\n";
        if (@file_put_contents($mu_path, $loader, LOCK_EX) === false) {
            MCP_Security::rrmdir($theme_dir);
            throw new RuntimeException('No se pudo crear el cargador temporal de recuperación.');
        }
        @chmod($mu_path, 0600);
        return ['mu' => $mu_path, 'theme' => $theme_dir];
    }

    private static function step_database(string $job, array $state): array {
        global $wpdb;
        $checkpoint = MCP_Guard::qi(MCP_Guard::checkpoint_table($job));
        MCP_Guard::query('CREATE TABLE IF NOT EXISTS ' . $checkpoint . ' (id TINYINT PRIMARY KEY, sql_offset BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB');
        MCP_Guard::query('INSERT IGNORE INTO ' . $checkpoint . ' VALUES (1,0)');
        $offset = (int) $wpdb->get_var('SELECT sql_offset FROM ' . $checkpoint . ' WHERE id=1');
        if ($wpdb->last_error !== '') { throw new RuntimeException($wpdb->last_error); }
        if (empty($state['sql_initialized'])) {
            $state['sql_initialized'] = true;
            MCP_Guard::save($job, $state);
        }
        $fh = @fopen($state['sql_path'], 'rb');
        if (!$fh || fseek($fh, $offset) !== 0) { if ($fh) { fclose($fh); } throw new RuntimeException('No se pudo abrir o reanudar el SQL.'); }
        $count = 0; $deadline = microtime(true) + 5;
        MCP_Guard::query('SET FOREIGN_KEY_CHECKS=0');
        try {
            while (!feof($fh) && $count < self::SQL_STATEMENTS_PER_STEP && microtime(true) < $deadline) {
                $line = fgets($fh, self::MAX_SQL_LINE_BYTES + 2);
                if ($line === false) { break; }
                if (strlen($line) > self::MAX_SQL_LINE_BYTES) { throw new RuntimeException('Sentencia SQL demasiado grande.'); }
                $trim = trim($line);
                $next = ftell($fh);
                if ($trim === '' || strpos($trim, '--') === 0 || stripos($trim, 'SET ') === 0) {
                    MCP_Guard::query('UPDATE ' . $checkpoint . ' SET sql_offset=' . (int) $next . ' WHERE id=1');
                    continue;
                }
                $sql = self::replace_sql_tokens($trim, $state);
                $insert = stripos($sql, 'INSERT INTO') === 0;
                if (stripos($sql, 'CREATE TABLE') === 0) {
                    $sql = preg_replace('/^CREATE TABLE/i', 'CREATE TABLE IF NOT EXISTS', $sql, 1);
                }
                if ($insert) { MCP_Guard::query('START TRANSACTION'); }
                try {
                    MCP_Guard::query($sql);
                    MCP_Guard::query('UPDATE ' . $checkpoint . ' SET sql_offset=' . (int) $next . ' WHERE id=1');
                    if ($insert) { MCP_Guard::query('COMMIT'); }
                } catch (Throwable $e) {
                    if ($insert) { $wpdb->query('ROLLBACK'); }
                    throw $e;
                }
                $count++;
            }
            $done = feof($fh);
            $state['sql_offset'] = ftell($fh);
        } finally { fclose($fh); }
        if ($done) { $state['phase'] = 'replace'; $state['replace_table_index'] = 0; $state['replace_offset'] = 0; }
        MCP_Guard::save($job, $state);
        $pct = min(1, $state['sql_offset'] / max(1, (int) filesize($state['sql_path'])));
        return ['job' => $job, 'phase' => $state['phase'], 'progress' => min(39, 4 + (int) round($pct * 35)), 'message' => $done ? 'Base de datos temporal importada. Adaptando dominio…' : 'Importando base de datos temporal…'];
    }


    private static function replace_sql_tokens(string $sql, array $state): string {
        $mapping = [];
        foreach ((array) $state['table_map'] as $meta) {
            $mapping['{MCP_PREFIX}' . $meta['suffix']] = $meta['staging'];
            $mapping['{MCP_TABLE}' . base64_encode($meta['source_name'])] = $meta['staging'];
            $mapping[$meta['source_name']] = $meta['staging'];
        }
        $q = chr(96);
        $sql = preg_replace_callback('/^(DROP TABLE IF EXISTS|CREATE TABLE|INSERT INTO)\s+' . $q . '([^' . $q . ']+)' . $q . '/i', static function ($m) use ($mapping) {
            if (!isset($mapping[$m[2]])) { throw new RuntimeException('Token de tabla no reconocido.'); }
            return $m[1] . ' ' . self::quote_identifier($mapping[$m[2]]);
        }, $sql, 1);
        if (stripos($sql, 'CREATE TABLE') === 0) {
            // Only REFERENCES identifiers are rewritten; literal column defaults remain intact.
            $literal = "'(?:\\\\.|''|[^'\\\\])*'";
            $parts = preg_split('/(' . $literal . ')/s', $sql, -1, PREG_SPLIT_DELIM_CAPTURE);
            foreach ($parts as $i => $part) {
                if ($i % 2 === 1) { continue; }
                $parts[$i] = preg_replace_callback('/\bREFERENCES\s+' . $q . '([^' . $q . ']+)' . $q . '/i', static function ($m) use ($mapping) {
                    if (!isset($mapping[$m[1]])) { throw new RuntimeException('Referencia fuera de las tablas de staging.'); }
                    return 'REFERENCES ' . self::quote_identifier($mapping[$m[1]]);
                }, $part);
            }
            $sql = implode('', $parts);
        }
        return $sql;
    }


    private static function step_replace(string $job, array $state): array {
        global $wpdb;

        $pairs = self::build_replacement_pairs((array) $state['manifest'], (string) $state['new_home'], (string) $state['new_site']);
        $tables = (array) $state['table_map'];
        $ti = (int) $state['replace_table_index'];

        if ($ti >= count($tables)) {
            self::migrate_prefix_specific_keys($state);
            $state['phase'] = 'files';
            $state['file_index'] = 0;
            $state['file_offset'] = 0;
            MCP_Guard::save($job, $state);
            return [
                'job' => $job,
                'phase' => 'files',
                'progress' => 58,
                'message' => 'Base de datos preparada. Restaurando archivos sin tocar el núcleo ni la configuración del servidor…',
            ];
        }

        $table = (string) $tables[$ti]['staging'];
        if (!self::table_exists($table)) {
            throw new RuntimeException('Falta una tabla temporal esperada: ' . $table . '.');
        }

        $columns_meta = $wpdb->get_results('SHOW COLUMNS FROM ' . self::quote_identifier($table), ARRAY_A);
        if ($wpdb->last_error !== '' || !is_array($columns_meta) || !$columns_meta) { throw new RuntimeException('No se pudieron leer las columnas para adaptar el dominio.'); }
        $pk_cols = MCP_Guard::primary_columns($table);
        if (!$pk_cols) {
            throw new RuntimeException('La tabla requiere una clave primaria para migrar de forma recuperable: ' . (string) $tables[$ti]['target']);
        }

        $text_cols = [];
        foreach ((array) $columns_meta as $col) {
            $type = strtolower((string) ($col['Type'] ?? ''));
            $field = (string) ($col['Field'] ?? '');
            if ($field && preg_match('/^(?:var)?char|text|tinytext|mediumtext|longtext|json|enum|set/i', $type)) {
                $text_cols[] = $field;
            }
        }
        if (!$text_cols || !$pairs) {
            $state['replace_table_index']++;
            $state['replace_offset'] = 0;
            MCP_Guard::save($job, $state);
            return [
                'job' => $job,
                'phase' => 'replace',
                'progress' => 41,
                'message' => 'Adaptando datos…',
            ];
        }

        $select_cols = array_values(array_unique(array_merge($pk_cols, $text_cols)));
        $order = implode(',', array_map([__CLASS__, 'quote_identifier'], $pk_cols));
        $cols_sql = implode(',', array_map([__CLASS__, 'quote_identifier'], $select_cols));
        $offset = (int) $state['replace_offset'];
        $rows = $wpdb->get_results(
            'SELECT ' . $cols_sql . ' FROM ' . self::quote_identifier($table) . ' ORDER BY ' . $order . ' LIMIT ' . self::REPLACE_ROWS_PER_STEP . ' OFFSET ' . $offset,
            ARRAY_A
        );
        if ($wpdb->last_error !== '' || !is_array($rows)) {
            throw new RuntimeException('No se pudo procesar la tabla ' . $table . ' para el cambio de dominio.');
        }

        foreach ($rows as $row) {
            $changes = [];
            foreach ($text_cols as $col) {
                if (!array_key_exists($col, $row) || !is_string($row[$col]) || $row[$col] === '') {
                    continue;
                }
                $new_value = self::replace_value($row[$col], $pairs, $state['warnings']);
                if ($new_value !== $row[$col]) {
                    $changes[$col] = $new_value;
                }
            }
            if ($changes) {
                $where = [];
                foreach ($pk_cols as $pk_col) {
                    $where[$pk_col] = $row[$pk_col];
                }
                $updated = $wpdb->update($table, $changes, $where);
                if ($updated === false) {
                    throw new RuntimeException('No se pudo actualizar una fila serializada en ' . $table . ': ' . $wpdb->last_error);
                }
            }
        }

        $state['replace_offset'] = $offset + count($rows);
        if (count($rows) < self::REPLACE_ROWS_PER_STEP) {
            $state['replace_table_index']++;
            $state['replace_offset'] = 0;
        }
        if (!MCP_Guard::save($job, $state)) {
            throw new RuntimeException('No se pudo guardar el avance de adaptación de datos.');
        }
        $pct = count($tables) ? ($state['replace_table_index'] / count($tables)) : 1;
        return [
            'job' => $job,
            'phase' => 'replace',
            'progress' => min(57, 40 + (int) round($pct * 17)),
            'message' => 'Adaptando dominio y datos serializados… ' . (string) $tables[$ti]['target'],
        ];
    }

    private static function build_replacement_pairs(array $manifest, string $new_home, string $new_site): array {
        $pairs = [];
        $source_home = (string) ($manifest['source']['home_url'] ?? '');
        $source_site = (string) ($manifest['source']['site_url'] ?? '');
        self::add_url_pair($pairs, $source_home, $new_home);
        self::add_url_pair($pairs, $source_site, $new_site);
        uksort($pairs, static function ($a, $b) {
            return strlen($b) <=> strlen($a);
        });
        return $pairs;
    }

    private static function add_url_pair(array &$pairs, string $from, string $to): void {
        if ($from === '' || $to === '') {
            return;
        }
        $variants = [
            $from => $to,
            rtrim($from, '/') => rtrim($to, '/'),
            str_replace('/', '\\/', $from) => str_replace('/', '\\/', $to),
            str_replace('/', '\\/', rtrim($from, '/')) => str_replace('/', '\\/', rtrim($to, '/')),
            rawurlencode($from) => rawurlencode($to),
            rawurlencode(rtrim($from, '/')) => rawurlencode(rtrim($to, '/')),
        ];
        $from_host = wp_parse_url($from, PHP_URL_HOST);
        $to_host = wp_parse_url($to, PHP_URL_HOST);
        if ($from_host && $to_host) {
            $from_path = (string) (wp_parse_url($from, PHP_URL_PATH) ?: '/');
            $to_path = (string) (wp_parse_url($to, PHP_URL_PATH) ?: '/');
            $variants['//' . $from_host . $from_path] = '//' . $to_host . $to_path;
            $variants['//' . $from_host . rtrim($from_path, '/')] = '//' . $to_host . rtrim($to_path, '/');
        }
        foreach (['http', 'https'] as $scheme) {
            $variant = preg_replace('#^https?://#i', $scheme . '://', $from);
            $target_variant = preg_replace('#^https?://#i', $scheme . '://', $to);
            foreach ([$variant, rtrim($variant, '/')] as $v) {
                $t = substr($v, -1) === '/' ? $target_variant : rtrim($target_variant, '/');
                $variants[$v] = $t; $variants[str_replace('/', '\\/', $v)] = str_replace('/', '\\/', $t); $variants[rawurlencode($v)] = rawurlencode($t);
            }
        }
        foreach ($variants as $a => $b) {
            if ($a !== '' && $a !== $b) {
                $pairs[$a] = $b;
            }
        }
    }

    private static function replace_value(string $value, array $pairs, array &$warnings): string {
        if (!$pairs) {
            return $value;
        }
        if (!self::looks_serialized($value)) {
            return strtr($value, $pairs);
        }
        if (preg_match('/(^|[;{}])C:\d+:/', $value)) {
            if (count($warnings) < MCP_Security::MAX_WARNINGS) {
                $warnings[] = 'Se conservó un valor con serialización personalizada (C:) para evitar corrupción.';
            }
            return $value;
        }
        $ok = true;
        $result = self::replace_serialized_strings($value, $pairs, 0, $ok);
        if (!$ok) {
            if (count($warnings) < MCP_Security::MAX_WARNINGS) {
                $warnings[] = 'Se conservó un valor serializado que no pudo validarse con seguridad.';
            }
            throw new RuntimeException('No se puede adaptar un dato serializado sin riesgo de corrupción.');
        }
        return $result;
    }

    private static function replace_serialized_strings(string $data, array $pairs, int $depth, bool &$ok): string {
        if ($depth > 64) { $ok = false; return $data; }
        $len = strlen($data);
        $out = '';
        $i = 0;
        while ($i < $len) {
            if ($data[$i] === 's' && ($i + 3) < $len && $data[$i + 1] === ':') {
                $j = $i + 2;
                $digits = '';
                while ($j < $len && ctype_digit($data[$j])) {
                    $digits .= $data[$j];
                    $j++;
                }
                if ($digits !== '' && ($j + 1) < $len && $data[$j] === ':' && $data[$j + 1] === '"') {
                    $string_len = (int) $digits;
                    $start = $j + 2;
                    $end = $start + $string_len;
                    if (($end + 1) >= $len || $data[$end] !== '"' || $data[$end + 1] !== ';') {
                        $ok = false;
                        return $data;
                    }
                    $payload = substr($data, $start, $string_len);
                    if (self::looks_serialized($payload) && !preg_match('/(^|[;{}])C:\d+:/', $payload)) {
                        $inner_ok = true;
                        $new_payload = self::replace_serialized_strings($payload, $pairs, $depth + 1, $inner_ok);
                        if (!$inner_ok) {
                            $ok = false; return $data;
                        }
                    } else {
                        $new_payload = strtr($payload, $pairs);
                    }
                    $out .= 's:' . strlen($new_payload) . ':"' . $new_payload . '";';
                    $i = $end + 2;
                    continue;
                }
            }
            $out .= $data[$i];
            $i++;
        }
        return $out;
    }

    private static function looks_serialized(string $data): bool {
        $data = trim($data);
        if ($data === 'N;') {
            return true;
        }
        if (strlen($data) < 4 || $data[1] !== ':') {
            return false;
        }
        $last = substr($data, -1);
        if ($last !== ';' && $last !== '}') {
            return false;
        }
        return in_array($data[0], ['s', 'a', 'O', 'E', 'b', 'i', 'd', 'C'], true);
    }

    private static function migrate_prefix_specific_keys(array $state): void {
        global $wpdb;
        $source_prefix = (string) ($state['manifest']['source']['table_prefix'] ?? '');
        $target_prefix = $wpdb->prefix;
        if ($source_prefix === '' || $source_prefix === $target_prefix) {
            return;
        }

        $options = self::staging_table_for_suffix($state, 'options');
        if ($options && self::table_exists($options)) {
            $old = $source_prefix . 'user_roles';
            $new = $target_prefix . 'user_roles';
            $result = $wpdb->query($wpdb->prepare(
                'UPDATE ' . self::quote_identifier($options) . ' SET option_name = %s WHERE option_name = %s',
                $new,
                $old
            ));
            if ($result === false) {
                throw new RuntimeException('No se pudo adaptar la clave de roles al prefijo del destino.');
            }
        }

        $usermeta = self::staging_table_for_suffix($state, 'usermeta');
        if ($usermeta && self::table_exists($usermeta)) {
            $keys = ['capabilities', 'user_level', 'user-settings', 'user-settings-time', 'dashboard_quick_press_last_post_id', 'media_library_mode'];
            foreach ($keys as $suffix) {
                $old = $source_prefix . $suffix;
                $new = $target_prefix . $suffix;
                $result = $wpdb->query($wpdb->prepare(
                    'UPDATE ' . self::quote_identifier($usermeta) . ' SET meta_key = %s WHERE meta_key = %s',
                    $new,
                    $old
                ));
                if ($result === false) {
                    throw new RuntimeException('No se pudo adaptar usermeta al prefijo del destino.');
                }
            }
        }
    }

    private static function step_files(string $job, array $state, string $password): array {
        $fh = @fopen($state['entries_path'], 'rb');
        if (!$fh) {
            throw new RuntimeException('El índice temporal de archivos está dañado.');
        }
        $offset = (int) ($state['file_offset'] ?? 0);
        if ($offset > 0 && @fseek($fh, $offset) !== 0) {
            fclose($fh);
            throw new RuntimeException('No se pudo reanudar la restauración de archivos.');
        }

        $zip = new ZipArchive();
        $res = $zip->open($state['archive_path']);
        if ($res !== true) {
            fclose($fh);
            throw new RuntimeException('No se pudo abrir la copia durante la restauración.');
        }
        if ($password !== '') {
            $zip->setPassword($password);
        }

        $processed = 0; $bytes = 0; $deadline = microtime(true) + 5;
        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        while (!feof($fh) && $processed < self::FILES_PER_STEP && ($processed === 0 || ($bytes < 8 * MB_IN_BYTES && microtime(true) < $deadline))) {
            $line = fgets($fh);
            if ($line === false) {
                break;
            }
            $meta = json_decode(trim($line), true);
            if (!is_array($meta) || empty($meta['name']) || empty($meta['rel'])) {
                throw new RuntimeException('El índice de archivos contiene una entrada inválida.');
            }
            $entry = (string) $meta['name'];
            $rel = (string) $meta['rel'];
            $expected = (int) ($meta['size'] ?? 0);
            $bytes += $expected;
            $processed++;

            if (!self::should_restore_file($rel)) {
                continue;
            }
            $target = $root . '/' . MCP_Security::normalize_relative_path($rel);
            if (!MCP_Security::target_path_is_safe($target, ABSPATH)) {
                $zip->close();
                fclose($fh);
                throw new RuntimeException('Ruta de destino insegura o atravesando un enlace simbólico: ' . $rel);
            }
            $parent = dirname($target);
            if (!is_dir($parent) && !wp_mkdir_p($parent)) {
                throw new RuntimeException('No se pudo crear directorio: ' . $rel);
                continue;
            }
            $in = $zip->getStream($entry);
            if (!$in) {
                $zip->close();
                fclose($fh);
                throw new RuntimeException('No se pudo leer o descifrar: ' . $rel);
            }
            MCP_Guard::journal_file($job, $rel, $target);
            $tmp = $target . '.mcp-tmp-' . substr($job, 0, 8);
            $out = @fopen($tmp, 'wb');
            if (!$out) {
                fclose($in);
                throw new RuntimeException('No se pudo escribir: ' . $rel);
                continue;
            }
            $copied = stream_copy_to_stream($in, $out);
            if (function_exists('fsync')) {
                @fsync($out);
            }
            fclose($out);
            fclose($in);
            if ($copied === false || ($expected >= 0 && (int) $copied !== $expected)) {
                @unlink($tmp);
                $zip->close();
                fclose($fh);
                throw new RuntimeException('Archivo incompleto o corrupto durante la extracción: ' . $rel);
            }
            @chmod($tmp, 0644);
            if (!@rename($tmp, $target)) { @unlink($tmp); throw new RuntimeException('No se pudo reemplazar sin destruir el original: ' . $rel); }
            if (function_exists('opcache_invalidate') && preg_match('/\.php$/i', $target)) {
                @opcache_invalidate($target, true);
            }
        }

        $new_offset = ftell($fh);
        $done = feof($fh);
        fclose($fh);
        $zip->close();

        $state['file_index'] = min((int) $state['entry_total'], (int) $state['file_index'] + $processed);
        $state['file_offset'] = $new_offset;
        if ($done || $state['file_index'] >= $state['entry_total']) {
            $state['phase'] = 'swap';
        }
        if (!MCP_Guard::save($job, $state)) {
            throw new RuntimeException('No se pudo guardar el avance de archivos.');
        }
        $pct = $state['entry_total'] ? ($state['file_index'] / $state['entry_total']) : 1;
        return [
            'job' => $job,
            'phase' => $state['phase'],
            'progress' => min(82, 59 + (int) round($pct * 23)),
            'message' => $state['phase'] === 'swap' ? 'Archivos restaurados. Preparando el cambio atómico de base de datos…' : 'Restaurando archivos…',
            'current' => $state['file_index'],
            'total' => $state['entry_total'],
        ];
    }

    private static function should_restore_file(string $rel): bool {
        $rel = MCP_Security::normalize_relative_path($rel);
        if ($rel === '' || !MCP_Security::is_safe_relative_path($rel)) {
            return false;
        }
        if (self::should_preserve_target_file($rel)) {
            return false;
        }
        return true;
    }

    private static function should_preserve_target_file(string $rel): bool {
        $rel = MCP_Security::normalize_relative_path($rel);
        $lower = strtolower($rel);

        $root_preserve = [
            'wp-config.php', '.htaccess', 'web.config', '.user.ini', 'php.ini', '.maintenance',
            'index.php', 'license.txt', 'readme.html', 'xmlrpc.php',
            'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-cron.php',
            'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php',
            'wp-signup.php', 'wp-trackback.php',
        ];
        if (in_array($lower, $root_preserve, true)) {
            return true;
        }
        $first_segment = strtok($rel, '/');
        if (is_string($first_segment) && strpos($first_segment, '.') === 0) {
            return true; // Dotfiles/directorios de entorno del hosting.
        }
        if (strpos($lower, 'cgi-bin/') === 0 || $lower === 'cgi-bin') {
            return true;
        }
        if (strpos($lower, 'wp-admin/') === 0 || strpos($lower, 'wp-includes/') === 0) {
            return true;
        }

        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        $own = MCP_Security::normalize_relative_path(str_replace($root, '', wp_normalize_path(MCP_DIR)));
        $own = rtrim($own, '/');
        if ($own !== '' && ($rel === $own || strpos($rel, $own . '/') === 0)) {
            return true;
        }

        $private = wp_normalize_path(MCP_Security::backup_dir());
        if (MCP_Security::path_is_within($private, ABSPATH)) {
            $private_rel = trim(MCP_Security::normalize_relative_path(str_replace($root, '', $private)), '/');
            if ($private_rel !== '' && ($rel === $private_rel || strpos($rel, $private_rel . '/') === 0)) {
                return true;
            }
        }

        $content_rel = trim(MCP_Security::normalize_relative_path(str_replace($root, '', wp_normalize_path(WP_CONTENT_DIR))), '/');
        if ($content_rel !== '') {
            $dropins = [
                $content_rel . '/object-cache.php',
                $content_rel . '/advanced-cache.php',
                $content_rel . '/db.php',
                $content_rel . '/sunrise.php',
            ];
            if (in_array($rel, $dropins, true)) {
                return true;
            }
            if (strpos($rel, $content_rel . '/themes/mcp-recovery-') === 0 || strpos($rel, $content_rel . '/mu-plugins/galimany-clone-recovery-') === 0 || strpos($rel, $content_rel . '/mu-plugins/meridian-clone-recovery-') === 0) {
                return true;
            }
        }
        return false;
    }

    private static function step_swap(string $job, array $state): array {
        global $wpdb;

        if (!empty($state['swapped'])) {
            $state['phase'] = !empty($state['prune_enabled']) ? 'prune' : 'cleanup';
            MCP_Guard::save($job, $state);
            return [
                'job' => $job,
                'phase' => $state['phase'],
                'progress' => 86,
                'message' => 'Base de datos ya intercambiada. Continuando…',
            ];
        }

        $staging_existing = 0;
        foreach ((array) $state['table_map'] as $meta) {
            if (self::table_exists((string) $meta['staging'])) {
                $staging_existing++;
            }
        }
        if ($staging_existing === 0 && !empty($state['old_table_map'])) {
            // Si el proceso se cortó justo después de RENAME TABLE, inferimos el intercambio.
            $all_final = true;
            foreach ((array) $state['table_map'] as $meta) {
                if (!self::table_exists((string) $meta['target'])) {
                    $all_final = false;
                    break;
                }
            }
            if ($all_final) {
                $state['swapped'] = true;
                $state['phase'] = !empty($state['prune_enabled']) ? 'prune' : 'cleanup';
                MCP_Guard::save($job, $state);
                return [
                    'job' => $job,
                    'phase' => $state['phase'],
                    'progress' => 86,
                    'message' => 'Intercambio de base de datos confirmado. Continuando…',
                ];
            }
        }

        foreach ((array) $state['table_map'] as $meta) {
            if (!self::table_exists((string) $meta['staging'])) {
                throw new RuntimeException('No se puede activar la copia: falta la tabla temporal ' . (string) $meta['staging'] . '.');
            }
        }

        $target_tables = self::target_tables_with_prefix($wpdb->prefix);
        $old_map = [];
        $rename_parts = [];
        $idx = 0;
        foreach ($target_tables as $table) {
            $old = 'mcpold_' . $job . '_' . $idx;
            if (self::table_exists($old)) {
                throw new RuntimeException('Colisión inesperada con una tabla temporal de seguridad. No se ha modificado la base de datos.');
            }
            $old_map[] = ['target' => $table, 'old' => $old];
            $rename_parts[] = self::quote_identifier($table) . ' TO ' . self::quote_identifier($old);
            $idx++;
        }
        foreach ((array) $state['table_map'] as $meta) {
            $rename_parts[] = self::quote_identifier((string) $meta['staging']) . ' TO ' . self::quote_identifier((string) $meta['target']);
        }
        if (!$rename_parts) {
            throw new RuntimeException('No se generó ningún cambio de tablas.');
        }

        $state['old_table_map'] = $old_map;
        if (!MCP_Guard::save($job, $state)) {
            throw new RuntimeException('No se pudo guardar el plan de intercambio de base de datos.');
        }

        MCP_Guard::query('SET FOREIGN_KEY_CHECKS=0');
        $result = $wpdb->query('RENAME TABLE ' . implode(', ', $rename_parts));
        if ($result === false) {
            throw new RuntimeException('No se pudo activar la nueva base de datos: ' . $wpdb->last_error);
        }

        $state['swapped'] = true;
        $state['phase'] = !empty($state['prune_enabled']) ? 'prune' : 'cleanup';
        if (!MCP_Guard::save($job, $state)) {
            // El RENAME ya ocurrió; el siguiente paso puede inferirlo a partir del plan persistido anterior.
            throw new RuntimeException('La base de datos se intercambió, pero no se pudo confirmar el estado. Reintenta el proceso para que se detecte automáticamente.');
        }
        return [
            'job' => $job,
            'phase' => $state['phase'],
            'progress' => 86,
            'message' => 'Nueva base de datos activada. ' . (!empty($state['prune_enabled']) ? 'Eliminando archivos sobrantes del destino…' : 'Limpiando tablas temporales…'),
        ];
    }

    private static function step_prune(string $job, array $state): array {
        if (empty($state['prune_enabled']) || empty($state['prune_path']) || !is_file($state['prune_path'])) {
            $state['phase'] = 'cleanup';
            MCP_Guard::save($job, $state);
            return ['job' => $job, 'phase' => 'cleanup', 'progress' => 92, 'message' => 'Limpieza de archivos no necesaria.'];
        }

        $fh = @fopen($state['prune_path'], 'rb');
        if (!$fh) {
            throw new RuntimeException('No se puede abrir la lista de archivos sobrantes.');
        }
        $offset = (int) ($state['prune_offset'] ?? 0);
        if ($offset > 0 && @fseek($fh, $offset) !== 0) {
            fclose($fh);
            throw new RuntimeException('No se pudo reanudar la limpieza de archivos.');
        }

        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        $processed = 0;
        while (!feof($fh) && $processed < self::PRUNE_FILES_PER_STEP) {
            $line = fgets($fh);
            if ($line === false) {
                break;
            }
            $rel = json_decode(trim($line), true);
            $processed++;
            if (!is_string($rel) || !MCP_Security::is_safe_relative_path($rel) || self::should_preserve_target_file($rel)) {
                continue;
            }
            $target = $root . '/' . $rel;
            if (!MCP_Security::target_path_is_safe($target, ABSPATH)) {
                MCP_Security::add_warning($state, 'No se eliminó una ruta potencialmente insegura: ' . $rel);
                continue;
            }
            if (is_file($target)) { MCP_Guard::journal_file($job, $rel, $target); }
            if (is_file($target) && !@unlink($target)) {
                throw new RuntimeException('No se pudo eliminar el archivo sobrante: ' . $rel);
            }
        }
        $new_offset = ftell($fh);
        $done = feof($fh);
        fclose($fh);

        $state['prune_index'] = min((int) $state['prune_total'], (int) $state['prune_index'] + $processed);
        $state['prune_offset'] = $new_offset;
        if ($done || $state['prune_index'] >= $state['prune_total']) {
            $state['phase'] = 'cleanup';
        }
        MCP_Guard::save($job, $state);
        $pct = $state['prune_total'] ? ($state['prune_index'] / $state['prune_total']) : 1;
        return [
            'job' => $job,
            'phase' => $state['phase'],
            'progress' => min(92, 87 + (int) round($pct * 5)),
            'message' => $state['phase'] === 'cleanup' ? 'Limpieza exacta terminada. Retirando tablas antiguas…' : 'Eliminando archivos sobrantes del destino…',
            'current' => $state['prune_index'],
            'total' => $state['prune_total'],
        ];
    }

    private static function step_cleanup(string $job, array $state): array {
        $state['phase'] = 'finalize'; MCP_Guard::save($job, $state);
        return ['job' => $job, 'phase' => 'finalize', 'progress' => 97, 'message' => 'Comprobando la instalación antes de retirar datos de recuperación…'];
    }

    private static function step_finalize(string $job, array $state): array {
        global $wpdb;

        $new_home = rtrim((string) $state['new_home'], '/');
        $new_site = rtrim((string) $state['new_site'], '/');
        if (self::table_exists($wpdb->options)) {
            if ($wpdb->update($wpdb->options, ['option_value' => $new_home], ['option_name' => 'home']) === false) {
                MCP_Security::add_warning($state, 'No se pudo forzar la opción home del destino.');
            }
            if ($wpdb->update($wpdb->options, ['option_value' => $new_site], ['option_name' => 'siteurl']) === false) {
                MCP_Security::add_warning($state, 'No se pudo forzar la opción siteurl del destino.');
            }
            $wpdb->delete($wpdb->options, ['option_name' => 'rewrite_rules']);
        }

        // El núcleo del destino se conserva. Si es más nuevo que el origen, actualiza su esquema de BD antes de salir del modo seguro.
        $upgrade_file = rtrim(ABSPATH, '/\\') . '/wp-admin/includes/upgrade.php';
        if (is_file($upgrade_file)) {
            require_once $upgrade_file;
            if (function_exists('wp_upgrade')) {
                wp_upgrade();
            }
        }

        wp_cache_flush();
        if (function_exists('opcache_reset')) {
            @opcache_reset();
        }
        @unlink(rtrim(ABSPATH, '/\\') . '/.maintenance');

        $state['phase'] = 'commit';
        MCP_Guard::save($job, $state);
        return ['job' => $job, 'phase' => 'commit', 'progress' => 98, 'message' => 'Validación final guardada. Completando la limpieza…'];
    }

    private static function step_commit(string $job, array $state): array {
        foreach ((array) $state['old_table_map'] as $meta) { self::drop_table_if_exists($meta['old']); }
        self::drop_table_if_exists(MCP_Guard::checkpoint_table($job));
        $state['phase'] = 'done'; MCP_Guard::save($job, $state);
        self::remove_recovery_mode($state);
        MCP_Security::rrmdir(MCP_Security::job_dir($job) . '/rollback');
        foreach (['sql_path','entries_path','prune_path'] as $key) { if (!empty($state[$key])) { @unlink($state[$key]); } }
        if (empty($state['archive_is_server_copy']) && !empty($state['archive_path'])) { @unlink($state['archive_path']); }
        return ['job' => $job, 'phase' => 'done', 'progress' => 100, 'message' => 'Clonación completada.', 'login_url' => wp_login_url(), 'warnings' => array_values(array_unique((array) $state['warnings']))];
    }

    private static function remove_recovery_mode(array $state): void {
        if (!empty($state['recovery_mu']) && is_file($state['recovery_mu'])) {
            @unlink($state['recovery_mu']);
        }
        if (!empty($state['recovery_theme']) && is_dir($state['recovery_theme'])) {
            MCP_Security::rrmdir($state['recovery_theme']);
        }
    }

    private static function target_tables_with_prefix(string $prefix): array {
        global $wpdb;
        $like = $wpdb->esc_like($prefix) . '%';
        $tables = $wpdb->get_col($wpdb->prepare('SHOW TABLES LIKE %s', $like));
        if ($wpdb->last_error !== '' || !is_array($tables)) { throw new RuntimeException('No se pudo enumerar las tablas de destino.'); }
        return is_array($tables) ? array_values(array_filter(array_map('strval', $tables))) : [];
    }

    private static function staging_table_for_suffix(array $state, string $suffix): string {
        foreach ((array) ($state['table_map'] ?? []) as $meta) {
            if ((string) ($meta['suffix'] ?? '') === $suffix) {
                return (string) ($meta['staging'] ?? '');
            }
        }
        return '';
    }

    private static function table_exists(string $table): bool {
        global $wpdb;
        if ($table === '') {
            return false;
        }
        $found = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table)));
        if ($wpdb->last_error !== '') { throw new RuntimeException('No se pudo comprobar la tabla: ' . $table); }
        return is_string($found) && $found === $table;
    }

    private static function drop_table_if_exists(string $table): void {
        global $wpdb;
        if ($table === '') {
            return;
        }
        $wpdb->query('SET FOREIGN_KEY_CHECKS=0');
        $result = $wpdb->query('DROP TABLE IF EXISTS ' . self::quote_identifier($table));
        if ($result === false) {
            throw new RuntimeException('No se pudo retirar la tabla temporal ' . $table . ': ' . $wpdb->last_error);
        }
    }

    private static function quote_identifier(string $identifier): string {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    private static function upload_error_message(int $code): string {
        switch ($code) {
            case UPLOAD_ERR_INI_SIZE:
            case UPLOAD_ERR_FORM_SIZE:
                return 'El ZIP supera el límite de subida configurado en PHP.';
            case UPLOAD_ERR_PARTIAL:
                return 'La subida del ZIP quedó incompleta.';
            case UPLOAD_ERR_NO_FILE:
                return 'No se recibió ningún archivo ZIP.';
            case UPLOAD_ERR_NO_TMP_DIR:
                return 'El servidor no tiene carpeta temporal para subidas.';
            case UPLOAD_ERR_CANT_WRITE:
                return 'El servidor no pudo escribir el ZIP subido.';
            case UPLOAD_ERR_EXTENSION:
                return 'Una extensión de PHP detuvo la subida del ZIP.';
            default:
                return 'Error de subida desconocido (código ' . $code . ').';
        }
    }
}
