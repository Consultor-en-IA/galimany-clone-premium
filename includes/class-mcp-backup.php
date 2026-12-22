<?php
if (!defined('ABSPATH')) {
    exit;
}

final class MCP_Backup {
    const FILES_PER_STEP = 100;
    const DB_ROWS_PER_STEP = 300;
    const RETENTION = 5;

    public static function bootstrap(): void {
        add_action('wp_ajax_mcp_backup_start', [__CLASS__, 'ajax_start']);
        add_action('wp_ajax_mcp_backup_step', [__CLASS__, 'ajax_step']);
    }

    public static function ajax_start(): void {
        MCP_Security::require_admin_ajax();
        MCP_Guard::begin_operation();
        MCP_Security::clean_old_jobs();

        if (is_multisite()) {
            wp_send_json_error(['message' => 'Esta versión está diseñada para instalaciones WordPress de sitio único.']);
        }
        if (!class_exists('ZipArchive')) {
            wp_send_json_error(['message' => 'El servidor no tiene activa la extensión PHP ZipArchive.']);
        }
        if (!MCP_Security::path_is_within(WP_CONTENT_DIR, ABSPATH)) {
            wp_send_json_error(['message' => 'WP_CONTENT_DIR está fuera de ABSPATH. Esta configuración avanzada no se copiará de forma incompleta: define una estructura estándar o usa una herramienta específica para contenido externo.']);
        }
        if (!MCP_Security::ensure_private_dir(MCP_Security::backup_dir()) || !MCP_Security::ensure_private_dir(MCP_Security::work_dir())) {
            wp_send_json_error(['message' => 'No se puede escribir en la carpeta privada de copias.']);
        }

        $encrypt = !empty($_POST['encrypt']);
        $password = isset($_POST['password']) ? (string) wp_unslash($_POST['password']) : '';
        if ($encrypt && strlen($password) < 14) {
            wp_send_json_error(['message' => 'La contraseña de cifrado debe tener al menos 14 caracteres.']);
        }
        if ($encrypt && !self::aes_supported()) {
            wp_send_json_error(['message' => 'Este servidor no soporta cifrado AES-256 en ZipArchive.']);
        }

        $job = MCP_Security::new_job_id();
        $job_dir = MCP_Security::job_dir($job);
        if (!MCP_Security::ensure_private_dir($job_dir)) {
            wp_send_json_error(['message' => 'No se pudo crear el directorio temporal de trabajo.']);
        }

        $host = wp_parse_url(home_url('/'), PHP_URL_HOST) ?: 'wordpress';
        $host = sanitize_title((string) $host) ?: 'wordpress';
        $archive_name = $host . '-' . gmdate('Ymd-His') . '-' . substr($job, 0, 8) . '.mcp.zip';
        $archive_path = $job_dir . '/archive.mcp.zip';
        $sql_path = $job_dir . '/database.sql';
        $files_path = $job_dir . '/files.ndjson';

        $scan = self::scan_files_to_list($files_path);
        if (is_wp_error($scan)) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => $scan->get_error_message()]);
        }

        $db = self::database_tables();
        if (is_wp_error($db)) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => $db->get_error_message()]);
        }

        $free = @disk_free_space(MCP_Security::backup_dir());
        $estimated_required = (int) ceil($scan['bytes'] + ($db['bytes'] * 1.6) + (100 * MB_IN_BYTES));
        if ($free !== false && $free < $estimated_required) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error([
                'message' => 'Espacio insuficiente para crear la copia con margen de seguridad. Libre: ' . size_format($free) . '; recomendado: ' . size_format($estimated_required) . '.',
            ]);
        }

        $state = [
            'type' => 'backup',
            'created_at' => time(),
            'phase' => 'files',
            'file_index' => 0,
            'file_offset' => 0,
            'file_total' => (int) $scan['count'],
            'source_bytes' => (int) $scan['bytes'],
            'wp_config_included' => !empty($scan['wp_config_included']),
            'tables' => $db['tables'],
            'db_estimated_bytes' => (int) $db['bytes'],
            'table_index' => 0,
            'table_offset' => 0,
            'db_rows' => 0,
            'archive_name' => $archive_name,
            'archive_path' => $archive_path,
            'sql_path' => $sql_path,
            'files_path' => $files_path,
            'encrypt' => $encrypt,
            'password_fingerprint' => $encrypt ? MCP_Security::token_hash($password) : '',
            'warnings' => (array) ($db['warnings'] ?? []),
        ];
        if (!MCP_Guard::save($job, $state)) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => 'No se pudo guardar el estado de la copia.']);
        }

        $zip = new ZipArchive();
        $res = $zip->open($archive_path, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        if ($res !== true) {
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => 'No se pudo crear el archivo ZIP. Código: ' . (string) $res]);
        }
        if (!$zip->close()) {
            @unlink($archive_path);
            MCP_Security::rrmdir($job_dir);
            wp_send_json_error(['message' => 'El servidor no pudo inicializar correctamente el ZIP.']);
        }
        @chmod($archive_path, 0600);

        wp_send_json_success([
            'job' => $job,
            'message' => 'Copia iniciada. Se han localizado ' . number_format_i18n($state['file_total']) . ' archivos.',
            'progress' => 1,
            'file_total' => $state['file_total'],
        ]);
    }

    public static function ajax_step(): void {
        MCP_Security::require_admin_ajax();
        $job = MCP_Security::safe_job_id((string) ($_POST['job'] ?? ''));
        $password = isset($_POST['password']) ? (string) wp_unslash($_POST['password']) : '';
        $state = MCP_Security::read_state($job);
        if (!$job || !$state || ($state['type'] ?? '') !== 'backup') {
            wp_send_json_error(['message' => 'Trabajo de copia no válido o caducado.']);
        }
        if (!empty($state['encrypt']) && (strlen($password) < 14 || !hash_equals((string) ($state['password_fingerprint'] ?? ''), MCP_Security::token_hash($password)))) {
            wp_send_json_error(['message' => 'Falta la contraseña de cifrado.']);
        }

        $lock = MCP_Security::acquire_job_lock($job);
        if (!$lock) {
            wp_send_json_error(['message' => 'La copia ya está procesando otro bloque. Reintenta en unos segundos.'], 409);
        }

        $state = MCP_Security::read_state($job);
        try {
            switch ($state['phase']) {
                case 'files':
                    $result = self::step_files($job, $state, $password);
                    break;
                case 'database':
                    $result = self::step_database($job, $state);
                    break;
                case 'finalize':
                    $result = self::step_finalize($job, $state, $password);
                    break;
                case 'done':
                    $result = self::response_done($state);
                    break;
                default:
                    throw new RuntimeException('Fase de copia desconocida.');
            }
            MCP_Security::release_job_lock($lock);
            wp_send_json_success($result);
        } catch (Throwable $e) {
            $state = MCP_Security::read_state($job) ?: $state;
            MCP_Security::add_warning($state, 'ERROR: ' . $e->getMessage());
            $state['last_error'] = $e->getMessage();
            MCP_Security::write_state($job, $state);
            MCP_Security::release_job_lock($lock);
            wp_send_json_error(['message' => $e->getMessage()]);
        }
    }

    private static function scan_files_to_list(string $files_path) {
        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        $backup_dir = rtrim(wp_normalize_path(MCP_Security::backup_dir()), '/');
        $fh = @fopen($files_path, 'wb');
        if (!$fh) {
            return new WP_Error('list_failed', 'No se pudo crear la lista temporal de archivos.');
        }

        $count = 0;
        $bytes = 0;
        $wp_config_included = false;

        try {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::LEAVES_ONLY
            );
            foreach ($it as $info) {
                $path = wp_normalize_path($info->getPathname());
                if (MCP_Security::path_is_within($path, $backup_dir)) {
                    continue;
                }
                if ($info->isLink() || !$info->isFile()) { continue; }
                if (!$info->isReadable()) { throw new RuntimeException('Archivo no legible: ' . $path); }
                $rel = ltrim(substr($path, strlen($root)), '/');
                if ($rel === '' || MCP_Guard::excluded($rel) || !MCP_Security::is_safe_relative_path($rel)) {
                    continue;
                }
                if (!MCP_Guard::portable_path($rel)) { throw new RuntimeException('Ruta no portable: ' . $rel); }
                $max_file = defined('MCP_MAX_FILE_BYTES') ? (int) MCP_MAX_FILE_BYTES : 64 * MB_IN_BYTES;
                if ($info->getSize() > $max_file) { throw new RuntimeException('Archivo demasiado grande para el presupuesto de esta configuración: ' . $rel); }
                $line = wp_json_encode($rel, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
                if (@fwrite($fh, $line) !== strlen($line)) {
                    throw new RuntimeException('No se pudo completar la lista temporal de archivos.');
                }
                $count++;
                $bytes += (int) $info->getSize();
                if (strcasecmp($rel, 'wp-config.php') === 0) {
                    $wp_config_included = true;
                }
            }
        } catch (Throwable $e) {
            fclose($fh);
            @unlink($files_path);
            return new WP_Error('scan_failed', 'No se pudo recorrer toda la instalación: ' . $e->getMessage());
        }

        fclose($fh);
        @chmod($files_path, 0600);
        return [
            'count' => $count,
            'bytes' => $bytes,
            'wp_config_included' => $wp_config_included,
        ];
    }

    private static function database_tables() {
        global $wpdb;

        $rows = $wpdb->get_results('SHOW TABLE STATUS', ARRAY_A);
        if ($wpdb->last_error !== '' || !is_array($rows)) {
            return new WP_Error('db_tables', 'No se pudo obtener la lista de tablas de WordPress.');
        }

        $tables = [];
        $bytes = 0;
        $warnings = [];
        foreach ($rows as $row) {
            $table = (string) ($row['Name'] ?? '');
            $engine = (string) ($row['Engine'] ?? '');
            if ($table === '' || strpos($table, $wpdb->prefix) !== 0) {
                continue;
            }
            if ($engine !== '' && strcasecmp($engine, 'InnoDB') !== 0) { return new WP_Error('unsafe_engine', 'La copia recuperable requiere InnoDB: ' . $table); }
            if ($engine === '') {
                $warnings[] = 'Objeto de base de datos no incluido por no ser una tabla física: ' . $table;
                continue;
            }
            try { $primary = MCP_Guard::primary_columns($table); }
            catch (Throwable $e) { return new WP_Error('db_primary', $e->getMessage()); }
            if (!$primary) { return new WP_Error('db_primary', 'La tabla requiere una clave primaria para una migración recuperable: ' . $table); }
            $suffix = substr($table, strlen($wpdb->prefix));
            $size = (int) ($row['Data_length'] ?? 0) + (int) ($row['Index_length'] ?? 0);
            $tables[] = [
                'name' => $table,
                'suffix' => $suffix,
                'prefixed' => true,
                'engine' => $engine,
                'estimated_bytes' => $size,
            ];
            $bytes += $size;
        }

        $triggers = $wpdb->get_results('SHOW TRIGGERS', ARRAY_A);
        if ($wpdb->last_error !== '' || !is_array($triggers)) { return new WP_Error('db_triggers', 'No se pudo comprobar la existencia de triggers. La copia se ha detenido.'); }
        if (is_array($triggers)) {
            foreach ($triggers as $trigger) {
                $table = (string) ($trigger['Table'] ?? '');
                $name = (string) ($trigger['Trigger'] ?? '');
                if ($table !== '' && strpos($table, $wpdb->prefix) === 0) {
                    $warnings[] = 'Trigger no incluido en la copia: ' . ($name !== '' ? $name : $table);
                }
            }
        }

        if (!$tables) {
            return new WP_Error('db_tables', 'No se encontraron tablas con el prefijo actual de WordPress.');
        }
        return ['tables' => $tables, 'bytes' => $bytes, 'warnings' => array_slice(array_values(array_unique($warnings)), 0, MCP_Security::MAX_WARNINGS)];
    }

    private static function step_files(string $job, array $state, string $password): array {
        $fh = @fopen($state['files_path'], 'rb');
        if (!$fh) {
            throw new RuntimeException('La lista temporal de archivos está dañada.');
        }
        $offset = (int) ($state['file_offset'] ?? 0);
        if ($offset > 0 && @fseek($fh, $offset) !== 0) {
            fclose($fh);
            throw new RuntimeException('No se pudo reanudar la lista de archivos.');
        }

        $zip = new ZipArchive();
        $res = $zip->open($state['archive_path'], ZipArchive::CREATE);
        if ($res !== true) {
            fclose($fh);
            throw new RuntimeException('No se pudo abrir el ZIP de trabajo. Código: ' . (string) $res);
        }
        if (!empty($state['encrypt'])) {
            $zip->setPassword($password);
        }

        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        $processed = 0;
        $bytes = 0; $deadline = microtime(true) + 5;
        while (!feof($fh) && $processed < self::FILES_PER_STEP && ($processed === 0 || ($bytes < 8 * MB_IN_BYTES && microtime(true) < $deadline))) {
            $line = fgets($fh);
            if ($line === false) {
                break;
            }
            $rel = json_decode(trim($line), true);
            if (!is_string($rel) || !MCP_Security::is_safe_relative_path($rel)) {
                MCP_Security::add_warning($state, 'Se omitió una entrada inválida de la lista de archivos.');
                $processed++;
                continue;
            }
            $source = $root . '/' . $rel;
            if (!is_file($source) || !is_readable($source)) {
                throw new RuntimeException('Archivo no accesible durante la copia: ' . $rel);
                $processed++;
                continue;
            }
            $bytes += (int) filesize($source);
            $entry = 'files/' . $rel;
            if (!$zip->addFile($source, $entry)) {
                throw new RuntimeException('No se pudo añadir al ZIP: ' . $rel);
                $processed++;
                continue;
            }
            if (!empty($state['encrypt']) && !$zip->setEncryptionName($entry, ZipArchive::EM_AES_256, $password)) {
                $zip->close();
                fclose($fh);
                throw new RuntimeException('El servidor no pudo cifrar AES-256 la entrada: ' . $rel);
            }
            $processed++;
        }

        $new_offset = ftell($fh);
        $done = feof($fh);
        fclose($fh);
        if (!$zip->close()) {
            throw new RuntimeException('No se pudo cerrar correctamente el ZIP después de añadir archivos.');
        }

        $state['file_index'] = min((int) $state['file_total'], (int) $state['file_index'] + $processed);
        $state['file_offset'] = $new_offset;
        if ($done || $state['file_index'] >= $state['file_total']) {
            $state['phase'] = 'database';
            $written = @file_put_contents($state['sql_path'], self::sql_header(), LOCK_EX);
            if ($written === false) {
                throw new RuntimeException('No se pudo crear el volcado temporal de base de datos.');
            }
            @chmod($state['sql_path'], 0600);
        }
        if (!MCP_Guard::save($job, $state)) {
            throw new RuntimeException('No se pudo guardar el avance de la copia.');
        }

        $file_pct = $state['file_total'] > 0 ? ($state['file_index'] / $state['file_total']) : 1;
        return [
            'job' => $job,
            'phase' => $state['phase'],
            'message' => $state['phase'] === 'database' ? 'Archivos completados. Copiando base de datos…' : 'Copiando archivos…',
            'progress' => min(68, 2 + (int) round($file_pct * 66)),
            'current' => $state['file_index'],
            'total' => $state['file_total'],
        ];
    }

    private static function step_database(string $job, array $state): array {
        global $wpdb;

        if (isset($state['sql_committed_bytes'])) {
            $fh = @fopen($state['sql_path'], 'c+b');
            if (!$fh || !ftruncate($fh, (int) $state['sql_committed_bytes'])) { if ($fh) { fclose($fh); } throw new RuntimeException('No se pudo recuperar el checkpoint SQL.'); }
            fclose($fh);
        }
        $tables = (array) $state['tables'];
        $table_index = (int) $state['table_index'];
        if ($table_index >= count($tables)) {
            if (@file_put_contents($state['sql_path'], "\nSET FOREIGN_KEY_CHECKS=1;\n", FILE_APPEND | LOCK_EX) === false) {
                throw new RuntimeException('No se pudo finalizar el volcado SQL.');
            }
            $state['phase'] = 'finalize';
            MCP_Guard::save($job, $state);
            return [
                'job' => $job,
                'phase' => 'finalize',
                'message' => 'Base de datos completada. Verificando y cerrando la copia…',
                'progress' => 90,
            ];
        }

        $table_meta = $tables[$table_index];
        $table = (string) $table_meta['name'];
        $token_name = '{MCP_PREFIX}' . (string) $table_meta['suffix'];
        $offset = (int) $state['table_offset'];
        $quoted_table = self::quote_identifier($table);

        if ($offset === 0) {
            $create_row = $wpdb->get_row('SHOW CREATE TABLE ' . $quoted_table, ARRAY_N);
            if ($wpdb->last_error !== '' || !is_array($create_row) || empty($create_row[1])) {
                throw new RuntimeException('No se pudo leer CREATE TABLE de ' . $table . ': ' . $wpdb->last_error);
            }
            $create_sql = (string) $create_row[1];
            $create_sql = preg_replace('/^CREATE TABLE\s+`?' . preg_quote($table, '/') . '`?/i', 'CREATE TABLE `' . $token_name . '`', $create_sql, 1);
            $create_sql = str_replace(["\r", "\n", "\t"], ' ', $create_sql);
            $block = "\n-- MCP_TABLE_BEGIN " . base64_encode($table) . "\nDROP TABLE IF EXISTS `{$token_name}`;\n{$create_sql};\n";
            if (@file_put_contents($state['sql_path'], $block, FILE_APPEND | LOCK_EX) === false) {
                throw new RuntimeException('No se pudo escribir la definición SQL de ' . $table . '.');
            }
        }

        $columns = $wpdb->get_col('SHOW COLUMNS FROM ' . $quoted_table, 0);
        if ($wpdb->last_error !== '' || !is_array($columns) || !$columns) {
            throw new RuntimeException('No se pudieron leer columnas de ' . $table . ': ' . $wpdb->last_error);
        }

        $pk_cols = MCP_Guard::primary_columns($table);
        $order_sql = '';
        if ($pk_cols) {
            $order_sql = ' ORDER BY ' . implode(',', array_map([__CLASS__, 'quote_identifier'], $pk_cols));
        }

        $rows = $wpdb->get_results(
            'SELECT * FROM ' . $quoted_table . $order_sql . ' LIMIT ' . self::DB_ROWS_PER_STEP . ' OFFSET ' . $offset,
            ARRAY_A
        );
        if ($wpdb->last_error !== '' || !is_array($rows)) {
            throw new RuntimeException('Error leyendo datos de la tabla ' . $table . '.');
        }

        if ($rows) {
            $cols_sql = implode(',', array_map([__CLASS__, 'quote_identifier'], $columns));
            $fh = @fopen($state['sql_path'], 'ab');
            if (!$fh) {
                throw new RuntimeException('No se puede escribir el volcado SQL.');
            }
            foreach ($rows as $row) {
                $values = [];
                foreach ($columns as $column) {
                    $values[] = self::sql_value($row[$column] ?? null);
                }
                $line = 'INSERT INTO `' . $token_name . '` (' . $cols_sql . ') VALUES (' . implode(',', $values) . ");\n";
                if (@fwrite($fh, $line) !== strlen($line)) {
                    fclose($fh);
                    throw new RuntimeException('El volcado SQL quedó incompleto por un error de escritura.');
                }
            }
            fclose($fh);
            $state['table_offset'] = $offset + count($rows);
            $state['db_rows'] += count($rows);
        }

        if (count($rows) < self::DB_ROWS_PER_STEP) {
            if (@file_put_contents($state['sql_path'], "-- MCP_TABLE_END\n", FILE_APPEND | LOCK_EX) === false) {
                throw new RuntimeException('No se pudo cerrar el bloque SQL de ' . $table . '.');
            }
            $state['table_index']++;
            $state['table_offset'] = 0;
        }

        if (!MCP_Guard::save($job, $state)) {
            throw new RuntimeException('No se pudo guardar el avance de la base de datos.');
        }
        $table_pct = count($tables) ? ($state['table_index'] / count($tables)) : 1;
        return [
            'job' => $job,
            'phase' => 'database',
            'message' => 'Copiando base de datos… ' . $table,
            'progress' => min(89, 69 + (int) round($table_pct * 20)),
            'current_table' => min($state['table_index'] + 1, count($tables)),
            'total_tables' => count($tables),
        ];
    }

    private static function step_finalize(string $job, array $state, string $password): array {
        global $wpdb, $wp_version;

        if (!is_file($state['sql_path']) || filesize($state['sql_path']) < 1) {
            throw new RuntimeException('El volcado SQL no existe o está vacío.');
        }
        $sql_sha256 = hash_file('sha256', $state['sql_path']);
        if (!$sql_sha256) {
            throw new RuntimeException('No se pudo calcular la integridad de database.sql.');
        }

        $file_hashes = [];
        $hash_zip = new ZipArchive();
        if ($hash_zip->open($state['archive_path']) !== true) { throw new RuntimeException('No se pudo verificar el ZIP de trabajo.'); }
        if (!empty($state['encrypt'])) { $hash_zip->setPassword($password); }
        for ($i = 0; $i < $hash_zip->numFiles; $i++) {
            $name = $hash_zip->getNameIndex($i);
            if (strpos($name, 'files/') !== 0) { continue; }
            $stream = $hash_zip->getStream($name);
            if (!$stream) { throw new RuntimeException('No se pudo verificar ' . $name); }
            $ctx = hash_init('sha256'); hash_update_stream($ctx, $stream); fclose($stream);
            $file_hashes[substr($name, 6)] = hash_final($ctx);
        }
        $hash_zip->close();
        if (count($file_hashes) !== (int) $state['file_total']) { throw new RuntimeException('La copia no contiene todos los archivos esperados.'); }
        $manifest = [
            'format' => 'galimany-clone-premium',
            'format_version' => 2,
            'plugin_version' => MCP_VERSION,
            'created_utc' => gmdate('c'),
            'source' => [
                'home_url' => home_url('/'),
                'site_url' => site_url('/'),
                'host' => wp_parse_url(home_url('/'), PHP_URL_HOST),
                'table_prefix' => $wpdb->prefix,
                'wp_version' => $wp_version,
                'php_version' => PHP_VERSION,
                'is_multisite' => is_multisite(),
                'content_dir_relative' => trim(MCP_Security::normalize_relative_path(str_replace(rtrim(wp_normalize_path(ABSPATH), '/'), '', wp_normalize_path(WP_CONTENT_DIR))), '/'),
            ],
            'backup' => [
                'files' => (int) $state['file_total'],
                'file_hashes' => $file_hashes,
                'source_bytes' => (int) $state['source_bytes'],
                'db_rows' => (int) $state['db_rows'],
                'db_estimated_bytes' => (int) ($state['db_estimated_bytes'] ?? 0),
                'database_sha256' => $sql_sha256,
                'tables' => $state['tables'],
                'encrypted' => !empty($state['encrypt']),
                'wp_config_included' => !empty($state['wp_config_included']),
            ],
            'restore_rules' => [
                'preserve_target_wp_config' => true,
                'preserve_target_environment' => true,
                'preserve_target_wordpress_core' => true,
                'preserve_clone_plugin' => true,
            ],
            'warnings' => array_values(array_unique((array) $state['warnings'])),
        ];

        $zip = new ZipArchive();
        $res = $zip->open($state['archive_path'], ZipArchive::CREATE);
        if ($res !== true) {
            throw new RuntimeException('No se pudo abrir el ZIP para finalizar.');
        }
        if (!empty($state['encrypt'])) {
            $zip->setPassword($password);
        }

        if (!$zip->addFile($state['sql_path'], 'database.sql')) {
            $zip->close();
            throw new RuntimeException('No se pudo añadir la base de datos al ZIP.');
        }
        $manifest_json = wp_json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($manifest_json) || !$zip->addFromString('manifest.json', $manifest_json)) {
            $zip->close();
            throw new RuntimeException('No se pudo añadir el manifiesto al ZIP.');
        }
        if (!empty($state['encrypt'])) {
            foreach (['database.sql', 'manifest.json'] as $entry) {
                if (!$zip->setEncryptionName($entry, ZipArchive::EM_AES_256, $password)) {
                    $zip->close();
                    throw new RuntimeException('No se pudo cifrar la copia con AES-256.');
                }
            }
        }
        if (!$zip->close()) {
            throw new RuntimeException('El ZIP no se pudo cerrar correctamente.');
        }

        clearstatcache(true, $state['archive_path']);
        $archive_size = is_file($state['archive_path']) ? (int) filesize($state['archive_path']) : 0;
        if ($archive_size <= 0) {
            throw new RuntimeException('El ZIP final está vacío o no es legible.');
        }
        $archive_sha = hash_file('sha256', $state['archive_path']);
        if (!$archive_sha) {
            throw new RuntimeException('No se pudo calcular SHA-256 del ZIP final.');
        }

        // Verificación final: el ZIP debe poder abrirse y contener los dos metadatos esenciales.
        $verify = new ZipArchive();
        $res = $verify->open($state['archive_path']);
        if ($res !== true) {
            throw new RuntimeException('La verificación final del ZIP ha fallado.');
        }
        if (!empty($state['encrypt'])) {
            $verify->setPassword($password);
        }
        $ok_manifest = $verify->getFromName('manifest.json') !== false;
        $ok_sql = $verify->statName('database.sql') !== false;
        $verify->close();
        if (!$ok_manifest || !$ok_sql) {
            throw new RuntimeException('La copia final no supera la verificación de integridad interna.');
        }

        $published = MCP_Security::backup_dir() . '/' . $state['archive_name'];
        $publish_tmp = $published . '.publishing-' . $job;
        if (!@copy($state['archive_path'], $publish_tmp) || hash_file('sha256', $publish_tmp) !== $archive_sha || !@rename($publish_tmp, $published)) {
            @unlink($publish_tmp); throw new RuntimeException('No se pudo publicar la copia en la carpeta privada.');
        }
        @chmod($published, 0600);
        $work_archive = $state['archive_path'];
        $state['archive_path'] = $published;
        $state['phase'] = 'done';
        $state['archive_size'] = $archive_size;
        $state['sha256'] = $archive_sha;
        if (!MCP_Guard::save($job, $state)) {
            throw new RuntimeException('La copia se creó, pero no se pudo guardar su estado final.');
        }

        @unlink($work_archive);
        @unlink($state['sql_path']);
        @unlink($state['files_path']);
        self::enforce_retention(self::RETENTION, $state['archive_path']);

        return self::response_done($state);
    }

    private static function response_done(array $state): array {
        $download = wp_nonce_url(
            admin_url('admin-post.php?action=mcp_download_backup&file=' . rawurlencode($state['archive_name'])),
            'mcp_download_backup'
        );
        return [
            'phase' => 'done',
            'message' => 'Copia completada y verificada.',
            'progress' => 100,
            'archive_name' => $state['archive_name'],
            'archive_size' => (int) ($state['archive_size'] ?? 0),
            'sha256' => (string) ($state['sha256'] ?? ''),
            'download_url' => $download,
            'warnings' => (array) ($state['warnings'] ?? []),
        ];
    }

    private static function sql_header(): string {
        return "-- Galimany Clone Premium database export\nSET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\nSET FOREIGN_KEY_CHECKS=0;\n";
    }

    private static function sql_value($value): string {
        global $wpdb;
        if ($value === null) {
            return 'NULL';
        }
        return "'" . $wpdb->remove_placeholder_escape($wpdb->_real_escape((string) $value)) . "'";
    }

    private static function quote_identifier(string $identifier): string {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    public static function aes_supported(): bool {
        return class_exists('ZipArchive') && defined('ZipArchive::EM_AES_256') && method_exists('ZipArchive', 'setEncryptionName');
    }

    private static function enforce_retention(int $keep, string $current): void {
        $backups = MCP_Security::list_backups();
        $kept = 0;
        foreach ($backups as $backup) {
            $kept++;
            if ($backup['path'] === $current) {
                continue;
            }
            if ($kept > $keep) {
                @unlink($backup['path']);
            }
        }
    }
}
