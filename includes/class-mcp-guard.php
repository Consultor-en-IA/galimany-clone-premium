<?php
if (!defined('ABSPATH')) { exit; }

/** Safety and durable recovery primitives. No application tables are renamed here. */
final class MCP_Guard {
    private static $site_lock = null;

    public static function private_base(bool $work = false): string {
        $id = substr(hash('sha256', wp_normalize_path(ABSPATH)), 0, 20);
        $base = $work ? get_temp_dir() : dirname(rtrim(wp_normalize_path(ABSPATH), '/')) . '/';
        $path = rtrim(wp_normalize_path($base), '/') . '/galimany-clone-' . ($work ? 'work-' : 'private-') . $id;
        return $path;
    }

    public static function assert_private(string $path): void {
        $path = wp_normalize_path($path);
        foreach ([ABSPATH, (string) ($_SERVER['DOCUMENT_ROOT'] ?? '')] as $root) {
            if ($root !== '' && MCP_Security::path_is_within($path, wp_normalize_path($root))) {
                throw new RuntimeException('La carpeta de copias debe estar fuera del directorio público. Define MCP_BACKUP_DIR con una ruta privada.');
            }
        }
        $cursor = $path;
        while (!file_exists($cursor) && dirname($cursor) !== $cursor) { $cursor = dirname($cursor); }
        if (is_link($cursor)) { throw new RuntimeException('La carpeta privada no puede atravesar enlaces simbólicos.'); }
        $real = realpath($cursor);
        if ($real) {
            foreach ([ABSPATH, (string) ($_SERVER['DOCUMENT_ROOT'] ?? '')] as $root) {
                if ($root !== '' && MCP_Security::path_is_within(wp_normalize_path($real), wp_normalize_path($root))) {
                    throw new RuntimeException('La ruta privada resuelve dentro del directorio público.');
                }
            }
        }
    }

    public static function secure_legacy_storage(): void {
        foreach (['meridian-clone-private', 'galimany-clone-private'] as $legacy_name) {
            self::secure_legacy_dir(rtrim(wp_normalize_path(WP_CONTENT_DIR), '/') . '/' . $legacy_name);
        }
    }

    private static function secure_legacy_dir(string $legacy): void {
        if (!is_dir($legacy)) { return; }
        $private = MCP_Security::backup_dir();
        self::assert_private($private);
        if (is_link($legacy) || !MCP_Security::ensure_private_dir($private)) {
            throw new RuntimeException('No se pudo retirar el almacenamiento antiguo del directorio público.');
        }
        foreach (glob($legacy . '/.work/*/state.json') ?: [] as $path) {
            $state = json_decode((string) file_get_contents($path), true);
            if (is_array($state) && !in_array($state['phase'] ?? '', ['done', 'released'], true)) {
                throw new RuntimeException('Termina o libera el trabajo de la versión anterior antes de actualizar. Su almacenamiento público debe trasladarse a una ruta privada.');
            }
        }
        $target = $private . '/legacy-' . gmdate('Ymd-His') . '-' . substr(MCP_Security::new_job_id(), 0, 8);
        if (!@rename($legacy, $target)) {
            throw new RuntimeException('No se pudo mover el almacenamiento anterior fuera del webroot. Trasládalo a una ruta privada antes de continuar.');
        }
        foreach (glob($target . '/*.mcp.zip') ?: [] as $file) {
            $destination = $private . '/' . basename($file);
            if (file_exists($destination)) { $destination = $private . '/legacy-' . substr(hash_file('sha256', $file), 0, 8) . '-' . basename($file); }
            if (!@rename($file, $destination)) { throw new RuntimeException('La copia antigua está protegida, pero no se pudo incorporar a la lista de copias.'); }
        }
    }


    public static function begin_operation(): void {
        try {
            self::assert_private(MCP_Security::backup_dir());
            self::secure_legacy_storage();
            self::assert_private(MCP_Security::work_dir());
            if (!MCP_Security::ensure_private_dir(MCP_Security::work_dir())) {
                throw new RuntimeException('No se puede escribir en la carpeta privada de trabajo.');
            }
            self::$site_lock = fopen(MCP_Security::work_dir() . '/site.lock', 'c');
            if (!self::$site_lock || !flock(self::$site_lock, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('Otra operación está iniciándose en este sitio.');
            }
            foreach (glob(MCP_Security::work_dir() . '/*/state.json') ?: [] as $path) {
                $state = MCP_Security::read_state(basename(dirname($path)));
                if ($state && !in_array($state['phase'] ?? '', ['done', 'released'], true)) {
                    if (($state['type'] ?? '') === 'backup' && ($_POST['action'] ?? '') === 'mcp_backup_start' && time() - (int) ($state['updated_at'] ?? 0) < MCP_Security::MAX_JOB_AGE) {
                        wp_send_json_success(['job' => basename(dirname($path)), 'phase' => $state['phase'], 'progress' => 1, 'message' => 'Reanudando la copia pendiente.']);
                    }
                    // Restore jobs retain their recovery data until explicitly resumed or released.
                    if (($state['type'] ?? '') === 'restore' || time() - (int) ($state['updated_at'] ?? 0) < MCP_Security::MAX_JOB_AGE) {
                        throw new RuntimeException('Hay un trabajo pendiente. Reanúdalo o libera la restauración antes de iniciar otro.');
                    }
                }
            }
        } catch (Throwable $e) {
            wp_send_json_error(['message' => $e->getMessage()], 409);
        }
    }

    public static function save(string $job, array $state): bool {
        if (($state['type'] ?? '') === 'backup' && isset($state['sql_path']) && is_file($state['sql_path'])) {
            clearstatcache(true, $state['sql_path']);
            $state['sql_committed_bytes'] = filesize($state['sql_path']);
        }
        if (!MCP_Security::write_state($job, $state)) {
            throw new RuntimeException('No se pudo guardar el estado de forma duradera. Reintenta cuando la carpeta vuelva a ser escribible.');
        }
        return true;
    }

    public static function primary_columns(string $table): array {
        global $wpdb;
        $rows = $wpdb->get_results('SHOW KEYS FROM ' . self::qi($table) . " WHERE Key_name = 'PRIMARY'", ARRAY_A);
        if ($wpdb->last_error !== '' || !is_array($rows)) { throw new RuntimeException('No se pudieron leer las claves primarias: ' . $wpdb->last_error); }
        usort($rows, static fn($a, $b) => (int) $a['Seq_in_index'] <=> (int) $b['Seq_in_index']);
        return array_column($rows, 'Column_name');
    }

    public static function excluded(string $rel): bool {
        $p = strtolower($rel);
        $base = basename($p);
        return $p === 'wp-config.php'
            || preg_match('#(^|/)(?:\.git|\.svn|galimany-clone-private|meridian-clone-private|\.env(?:\.[^/]*)?)(/|$)#', $p)
            || preg_match('/\.(?:pem|key|p12|pfx|log|sql|mcp\.zip)$/', $base)
            || preg_match('#(^|/)(?:updraft|ai1wm-backups|backups?|cache|tmp|temp)(/|$)#', $p)
            || strpos($p, '.mcp-tmp-') !== false;
    }

    public static function portable_path(string $path): bool {
        foreach (explode('/', $path) as $part) {
            if (strlen($part) > 240 || preg_match('/[\x00-\x1f\x7f:<>|?*]/', $part) || preg_match('/[. ]$/', $part)
                || preg_match('/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i', $part)) { return false; }
        }
        return strlen($path) < 2048;
    }

    public static function checkpoint_table(string $job): string {
        if (!MCP_Security::safe_job_id($job)) { throw new RuntimeException('Identificador de trabajo inválido.'); }
        return 'mcpjob_' . $job;
    }

    public static function query(string $sql): void {
        global $wpdb;
        if ($wpdb->query($sql) === false) { throw new RuntimeException('Error de base de datos: ' . $wpdb->last_error); }
    }

    public static function qi(string $name): string { return chr(96) . str_replace(chr(96), chr(96) . chr(96), $name) . chr(96); }

    public static function validate_statement(string $sql, array $allowed): void {
        $q = chr(96);
        $identifier = $q . '[^' . $q . ']+' . $q;
        $literal = "'(?:\\\\.|''|[^'\\\\])*'";
        if (preg_match('/^SET (?:SQL_MODE=\'NO_AUTO_VALUE_ON_ZERO\'|FOREIGN_KEY_CHECKS=[01]);$/i', $sql)) { return; }
        if (!preg_match('/^(DROP TABLE IF EXISTS|CREATE TABLE|INSERT INTO)\s+' . $q . '([^' . $q . ']+)' . $q . '/i', $sql, $m) || empty($allowed[$m[2]])) {
            throw new RuntimeException('SQL rechazado: tabla o instrucción fuera del formato de copia.');
        }
        $verb = strtoupper($m[1]);
        if ($verb === 'DROP TABLE IF EXISTS') {
            if (!preg_match('/^DROP TABLE IF EXISTS\s+' . $identifier . '\s*;$/i', $sql)) { throw new RuntimeException('SQL rechazado: DROP debe contener una sola tabla de staging.'); }
            return;
        }
        if ($verb === 'INSERT INTO') {
            $value = '(?:' . $literal . '|NULL)';
            if (!preg_match('/^INSERT INTO\s+' . $identifier . '\s*\(' . $identifier . '(?:\s*,\s*' . $identifier . ')*\)\s+VALUES\s*\(' . $value . '(?:\s*,\s*' . $value . ')*\)\s*;$/is', $sql)) {
                throw new RuntimeException('SQL rechazado: solo se admiten INSERT con valores literales del exportador.');
            }
            return;
        }
        $stripped = preg_replace('/' . $literal . '|' . $q . '(?:' . $q . $q . '|[^' . $q . '])*' . $q . '/s', ' QA_LITERAL ', $sql);
        if (!is_string($stripped) || preg_match('/\/\*|--|#|;\s*\S|\b(?:SELECT|OUTFILE|INFILE|TABLESPACE|CONNECTION|UNION|TRIGGER|PROCEDURE|FUNCTION|GRANT|LOAD|ATTACH)\b|\b(?:DATA|INDEX)\s+DIRECTORY/i', $stripped)) {
            throw new RuntimeException('SQL rechazado: definición de tabla con operaciones no permitidas.');
        }
        if (!preg_match('/^CREATE TABLE\s+' . $identifier . '\s*\(/i', $sql) || !preg_match('/\)\s*ENGINE=InnoDB\b.*;$/is', $sql)) {
            throw new RuntimeException('La copia requiere tablas InnoDB para una importación recuperable.');
        }
        preg_match_all('/\b([A-Za-z_][A-Za-z_0-9]*)\s*\(/', $stripped, $functions);
        $safe = ['qa_literal','int','integer','tinyint','smallint','mediumint','bigint','varchar','char','varbinary','binary','decimal','numeric','float','double','real','bit','enum','set','datetime','timestamp','time','year','key','unique','primary','index','foreign','check','current_timestamp'];
        foreach ($functions[1] as $function) {
            if (!in_array(strtolower($function), $safe, true)) { throw new RuntimeException('SQL rechazado: expresión no admitida en CREATE TABLE.'); }
        }
        preg_match_all('/\bREFERENCES\s+' . $q . '([^' . $q . ']+)' . $q . '/i', $sql, $refs);
        foreach ($refs[1] as $name) {
            if (empty($allowed[$name])) { throw new RuntimeException('SQL rechazado: referencia fuera de las tablas declaradas.'); }
        }
    }

    public static function journal_file(string $job, string $rel, string $target): void {
        $dir = MCP_Security::job_dir($job) . '/rollback';
        if (!wp_mkdir_p($dir)) { throw new RuntimeException('No se puede preparar la recuperación de archivos.'); }
        $key = hash('sha256', $rel);
        if (is_file($dir . '/' . $key . '.json')) {
            $previous = json_decode((string) file_get_contents($dir . '/' . $key . '.json'), true);
            if (!is_array($previous) || ($previous['rel'] ?? '') !== $rel) { throw new RuntimeException('Diario de recuperación dañado.'); }
            return;
        }
        $existed = is_file($target);
        $backup = $dir . '/' . $key . '.bin';
        if ($existed && (!@copy($target, $backup) || hash_file('sha256', $backup) !== hash_file('sha256', $target))) {
            throw new RuntimeException('No se pudo conservar el archivo original antes de reemplazar: ' . $rel);
        }
        $json = wp_json_encode(['rel' => $rel, 'existed' => $existed, 'backup' => $backup]);
        $metadata = $dir . '/' . $key . '.json';
        if (@file_put_contents($metadata . '.tmp', $json, LOCK_EX) !== strlen($json) || !@rename($metadata . '.tmp', $metadata)) {
            throw new RuntimeException('No se pudo guardar el diario de recuperación.');
        }
    }

    public static function rollback_files(string $job): void {
        $root = rtrim(wp_normalize_path(ABSPATH), '/');
        foreach (glob(MCP_Security::job_dir($job) . '/rollback/*.json') ?: [] as $path) {
            $item = json_decode(file_get_contents($path), true);
            if (!is_array($item) || !MCP_Security::is_safe_relative_path($item['rel'] ?? '')) { throw new RuntimeException('Diario de recuperación inválido.'); }
            $target = $root . '/' . $item['rel'];
            if (!MCP_Security::target_path_is_safe($target, ABSPATH)) { throw new RuntimeException('Destino de recuperación inseguro.'); }
            if ($item['existed']) {
                $temp = $target . '.mcp-rollback';
                if (!@copy($item['backup'], $temp) || !@rename($temp, $target)) { throw new RuntimeException('No se pudo recuperar: ' . $item['rel']); }
            } elseif (is_file($target) && !@unlink($target)) { throw new RuntimeException('No se pudo retirar: ' . $item['rel']); }
        }
    }

    public static function validate_files(ZipArchive $zip, array $manifest, string $password): void {
        $hashes = $manifest['backup']['file_hashes'] ?? null;
        if (!is_array($hashes)) { throw new RuntimeException('La copia no contiene hashes de archivos verificables. Genera una nueva copia con Galimany Clone 2.1.0 o posterior.'); }
        $count = 0;
        $seen = [];
        if ($password !== '') { $zip->setPassword($password); }
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $name = $zip->getNameIndex($i);
            $canonical = PHP_OS_FAMILY === 'Windows' ? strtolower($name) : $name;
            if (isset($seen[$canonical]) || !self::portable_path($name)) { throw new RuntimeException('ZIP rechazado: ruta duplicada o no portable.'); }
            $seen[$canonical] = true;
            if ($name === 'manifest.json' || $name === 'database.sql') { continue; }
            if (strpos($name, 'files/') !== 0 || substr($name, -1) === '/') { throw new RuntimeException('ZIP rechazado: entrada fuera del formato.'); }
            $rel = substr($name, 6);
            if (!isset($hashes[$rel]) || !preg_match('/^[a-f0-9]{64}$/', $hashes[$rel])) { throw new RuntimeException('ZIP rechazado: archivo sin SHA-256.'); }
            $stream = $zip->getStream($name);
            if (!$stream) { throw new RuntimeException('No se pudo leer un archivo para verificar su integridad.'); }
            $ctx = hash_init('sha256'); hash_update_stream($ctx, $stream); fclose($stream);
            if (!hash_equals($hashes[$rel], hash_final($ctx))) { throw new RuntimeException('Archivo alterado: ' . $rel); }
            $count++;
        }
        if ($count !== count($hashes) || $count !== (int) ($manifest['backup']['files'] ?? -1)) {
            throw new RuntimeException('ZIP incompleto: no coincide el inventario de archivos.');
        }
    }
}

