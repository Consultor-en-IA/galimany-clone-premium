(function($){
    'use strict';

    let operationActive = false;
    let restoreContext = null;

    const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    const request = (data, formData) => new Promise((resolve, reject) => {
        const options = {
            url: MCP_DATA.ajaxUrl,
            method: 'POST',
            dataType: 'json',
            timeout: 120000
        };
        if (formData) {
            options.data = formData;
            options.processData = false;
            options.contentType = false;
        } else {
            options.data = data;
        }
        $.ajax(options).done((res) => {
            if (res && res.success) {
                resolve(res.data || {});
                return;
            }
            const err = new Error((res && res.data && res.data.message) || 'Error desconocido.');
            err.data = res && res.data ? res.data : {};
            reject(err);
        }).fail((xhr, textStatus) => {
            let msg = 'No se pudo completar la petición.';
            if (textStatus === 'timeout') msg = 'La petición ha superado el tiempo de espera.';
            if (xhr.responseJSON && xhr.responseJSON.data && xhr.responseJSON.data.message) {
                msg = xhr.responseJSON.data.message;
            }
            const err = new Error(msg);
            err.status = xhr.status || 0;
            err.textStatus = textStatus;
            err.data = xhr.responseJSON && xhr.responseJSON.data ? xhr.responseJSON.data : {};
            reject(err);
        });
    });

    const requestStep = async (data, retries = 3) => {
        let lastError;
        for (let attempt = 0; attempt < retries; attempt++) {
            try {
                return await request(data);
            } catch (e) {
                lastError = e;
                const transient = e.status === 0 || e.status === 409 || e.status === 429 || e.status === 502 || e.status === 503 || e.status === 504 || e.textStatus === 'timeout';
                if (!transient || attempt === retries - 1) throw e;
                await sleep(1200 * (attempt + 1));
            }
        }
        throw lastError;
    };

    const setProgress = (prefix, pct, message) => {
        $('#' + prefix + '-progress-wrap').prop('hidden', false);
        $('#' + prefix + '-progress').css('width', Math.max(0, Math.min(100, Number(pct || 0))) + '%');
        $('#' + prefix + '-status').text(message || 'Procesando…');
    };

    const escapeHtml = (value) => $('<div>').text(String(value == null ? '' : value)).html();

    const setBusy = (busy) => {
        operationActive = !!busy;
        $('#mcp-backup-start, #mcp-restore-start').prop('disabled', !!busy);
    };

    const warningsHtml = (warnings) => {
        if (!warnings || !warnings.length) return '';
        return '<details class="mcp-details"><summary>Avisos (' + warnings.length + ')</summary><ul>' + warnings.map(w => '<li>' + escapeHtml(w) + '</li>').join('') + '</ul></details>';
    };

    const restoreEmergencyHtml = () => {
        return '<div class="mcp-emergency-actions">' +
            '<button type="button" class="button button-primary" id="mcp-restore-retry">Reintentar último paso</button> ' +
            '<button type="button" class="button" id="mcp-restore-release">Desactivar modo seguro</button>' +
            '<p class="description">Usa “Desactivar modo seguro” solo si el reintento sigue fallando y necesitas recuperar el acceso a la web para revisarla.</p>' +
            '</div>';
    };

    $('#mcp-encrypt').on('change', function(){
        $('#mcp-backup-password-wrap').toggle($(this).is(':checked'));
    }).trigger('change');

    $('.mcp-tab').on('click', function(){
        if (operationActive) return;
        $('.mcp-tab').removeClass('is-active');
        $(this).addClass('is-active');
        const mode = $(this).data('mode');
        $('#mcp-mode-upload').prop('hidden', mode !== 'upload');
        $('#mcp-mode-server').prop('hidden', mode !== 'server');
    });

    $('#mcp-backup-start').on('click', async function(){
        const encrypt = $('#mcp-encrypt').is(':checked');
        const password = $('#mcp-backup-password').val();
        $('#mcp-backup-result').empty();
        if (encrypt && password.length < 14) {
            $('#mcp-backup-result').html('<div class="notice notice-error inline"><p>La contraseña debe tener al menos 14 caracteres.</p></div>');
            return;
        }

        setBusy(true);
        setProgress('mcp-backup', 1, 'Analizando la instalación y calculando el espacio necesario…');
        try {
            const start = await request({
                action: 'mcp_backup_start',
                nonce: MCP_DATA.nonce,
                encrypt: encrypt ? 1 : 0,
                password
            });
            let state = start;
            setProgress('mcp-backup', state.progress, state.message);
            while (state.phase !== 'done') {
                state = await requestStep({
                    action: 'mcp_backup_step',
                    nonce: MCP_DATA.nonce,
                    job: start.job,
                    password
                });
                setProgress('mcp-backup', state.progress, state.message);
            }
            $('#mcp-backup-result').html(
                '<div class="mcp-success"><strong>Copia terminada y verificada.</strong><br>' +
                escapeHtml(state.archive_name) + ' · ' + escapeHtml(formatBytes(state.archive_size)) +
                '<div class="mcp-hash">SHA-256: <code>' + escapeHtml(state.sha256) + '</code></div>' +
                '<p><a class="button button-primary" href="' + escapeHtml(state.download_url) + '">Descargar ZIP</a></p>' +
                warningsHtml(state.warnings) + '</div>'
            );
            $('#mcp-backup-password').val('');
        } catch (e) {
            $('#mcp-backup-result').html('<div class="notice notice-error inline"><p><strong>Copia detenida:</strong> ' + escapeHtml(e.message) + '</p></div>');
            setProgress('mcp-backup', 0, 'Copia detenida por seguridad.');
        } finally {
            setBusy(false);
        }
    });

    async function continueRestore() {
        if (!restoreContext) throw new Error('No hay una restauración activa para reanudar.');
        let state = restoreContext.state;
        while (state.phase !== 'done') {
            state = await requestStep({
                action: 'mcp_restore_step',
                job: restoreContext.job,
                token: restoreContext.token,
                password: restoreContext.password
            }, 4);
            restoreContext.state = state;
            setProgress('mcp-restore', state.progress, state.message);
        }
        $('#mcp-restore-result').html(
            '<div class="mcp-success"><strong>Clonación completada.</strong>' +
            '<p>La base de datos ha sido preparada en staging, adaptada y activada al final. El núcleo y los archivos de entorno del destino se han conservado.</p>' +
            '<p><a class="button button-primary" href="' + escapeHtml(state.login_url || '/wp-login.php') + '">Ir al acceso de WordPress</a></p>' +
            warningsHtml(state.warnings) + '</div>'
        );
        $('#mcp-restore-password, #mcp-confirm').val('');
        restoreContext = null;
    }

    $('#mcp-restore-start').on('click', async function(){
        const mode = $('.mcp-tab.is-active').data('mode') || 'upload';
        const password = $('#mcp-restore-password').val();
        const confirmText = $('#mcp-confirm').val();
        const prune = $('#mcp-prune').is(':checked');
        $('#mcp-restore-result').empty();

        if (confirmText.trim().toUpperCase() !== 'CLONAR') {
            $('#mcp-restore-result').html('<div class="notice notice-error inline"><p>Escribe CLONAR para confirmar.</p></div>');
            return;
        }

        const form = new FormData();
        form.append('action', 'mcp_restore_start');
        form.append('nonce', MCP_DATA.nonce);
        form.append('source_mode', mode);
        form.append('password', password);
        form.append('confirm', confirmText);
        form.append('prune', prune ? '1' : '0');

        if (mode === 'upload') {
            const file = $('#mcp-restore-file')[0].files[0];
            if (!file) {
                $('#mcp-restore-result').html('<div class="notice notice-error inline"><p>Selecciona un archivo ZIP.</p></div>');
                return;
            }
            if (Number(MCP_DATA.maxUpload || 0) > 0 && file.size > Number(MCP_DATA.maxUpload)) {
                $('#mcp-restore-result').html('<div class="notice notice-error inline"><p>El ZIP supera el límite de subida de PHP (' + escapeHtml(MCP_DATA.maxUploadHuman) + '). Súbelo por FTP/SFTP a la carpeta privada y utiliza “Usar copia del servidor”.</p></div>');
                return;
            }
            form.append('archive', file);
        } else {
            const serverFile = $('#mcp-server-file').val();
            if (!serverFile) {
                $('#mcp-restore-result').html('<div class="notice notice-error inline"><p>Selecciona una copia del servidor.</p></div>');
                return;
            }
            form.append('server_file', serverFile);
        }

        setBusy(true);
        setProgress('mcp-restore', 1, 'Validando ZIP, SQL, compatibilidad y espacio antes de modificar nada…');
        try {
            const start = await request(null, form);
            restoreContext = {
                job: start.job,
                token: start.token,
                password,
                state: start
            };
            setProgress('mcp-restore', start.progress, start.message + (start.source_home ? ' Origen: ' + start.source_home : ''));
            await continueRestore();
            setBusy(false);
        } catch (e) {
            setBusy(false);
            const phase = e.data && e.data.phase ? ' <small>Fase: ' + escapeHtml(e.data.phase) + '</small>' : '';
            $('#mcp-restore-result').html(
                '<div class="notice notice-error inline"><p><strong>Restauración detenida:</strong> ' + escapeHtml(e.message) + phase + '</p></div>' +
                (restoreContext ? restoreEmergencyHtml() : '')
            );
            setProgress('mcp-restore', restoreContext && restoreContext.state ? restoreContext.state.progress : 0, 'Proceso detenido. Puedes reintentar el último paso.');
        }
    });

    $(document).on('click', '#mcp-restore-retry', async function(){
        if (!restoreContext) return;
        setBusy(true);
        $('#mcp-restore-result').empty();
        try {
            await continueRestore();
        } catch (e) {
            $('#mcp-restore-result').html(
                '<div class="notice notice-error inline"><p><strong>El reintento ha fallado:</strong> ' + escapeHtml(e.message) + '</p></div>' + restoreEmergencyHtml()
            );
        } finally {
            setBusy(false);
        }
    });

    $(document).on('click', '#mcp-restore-release', async function(){
        if (!restoreContext) return;
        if (!window.confirm('¿Desactivar el modo seguro? Hazlo solo si el reintento no resuelve el problema y necesitas recuperar el acceso para revisar la web.')) return;
        $(this).prop('disabled', true);
        try {
            const result = await requestStep({
                action: 'mcp_restore_release',
                job: restoreContext.job,
                token: restoreContext.token
            }, 3);
            $('#mcp-restore-result').html('<div class="notice notice-warning inline"><p><strong>Modo seguro desactivado.</strong> ' + escapeHtml(result.message) + '</p></div>');
            restoreContext = null;
            $('#mcp-restore-password, #mcp-confirm').val('');
        } catch (e) {
            $('#mcp-restore-result').append('<div class="notice notice-error inline"><p>' + escapeHtml(e.message) + '</p></div>');
            $(this).prop('disabled', false);
        }
    });

    window.addEventListener('beforeunload', function(e){
        if (!operationActive) return;
        e.preventDefault();
        e.returnValue = '';
    });


    $(document).on('click', '#mcp-restore-resume', async function(){
        setBusy(true);
        try {
            const start = await request({action:'mcp_restore_recover',nonce:MCP_DATA.nonce});
            restoreContext = {job:start.job,token:start.token,password:$('#mcp-restore-password').val(),state:start};
            await continueRestore();
        } catch(e) {
            $('#mcp-restore-result').html('<div class="notice notice-error inline"><p>'+escapeHtml(e.message)+'</p></div>'+(restoreContext?restoreEmergencyHtml():''));
        } finally { setBusy(false); }
    });


    function formatBytes(bytes){
        bytes = Number(bytes || 0);
        if (!bytes) return '0 B';
        const units = ['B','KB','MB','GB','TB'];
        const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
        return (bytes / Math.pow(1024, i)).toFixed(i ? 2 : 0) + ' ' + units[i];
    }
})(jQuery);
