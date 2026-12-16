const form = document.getElementById('settingsForm');
const loading = document.getElementById('loadingIndicator');
const saveButton = document.getElementById('saveBtn');
const saveLabel = document.getElementById('saveLabel');
const toast = document.getElementById('toast');
const field = id => document.getElementById(id);
const serverEditors = [field('over_whois'), field('over_rdap')];
const api = new URL('api/settings', window.location.href);

let edits = 0;
let savedEdits = 0;
let saving = false;
let toastTimer;

function showToast(message, error = false) {
    clearTimeout(toastTimer);
    toast.textContent = message;
    toast.toggleAttribute('data-error', error);
    toast.hidden = false;
    if (!error) toastTimer = setTimeout(() => { toast.hidden = true; }, 3000);
}

function updateSaveState() {
    const dirty = edits !== savedEdits;
    saveButton.disabled = form.hidden || saving;
    saveButton.setAttribute('aria-label', saving ? 'Saving settings' : 'Save settings');
    saveButton.title = dirty ? 'Unsaved changes' : '';
    saveLabel.textContent = saving ? 'Saving…' : dirty ? 'Save *' : 'Save';
}

function readServerMap(editor) {
    const value = JSON.parse(editor.value.trim() || '{}');
    if (!value || Array.isArray(value) || typeof value !== 'object' || Object.values(value).some(host => typeof host !== 'string')) {
        throw new Error('Expected an object mapping suffixes to server addresses.');
    }
    return value;
}

function validateEditor(editor, format = false) {
    try {
        const parsed = readServerMap(editor);
        editor.removeAttribute('aria-invalid');
        if (format && editor.value.trim()) editor.value = JSON.stringify(parsed, null, 4);
    } catch {
        editor.setAttribute('aria-invalid', 'true');
    }
}

async function loadSettings() {
    try {
        const response = await fetch(api);
        if (!response.ok) throw new Error(`Failed to load settings (${response.status}).`);
        const config = await response.json();
        field('sched_max_parallel_tlds').value = config.scheduler.max_parallel_tlds;
        field('sched_workers_per_scan').value = config.scheduler.workers_per_scan;
        field('sched_max_global_checks').value = config.scheduler.max_global_checks;
        field('net_rdap_bootstrap').value = config.rdap_bootstrap_url || '';
        field('net_doh_servers').value = (config.doh_servers || []).join('\n');
        field('over_whois').value = JSON.stringify(config.whois_servers || {}, null, 4);
        field('over_rdap').value = JSON.stringify(config.rdap_servers || {}, null, 4);
        field('log_console').checked = config.logging.console_enabled;
        field('log_file').checked = config.logging.file_enabled;
        field('log_dir').value = config.logging.directory;
        field('log_prefix').value = config.logging.file_prefix;
        field('log_max').value = config.logging.max_files;
        loading.hidden = true;
        form.hidden = false;
        updateSaveState();
    } catch (error) {
        loading.querySelector('.wrap').textContent = error.message;
    }
}

function readSettings() {
    for (const editor of serverEditors) {
        validateEditor(editor);
        if (editor.hasAttribute('aria-invalid')) {
            editor.focus();
            throw new Error(`Enter a valid JSON object for ${editor.labels[0].textContent}.`);
        }
    }
    return {
        doh_servers: field('net_doh_servers').value.split('\n').map(line => line.trim()).filter(Boolean),
        whois_servers: readServerMap(field('over_whois')),
        rdap_servers: readServerMap(field('over_rdap')),
        rdap_bootstrap_url: field('net_rdap_bootstrap').value,
        logging: {
            console_enabled: field('log_console').checked,
            file_enabled: field('log_file').checked,
            directory: field('log_dir').value,
            file_prefix: field('log_prefix').value,
            max_files: field('log_max').valueAsNumber
        },
        scheduler: {
            max_parallel_tlds: field('sched_max_parallel_tlds').valueAsNumber,
            workers_per_scan: field('sched_workers_per_scan').valueAsNumber,
            max_global_checks: field('sched_max_global_checks').valueAsNumber
        }
    };
}

form.addEventListener('submit', async event => {
    event.preventDefault();
    if (saving) return;
    const revision = edits;
    saving = true;
    updateSaveState();
    try {
        const response = await fetch(api, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(readSettings())
        });
        if (!response.ok) {
            const payload = await response.json().catch(() => null);
            throw new Error(payload?.error || `Failed to save settings (${response.status}).`);
        }
        savedEdits = revision;
        showToast('Settings saved.');
    } catch (error) {
        showToast(error.message, true);
    } finally {
        saving = false;
        updateSaveState();
    }
});

for (const editor of serverEditors) {
    editor.addEventListener('input', () => validateEditor(editor));
    editor.addEventListener('blur', () => validateEditor(editor, true));
}
form.addEventListener('input', () => { edits++; updateSaveState(); });
window.addEventListener('beforeunload', event => {
    if (edits !== savedEdits) event.preventDefault();
});
loadSettings();
