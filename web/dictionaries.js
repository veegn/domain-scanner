const list = document.getElementById('dictList');
const count = document.getElementById('dictCount');
const total = document.getElementById('dictionaryTotal');
const refresh = document.getElementById('refreshBtn');
const upload = document.getElementById('uploadForm');
const uploadButton = document.getElementById('uploadBtn');
const uploadStatus = document.getElementById('uploadStatus');
const dialog = document.getElementById('dictionaryDialog');
const actionForm = document.getElementById('dictionaryActionForm');
const actionTitle = document.getElementById('dictionaryActionTitle');
const actionDetails = document.getElementById('dictionaryActionDetails');
const actionError = document.getElementById('dictionaryActionError');
const renameField = document.getElementById('dictionaryRenameField');
const nameField = document.getElementById('dictionaryName');
const confirmAction = document.getElementById('confirmDictionaryAction');
const cancelAction = document.getElementById('cancelDictionaryAction');
let dictionaries = [];
let editing;

const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
})[char]);

async function request(path, options) {
    const response = await fetch(new URL(path, window.location.href), options);
    if (!response.ok) {
        const payload = await response.json().catch(() => null);
        throw new Error(payload?.error || `Request failed (${response.status})`);
    }
    return response.status === 204 ? null : response.json();
}

function formatDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function renderList() {
    const size = dictionaries.length.toLocaleString();
    total.textContent = size;
    count.textContent = `${size} ${dictionaries.length === 1 ? 'dictionary' : 'dictionaries'}`;
    list.innerHTML = dictionaries.map((dict, index) => `
        <article class="dictionary-item" data-dictionary="${index}">
            <div class="dictionary-details">
                <div class="stack">
                    <h3>${escapeHtml(dict.name)}</h3>
                    <time>${escapeHtml(formatDate(dict.created_at))}</time>
                </div>
                <span class="micro">${Number(dict.word_count).toLocaleString()} words</span>
                <div class="action-row">
                    <button type="button" class="button small" data-action="preview" aria-expanded="false" aria-controls="dictionary-preview-${index}">Preview</button>
                    <button type="button" class="button small" data-action="rename">Rename</button>
                    <button type="button" class="button small" data-action="delete">Delete</button>
                </div>
            </div>
            <div id="dictionary-preview-${index}" class="dictionary-preview" hidden></div>
        </article>
    `).join('') || '<p class="view-message">No dictionaries saved yet.</p>';
}

async function loadDictionaries() {
    refresh.disabled = true;
    try {
        dictionaries = await request('api/dictionaries');
        renderList();
    } catch (error) {
        count.textContent = 'Failed to load dictionaries.';
        list.innerHTML = `<p class="view-message" data-error>${escapeHtml(error.message)}</p>`;
    } finally {
        refresh.disabled = false;
    }
}

function showUploadStatus(message, success) {
    uploadStatus.textContent = message;
    uploadStatus.toggleAttribute('data-success', success);
    uploadStatus.toggleAttribute('data-error', !success);
    uploadStatus.hidden = false;
}

upload.addEventListener('submit', async event => {
    event.preventDefault();
    const name = document.getElementById('new_dict_name').value.trim();
    const file = document.getElementById('new_dict_file').files[0];
    if (!name || !file) {
        showUploadStatus('Enter a dictionary name and select a file.', false);
        return;
    }
    uploadStatus.hidden = true;
    uploadButton.disabled = true;
    uploadButton.textContent = 'Uploading…';
    try {
        await request(`api/dictionary?name=${encodeURIComponent(name)}`, { method: 'POST', body: await file.text() });
        upload.reset();
        showUploadStatus(`Uploaded ${name}.`, true);
        await loadDictionaries();
    } catch (error) {
        showUploadStatus(error.message, false);
    } finally {
        uploadButton.disabled = false;
        uploadButton.textContent = 'Upload ↗';
    }
});

async function togglePreview(button, dict) {
    const preview = document.getElementById(button.getAttribute('aria-controls'));
    preview.hidden = !preview.hidden;
    button.setAttribute('aria-expanded', String(!preview.hidden));
    button.textContent = preview.hidden ? 'Preview' : 'Hide preview';
    if (preview.hidden || preview.dataset.loaded) return;
    preview.innerHTML = '<p class="view-summary" role="status">Loading preview…</p>';
    try {
        const words = await request(`api/dictionary/${encodeURIComponent(dict.id)}/words?offset=0&limit=100`);
        preview.innerHTML = words?.length
            ? `<ul>${words.map(word => `<li>${escapeHtml(word)}</li>`).join('')}</ul>${words.length === 100 ? '<p class="view-summary">Showing the first 100 words.</p>' : ''}`
            : '<p class="view-summary">No words in this dictionary.</p>';
        preview.dataset.loaded = 'true';
    } catch (error) {
        preview.innerHTML = `<p class="view-summary" role="alert">${escapeHtml(error.message)}</p>`;
    }
}

function openAction(action, dict) {
    const rename = action === 'rename';
    editing = { action, dict };
    actionTitle.textContent = rename ? 'Rename dictionary' : 'Delete dictionary';
    actionDetails.textContent = `Delete “${dict.name}” and its ${Number(dict.word_count).toLocaleString()} words?`;
    actionDetails.hidden = rename;
    renameField.hidden = !rename;
    nameField.required = rename;
    nameField.value = rename ? dict.name : '';
    actionError.hidden = true;
    confirmAction.textContent = rename ? 'Save name' : 'Delete dictionary';
    dialog.showModal();
    if (rename) {
        nameField.focus();
        nameField.select();
    } else cancelAction.focus();
}

list.addEventListener('click', event => {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const dict = dictionaries[button.closest('[data-dictionary]').dataset.dictionary];
    if (!dict) return;
    if (button.dataset.action === 'preview') togglePreview(button, dict);
    else openAction(button.dataset.action, dict);
});

actionForm.addEventListener('submit', async event => {
    event.preventDefault();
    const { action, dict } = editing;
    const rename = action === 'rename';
    const name = nameField.value.trim();
    if (rename && !name) {
        actionError.textContent = 'Enter a dictionary name.';
        actionError.hidden = false;
        return;
    }
    if (rename && name === dict.name) {
        dialog.close();
        return;
    }
    confirmAction.disabled = true;
    cancelAction.disabled = true;
    try {
        await request(`api/dictionary/${encodeURIComponent(dict.id)}`, rename ? {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name })
        } : { method: 'DELETE' });
        dialog.close();
        await loadDictionaries();
        refresh.focus();
    } catch (error) {
        actionError.textContent = error.message;
        actionError.hidden = false;
    } finally {
        confirmAction.disabled = false;
        cancelAction.disabled = false;
    }
});

cancelAction.addEventListener('click', () => dialog.close());
dialog.addEventListener('cancel', event => { if (confirmAction.disabled) event.preventDefault(); });
refresh.addEventListener('click', loadDictionaries);
loadDictionaries();
