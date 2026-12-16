/**
 * Core Application State
 */
const State = {
    currentId: null,
    scans: [],
    publishedList: [],
    publishedByScanId: {},
    scanFilter: 'all',
    pollInterval: null,
    listPollInterval: null,
    scanStream: null,
    scansStream: null,
    currentResults: [],
    resultDomains: new Set(),
    resultRenderScheduled: false,
    selectedDomains: new Set(),
    sortDirection: 'asc',
    searchTimeout: null,
    lastLogId: 0,
    currentStatus: null,
    lastFoundCount: 0,
    streamLogs: [],
    streamView: 'activity',
    logFilter: 'all',
    logQuery: '',
    logFollowEnabled: true,
    logUserScrolledAway: false,
    logNewCount: 0,
    streamRenderScheduled: false,
    streamConnected: false,
    statusSample: null,
    taskMode: 'combinatorial',
    nextDictionarySlot: 1,
    dictionaries: [],
    tlds: [],
    config: {}
};

const LOG_STREAM_WINDOW_SIZE = 40;
const LOG_STREAM_BUFFER_SIZE = 500;
const RESULT_WINDOW_SIZE = 5000;

/**
 * API Interaction Layer
 */
const API = {
    get base() {
        return Routes.appRootPath();
    },

    async fetchJson(path, options = {}) {
        const url = Routes.api(path);
        const resp = await fetch(url, options);
        if (!resp.ok) {
            const errorMsg = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
            throw new Error(errorMsg.error || 'Request failed');
        }
        return resp.json();
    },

    async loadRecentScans() {
        try {
            const [scans, published] = await Promise.all([
                this.fetchJson('api/scans'),
                this.fetchJson('api/published').catch(() => [])
            ]);
            State.scans = scans;
            State.publishedList = published || [];
            State.publishedByScanId = Object.fromEntries((published || []).map(item => [item.scan_id, item]));
            UI.renderScanList(scans);
            UI.renderPublishedList();
            UI.syncPublishActions();
            if (!State.currentId && scans.length > 0) {
                Handlers.selectScan(scans[0].id);
            }
        } catch (e) { console.error('API Error (loadRecentScans):', e); }
    },

    openScansStream() {
        this.closeScansStream();
        const url = Routes.api('api/scans/stream');
        const stream = new EventSource(url);
        State.scansStream = stream;

        stream.addEventListener('scans', (event) => {
            const scans = JSON.parse(event.data);
            State.scans = scans;
            UI.renderScanList(scans);
            UI.syncPublishActions();
            if (!State.currentId && scans.length > 0) {
                Handlers.selectScan(scans[0].id);
            }
        });

        stream.addEventListener('error', () => {
            if (stream.readyState === EventSource.CLOSED) {
                this.closeScansStream();
            }
        });
    },

    closeScansStream() {
        if (State.scansStream) {
            State.scansStream.close();
            State.scansStream = null;
        }
    },

    async listDictionaries() {
        return this.fetchJson('api/dictionaries');
    },

    async loadTlds() {
        try {
            const tlds = await this.fetchJson('api/tlds');
            State.tlds = tlds.map(tld => `.${tld}`);
            document.dispatchEvent(new CustomEvent('scanner:suffixes', { detail: tlds.length }));
        } catch (e) {
            document.dispatchEvent(new Event('scanner:suffixes-unavailable'));
            console.error('Failed to load TLDs:', e);
        }
    },

    async deleteScan(id) {
        if (!confirm("Confirm complete data destruction for this operation?")) return;
        try {
            const url = Routes.api(`api/scan/${id}`);
            const resp = await fetch(url, { method: 'DELETE' });
            if (resp.status === 202) {
                this.loadRecentScans();
            } else if (resp.ok) {
                if (State.currentId === id) {
                    this.closeScanStream();
                    State.currentId = null;
                    UI.setMonitorActive(false);
                    State.currentResults = [];
                    State.resultDomains.clear();
                    UI.syncPublishActions();
                    UI.renderResults();
                }
            }
            this.loadRecentScans();
        } catch (e) { alert(e.message); }
    },

    async loadResults(id = State.currentId) {
        if (!id) return 0;
        try {
            const rows = await this.fetchJson(`api/scan/${id}/results?latest=true&limit=5000`);
            if (State.currentId !== id) return 0;
            State.currentResults = rows;
            State.resultDomains = new Set(rows.map(item => item.domain));
            UI.renderResults();
            return rows.reduce((max, row) => Math.max(max, Number(row.event_id) || 0), 0);
        } catch (e) { console.error('Data pull failed:', e); }
        return 0;
    },

    async loadAllResults(id = State.currentId) {
        if (!id) return [];
        const rows = [];
        let cursor = 0;
        for (;;) {
            const batch = await this.fetchJson(`api/scan/${id}/results?after=${cursor}&limit=5000`);
            rows.push(...batch);
            if (batch.length < 5000) break;
            cursor = batch[batch.length - 1].event_id;
        }
        return rows;
    },

    openScanStream(id, resultAfter = 0) {
        this.closeScanStream();
        const url = new URL(Routes.api(`api/scan/${id}/stream`));
        if (resultAfter > 0) url.searchParams.set('result_after', String(resultAfter));
        const stream = new EventSource(url);
        State.scanStream = stream;
        State.lastLogId = 0;
        State.currentStatus = null;
        State.lastFoundCount = 0;
        State.streamLogs = [];
        State.logUserScrolledAway = false;
        State.logNewCount = 0;
        State.statusSample = null;
        UI.setStreamConnection('reconnecting');
        UI.renderLogStream(State.streamLogs);
        UI.renderResults();

        const renderWindow = () => UI.scheduleLogRender();

        stream.addEventListener('open', () => UI.setStreamConnection('live'));

        stream.addEventListener('status', (event) => {
            const data = Utils.parseJson(event.data);
            if (!data) return;
            State.currentStatus = data.status;
            State.lastFoundCount = data.found;
            UI.syncStatusPanel(data);
        });

        stream.addEventListener('log', (event) => {
            const log = Utils.parseJson(event.data);
            if (!log) return;
            if (log.id > 0 && log.id <= State.lastLogId) return;
            if (log.id > 0) State.lastLogId = log.id;
            State.streamLogs.push(log);
            if (State.streamLogs.length > LOG_STREAM_BUFFER_SIZE) {
                State.streamLogs.splice(0, State.streamLogs.length - LOG_STREAM_BUFFER_SIZE);
            }
            if (!State.logFollowEnabled || State.logUserScrolledAway) State.logNewCount += 1;
            renderWindow();
        });

        stream.addEventListener('result', (event) => {
            const result = Utils.parseJson(event.data);
            if (!result) return;
            if (State.resultDomains.has(result.domain)) return;
            State.resultDomains.add(result.domain);
            State.currentResults.push(result);
            this.trimResultWindow();
            UI.scheduleResultsRender();
        });

        stream.addEventListener('result_batch', (event) => {
            const results = Utils.parseJson(event.data);
            if (!Array.isArray(results)) return;
            let changed = false;

            for (const result of results) {
                if (State.resultDomains.has(result.domain)) continue;
                State.resultDomains.add(result.domain);
                State.currentResults.push(result);
                changed = true;
            }

            if (changed) {
                this.trimResultWindow();
                UI.scheduleResultsRender();
            }
        });

        stream.addEventListener('deleted', () => {
            this.closeScanStream();
            if (State.currentId === id) {
                State.currentId = null;
                UI.setMonitorActive(false);
                State.currentResults = [];
                State.resultDomains.clear();
                UI.syncPublishActions();
                UI.renderResults();
            }
        });

        stream.addEventListener('complete', () => {
            // Explicitly close so the browser does not auto-reconnect.
            // The server has no more events to send for a finished/cancelled scan.
            UI.setStreamConnection('closed');
            this.closeScanStream();
            this.loadRecentScans();
        });

        stream.addEventListener('error', () => {
            UI.setStreamConnection(stream.readyState === EventSource.CLOSED ? 'closed' : 'reconnecting');
            if (stream.readyState === EventSource.CLOSED) {
                this.closeScanStream();
            }
        });
    },

    closeScanStream() {
        if (State.scanStream) {
            State.scanStream.close();
            State.scanStream = null;
            UI.setStreamConnection('closed');
        }
    },

    trimResultWindow() {
        const excess = State.currentResults.length - RESULT_WINDOW_SIZE;
        if (excess <= 0) return;
        const removed = State.currentResults.splice(0, excess);
        removed.forEach(item => State.resultDomains.delete(item.domain));
    }
};

const Routes = {
    appRootPath() {
        const path = window.location.pathname;
        const publishedMatch = path.match(/^(.*\/)published\/[^/]+\/?$/);
        if (publishedMatch) return publishedMatch[1] || '/';
        if (path.endsWith('/')) return path;
        const slashIndex = path.lastIndexOf('/');
        return slashIndex >= 0 ? path.slice(0, slashIndex + 1) : '/';
    },

    build(path) {
        const root = new URL(this.appRootPath(), window.location.origin);
        return new URL(path.replace(/^\//, ''), root).toString();
    },

    api(path) {
        return this.build(path);
    },

    published(slug) {
        return this.build(`published/${encodeURIComponent(slug)}/`);
    }
};

/**
 * UI Manipulation and Rendering
 */
const UI = {
    currentMcpTab: 'http',
    openMcpModal() {
        const modal = document.getElementById('mcpModal');
        document.getElementById('mcpHttpUrl').textContent = Routes.build('mcp');
        document.getElementById('mcpDiscoveryLink').href = Routes.api('api/mcp/info');
        this.switchMcpTab(this.currentMcpTab);
        modal.showModal();
    },
    closeMcpModal() {
        document.getElementById('mcpModal').close();
    },
    switchMcpTab(tab) {
        this.currentMcpTab = tab;
        const tabHttp = document.getElementById('tabMcpHttp');
        const tabStdio = document.getElementById('tabMcpStdio');
        const pre = document.getElementById('mcpConfigPre');
        tabHttp.setAttribute('aria-pressed', String(tab === 'http'));
        tabStdio.setAttribute('aria-pressed', String(tab === 'stdio'));

        if (tab === 'http') {
            pre.textContent = JSON.stringify({
                "mcpServers": {
                    "domain-scanner": {
                        "url": Routes.build('mcp')
                    }
                }
            }, null, 2);
        } else {
            pre.textContent = JSON.stringify({
                "mcpServers": {
                    "domain-scanner": {
                        "command": "cargo",
                        "args": ["run", "--release", "--", "mcp"]
                    }
                }
            }, null, 2);
        }
    },
    copyText(text, btnEl, successMsg) {
        const doFeedback = () => {
            if (btnEl) {
                const original = btnEl.innerText;
                btnEl.innerText = successMsg || 'Copied!';
                setTimeout(() => { btnEl.innerText = original; }, 2000);
            }
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(doFeedback).catch(() => {
                this.fallbackCopyText(text, doFeedback);
            });
        } else {
            this.fallbackCopyText(text, doFeedback);
        }
    },
    fallbackCopyText(text, cb) {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        textArea.style.position = 'fixed';
        textArea.style.left = '-9999px';
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        try {
            document.execCommand('copy');
            if (cb) cb();
        } catch (e) {
            prompt('Copy to clipboard:', text);
        }
        document.body.removeChild(textArea);
    },
    copyCurrentMcpConfig() {
        const pre = document.getElementById('mcpConfigPre');
        const btn = document.getElementById('btnCopyConfigText');
        if (pre) {
            this.copyText(pre.textContent, btn, 'Config JSON Copied!');
        }
    },
    switchTaskMode(mode) {
        State.taskMode = mode;
        document.getElementById('formCombinatorial').classList.toggle('hidden', mode !== 'combinatorial');
        document.getElementById('formDictionary').classList.toggle('hidden', mode !== 'dictionary');

        const btnCombo = document.getElementById('btnTabCombo');
        const btnDict = document.getElementById('btnTabDict');

        btnCombo.setAttribute('aria-pressed', String(mode === 'combinatorial'));
        btnDict.setAttribute('aria-pressed', String(mode === 'dictionary'));
        this.updateDictEstimate();
    },

    setMonitorActive(active) {
        document.getElementById('statusArea').classList.toggle('hidden', !active);
        document.getElementById('idleMonitor').classList.toggle('hidden', active);
    },

    renderScanList(scans) {
        const listEl = document.getElementById('recentScansList');
        this.syncScanFilterButtons();
        const filteredScans = this.sortScansForDisplay(scans.filter(scan => this.matchesScanFilter(scan)));
        if (filteredScans.length === 0) {
            listEl.innerHTML = '<p class="empty-message">No scans in this view.</p>';
            return;
        }

        listEl.innerHTML = filteredScans.map(s => {
            const isRunning = s.status === 'running';
            const isPending = s.status === 'pending';
            const isPaused = s.status === 'paused';
            const statusMeta = {
                running: 'Running', pending: 'Queued', pausing: 'Pausing', paused: 'Paused',
                cancelling: 'Cancelling', cancelled: 'Cancelled', failed: 'Failed', finished: 'Finished'
            };
            const activeStyle = State.currentId === s.id ? 'active' : '';
            const published = State.publishedByScanId[s.id];
            const total = Math.max(0, Number(s.total) || 0);
            const processed = Math.max(0, Number(s.processed) || 0);
            const progress = total > 0 ? Math.min(100, Math.round((processed / total) * 100)) : 0;
            const timeStr = Utils.formatScanTime(s);
            const summary = Utils.formatScanSummary(s);

            return `
                <article class="entry ${activeStyle}">
                    <div class="entry-top">
                        <span class="entry-status micro" data-status="${Utils.escapeHtml(s.status)}">${statusMeta[s.status] || 'Task'}</span>
                        <span class="micro">${Utils.escapeHtml(s.id.split('-')[0])}</span>
                    </div>
                    <button type="button" class="entry-title bare" onclick="Handlers.selectScan('${s.id}')" aria-pressed="${State.currentId === s.id}" title="${Utils.escapeHtml(summary)}"><span>${Utils.escapeHtml(summary)}</span></button>
                    <div class="progress-track" role="progressbar" aria-label="Scan progress" aria-valuenow="${progress}"><div style="width:${progress}%"></div></div>
                    <div class="entry-bottom">
                        <span>${processed.toLocaleString()} / ${total.toLocaleString()} · ${progress}%</span>
                        <strong>${Number(s.found || 0).toLocaleString()} hits</strong>
                    </div>
                    <div class="entry-bottom">
                        <time>${Utils.escapeHtml(timeStr)}</time>
                    </div>
                    <div class="action-row">
                        ${published ? `<a href="${Routes.published(published.slug)}" target="_blank" rel="noopener noreferrer" class="button small">Published ↗</a>` : ''}
                        ${isPending ? `
                            <button type="button" onclick="Handlers.reorderScan('${s.id}', 'up')" class="button small" aria-label="Move scan up">↑</button>
                            <button type="button" onclick="Handlers.reorderScan('${s.id}', 'down')" class="button small" aria-label="Move scan down">↓</button>
                        ` : ''}
                        ${isRunning ? `<button type="button" onclick="Handlers.pauseScan('${s.id}')" class="button small">Pause</button>` : ''}
                        ${isPaused ? `<button type="button" onclick="Handlers.resumeScan('${s.id}')" class="button small">Resume</button>` : ''}
                        <button type="button" onclick="API.deleteScan('${s.id}')" class="button small">Delete</button>
                    </div>
                </article>
            `;
        }).join('');
    },

    sortScansForDisplay(scans) {
        const rank = {
            running: 0,
            pausing: 1,
            cancelling: 2,
            paused: 3,
            pending: 4,
            failed: 5,
            finished: 6,
            cancelled: 7
        };
        return [...scans].sort((a, b) => {
            const rankDiff = (rank[a.status] ?? 8) - (rank[b.status] ?? 8);
            if (rankDiff !== 0) return rankDiff;
            if (a.status === 'pending' && b.status === 'pending') {
                const priorityDiff = (Number(b.priority) || 0) - (Number(a.priority) || 0);
                if (priorityDiff !== 0) return priorityDiff;
                const aCreated = new Date(a.created_at || 0).getTime() || 0;
                const bCreated = new Date(b.created_at || 0).getTime() || 0;
                return aCreated - bCreated;
            }
            const aTime = new Date(a.finished_at || a.started_at || a.created_at || 0).getTime() || 0;
            const bTime = new Date(b.finished_at || b.started_at || b.created_at || 0).getTime() || 0;
            return bTime - aTime;
        });
    },

    matchesScanFilter(scan) {
        if (State.scanFilter === 'active') {
            return ['pending', 'running', 'pausing', 'cancelling'].includes(scan.status);
        }
        if (State.scanFilter === 'paused') {
            return scan.status === 'paused';
        }
        if (State.scanFilter === 'terminal') {
            return ['finished', 'failed', 'cancelled'].includes(scan.status);
        }
        return true;
    },

    syncScanFilterButtons() {
        document.querySelectorAll('[data-scan-filter]').forEach(button => {
            button.setAttribute('aria-pressed', String(button.dataset.scanFilter === State.scanFilter));
        });
    },

    renderPublishedList() {
        const listEl = document.getElementById('publishedList');
        if (!State.publishedList.length) {
            listEl.innerHTML = '<p class="empty-message">No published releases.</p>';
            return;
        }

        listEl.innerHTML = State.publishedList.map(item => `
            <article class="entry">
                <div class="entry-title">
                    <a href="${Routes.published(item.slug)}" target="_blank" rel="noopener noreferrer" class="underlined">${Utils.escapeHtml(item.title || item.slug)} ↗</a>
                    <span class="micro">${item.result_count} hits</span>
                </div>
                <div class="action-row"><button type="button" onclick="Handlers.deletePublished('${item.id}')" class="button small">Delete release</button></div>
            </article>
        `).join('');
    },

    syncPublishActions() {
        const openBtn = document.getElementById('btnOpenPublished');
        const publishBtn = document.getElementById('btnPublishCurrent');
        const pauseBtn = document.getElementById('btnPauseCurrent');
        const resumeBtn = document.getElementById('btnResumeCurrent');
        const currentScan = State.scans.find(scan => scan.id === State.currentId);
        const published = currentScan ? State.publishedByScanId[currentScan.id] : null;

        openBtn.classList.add('hidden');
        openBtn.classList.remove('inline-flex');
        publishBtn.classList.add('hidden');
        publishBtn.classList.remove('inline-flex');
        publishBtn.disabled = true;
        pauseBtn.classList.add('hidden');
        pauseBtn.classList.remove('inline-flex');
        pauseBtn.disabled = true;
        resumeBtn.classList.add('hidden');
        resumeBtn.classList.remove('inline-flex');
        resumeBtn.disabled = true;

        if (!currentScan) {
            openBtn.href = '#';
            return;
        }

        if (currentScan.status === 'running') {
            pauseBtn.classList.remove('hidden');
            pauseBtn.classList.add('inline-flex');
            pauseBtn.disabled = false;
        } else if (currentScan.status === 'paused') {
            resumeBtn.classList.remove('hidden');
            resumeBtn.classList.add('inline-flex');
            resumeBtn.disabled = false;
        }

        if (published) {
            openBtn.href = Routes.published(published.slug);
            openBtn.classList.remove('hidden');
            openBtn.classList.add('inline-flex');
        } else if (
            currentScan.found > 0 &&
            currentScan.status === 'finished'
        ) {
            publishBtn.classList.remove('hidden');
            publishBtn.classList.add('inline-flex');
            publishBtn.disabled = false;
        }
    },

    populateDictionarySelect() {
        const selects = document.querySelectorAll('.dict-select');
        const currentValues = Array.from(selects).map(sel => sel.value);
        const optionsHtml = '<option value="">Select a dictionary</option>' +
            State.dictionaries.map(d => `<option value="${d.id}" data-wc="${d.word_count}">${Utils.escapeHtml(d.name)} (${d.word_count.toLocaleString()} words)</option>`).join('');
        selects.forEach((sel, i) => {
            sel.innerHTML = optionsHtml;
            if (currentValues[i]) sel.value = currentValues[i];
            sel.onchange = () => UI.updateDictEstimate();
        });
        this.updateDictEstimate();
    },

    addDictSlot() {
        const container = document.getElementById('dictSlotsContainer');
        const slotIndex = State.nextDictionarySlot++;
        const slotDiv = document.createElement('div');
        slotDiv.className = 'dict-slot field';
        slotDiv.dataset.slot = slotIndex;
        const optionsHtml = '<option value="">Select a dictionary</option>' +
            State.dictionaries.map(d => `<option value="${d.id}" data-wc="${d.word_count}">${Utils.escapeHtml(d.name)} (${d.word_count.toLocaleString()} words)</option>`).join('');
        slotDiv.innerHTML = `
            <div class="action-row entry-top">
                <label for="dict-select-${slotIndex}">Dictionary</label>
                <button type="button" onclick="UI.removeDictSlot(${slotIndex})" class="bare underlined micro">Remove</button>
            </div>
            <select id="dict-select-${slotIndex}" class="dict-select" onchange="UI.updateDictEstimate()">
                ${optionsHtml}
            </select>
        `;
        container.appendChild(slotDiv);
        this.numberDictionarySlots();
        slotDiv.querySelector('select').focus();
        this.updateDictEstimate();
    },

    removeDictSlot(index) {
        const slot = document.querySelector(`.dict-slot[data-slot="${index}"]`);
        if (slot) slot.remove();
        this.numberDictionarySlots();
        this.updateDictEstimate();
    },

    numberDictionarySlots() {
        document.querySelectorAll('.dict-slot label').forEach((label, index) => {
            label.textContent = `Dictionary ${index + 1}`;
        });
    },

    updateDictEstimate() {
        const selects = document.querySelectorAll('.dict-select');
        const estimateEl = document.getElementById('dictEstimate');
        const countEl = document.getElementById('dictEstimateCount');
        const startBtn = document.getElementById('startScan');
        let product = 1;
        let hasAllSelected = true;
        for (const sel of selects) {
            const opt = sel.options[sel.selectedIndex];
            if (!opt || !opt.value) { hasAllSelected = false; break; }
            const wc = parseInt(opt.dataset.wc || '0');
            product *= wc || 1;
        }
        const showEstimate = State.taskMode === 'dictionary' && hasAllSelected && selects.length > 0;
        const beyondLimit = showEstimate && product > 2000000;
        estimateEl.classList.toggle('hidden', !showEstimate);
        estimateEl.classList.toggle('notice', beyondLimit);
        countEl.textContent = beyondLimit ? `${product.toLocaleString()} (limit 2,000,000)` : product.toLocaleString();
        startBtn.disabled = beyondLimit;
    },

    syncStatusPanel(data) {
        const statusText = document.getElementById('statusText');
        statusText.innerText = data.status.toUpperCase();

        document.getElementById('progress').innerText = data.processed;
        document.getElementById('total').innerText = data.total;
        document.getElementById('progressInline').innerText = data.processed;
        document.getElementById('totalInline').innerText = data.total;

        const foundEl = document.getElementById('found');
        const oldFound = parseInt(foundEl.innerText);
        if (data.found > oldFound) {
            foundEl.classList.remove('count-update');
            void foundEl.offsetWidth;
            foundEl.classList.add('count-update');
        }
        foundEl.innerText = data.found;

        const deferredEl = document.getElementById('deferred');
        if (deferredEl) {
            deferredEl.innerText = data.deferred || 0;
        }

        const pct = data.total > 0 ? Math.min(100, Math.round((data.processed / data.total) * 100)) : 0;
        document.getElementById('percentage').innerText = pct;
        document.getElementById('percentageInline').innerText = pct;
        document.getElementById('progressBar').style.width = pct + '%';

        this.syncStreamMetrics(data);
        document.getElementById('btnRescan').classList.toggle('hidden', !(data.status === 'finished' && data.found > 0));

        this.syncPublishActions();
    },

    syncStreamMetrics(data) {
        const processed = Number(data.processed) || 0;
        const total = Number(data.total) || 0;
        const now = performance.now();
        const previous = State.statusSample;
        State.statusSample = { processed, at: now };

        const throughputEl = document.getElementById('throughputInline');
        const etaEl = document.getElementById('etaInline');
        if (!throughputEl || !etaEl || !previous || now <= previous.at || processed <= previous.processed) {
            if (data.status !== 'running') {
                throughputEl?.classList.add('hidden');
                etaEl?.classList.add('hidden');
            }
            return;
        }

        const rate = (processed - previous.processed) / ((now - previous.at) / 1000);
        if (!Number.isFinite(rate) || rate <= 0) return;
        throughputEl.innerText = `${Math.round(rate)}/s`;
        throughputEl.classList.remove('hidden');

        const remaining = Math.max(0, total - processed);
        const etaSeconds = Math.ceil(remaining / rate);
        etaEl.innerText = `ETA ${Utils.formatDuration(etaSeconds)}`;
        etaEl.classList.toggle('hidden', data.status !== 'running' || remaining === 0);
    },

    renderResults() {
        const tableBody = document.getElementById('resultsTable');
        const candidateNotice = document.getElementById('candidateNotice');
        const selectAll = document.getElementById('selectAll');
        candidateNotice.classList.toggle('hidden', State.currentResults.length === 0);
        if (State.currentResults.length === 0) {
            selectAll.checked = false;
            const message = State.currentId ? 'No domains without registration records detected.' : 'Select a scan to review its candidates.';
            tableBody.innerHTML = `<tr><td colspan="3" class="empty-message">${message}</td></tr>`;
            return;
        }

        const filtered = this.getFilteredResults();
        selectAll.checked = filtered.length > 0 && filtered.every(r => State.selectedDomains.has(r.domain));

        if (filtered.length === 0) {
            tableBody.innerHTML = '<tr><td colspan="3" class="empty-message">No candidates match the current filter.</td></tr>';
            return;
        }

        const limit = Math.min(filtered.length, 500);
        const display = filtered.slice(0, limit);

        let html = display.map(r => `
            <tr class="${State.selectedDomains.has(r.domain) ? 'is-selected' : ''}">
                <td>
                    <input type="checkbox" onchange="Handlers.toggleDomain('${r.domain}')"
                           ${State.selectedDomains.has(r.domain) ? 'checked' : ''}
                           aria-label="Select ${Utils.escapeHtml(r.domain)}">
                </td>
                <td>
                    <span class="domain-name">${Utils.escapeHtml(r.domain)}</span>
                </td>
                <td>
                    <a href="https://www.spaceship.com/domain-search/?query=${encodeURIComponent(r.domain)}" target="_blank" rel="noopener noreferrer"
                       class="button small">Check ↗</a>
                </td>
            </tr>
        `).join('');

        if (filtered.length > 500) {
            html += `<tr><td colspan="3" class="empty-message">Showing 500 of ${filtered.length} matching candidates.</td></tr>`;
        } else {
            const currentScan = State.scans.find(item => item.id === State.currentId);
            if (currentScan && currentScan.found > State.currentResults.length) {
                html += `<tr><td colspan="3" class="empty-message">Loaded ${State.currentResults.length} of ${currentScan.found} unregistered candidates.</td></tr>`;
            }
        }

        tableBody.innerHTML = html;
    },

    scheduleResultsRender() {
        if (State.resultRenderScheduled) return;
        State.resultRenderScheduled = true;
        requestAnimationFrame(() => {
            State.resultRenderScheduled = false;
            this.renderResults();
        });
    },

    scheduleLogRender() {
        if (State.streamRenderScheduled) return;
        State.streamRenderScheduled = true;
        requestAnimationFrame(() => {
            State.streamRenderScheduled = false;
            this.renderLogStream(State.streamLogs);
        });
    },

    renderLogStream(logs) {
        const consoleEl = document.getElementById('logConsole');
        if (!consoleEl) return;
        const entries = this.getFilteredLogEntries(logs);
        const shouldFollow = State.logFollowEnabled && !State.logUserScrolledAway;

        consoleEl.classList.toggle('domain-grid', State.streamView === 'activity');
        consoleEl.classList.toggle('stream-log-list', State.streamView === 'logs');
        consoleEl.innerHTML = State.streamView === 'logs'
            ? this.renderLogRows(entries)
            : this.renderActivity(entries);

        if (!entries.length) {
            consoleEl.innerHTML = '<p class="activity-empty">No events match the current view.</p>';
        }
        if (shouldFollow) {
            consoleEl.scrollTop = consoleEl.scrollHeight;
            State.logNewCount = 0;
        }
        this.updateStreamMeta(entries.length, logs.length);
    },

    getFilteredLogEntries(logs) {
        const query = State.logQuery.trim().toLowerCase();
        return logs
            .map(log => ({ log, status: Utils.formatLogMessage(log) }))
            .filter(({ log, status }) => {
                const tag = String(status.tag || '').toUpperCase();
                const level = String(log.level || 'INFO').toUpperCase();
                const isResult = ['NO RECORD', 'TAKEN'].includes(tag);
                const isRetry = tag.includes('RETRY') || tag === 'THROTTLE';
                const isError = level === 'ERROR' || ['ERR', 'UNKNOWN'].includes(tag) || tag === 'RETRY EXHAUSTED';
                if (State.logFilter === 'results' && !isResult) return false;
                if (State.logFilter === 'retry' && !isRetry) return false;
                if (State.logFilter === 'errors' && !isError) return false;
                if (!query) return true;
                return [status.domain, status.tag, status.detail, log.message]
                    .filter(Boolean)
                    .some(value => String(value).toLowerCase().includes(query));
            });
    },

    renderActivity(entries) {
        const domainStates = new Map();
        const domainOrder = [];
        const systemLines = [];

        for (const entry of entries) {
            const { status } = entry;
            if (status.domain) {
                if (domainStates.has(status.domain)) {
                    domainOrder.splice(domainOrder.indexOf(status.domain), 1);
                }
                domainOrder.push(status.domain);
                domainStates.set(status.domain, status);
            } else if (status.tag && !['SCAN', 'QUEUED'].includes(status.tag)) {
                systemLines.push(entry);
            }
        }

        const visibleDomains = domainOrder.slice(-LOG_STREAM_WINDOW_SIZE);
        let html = visibleDomains
            .map(domain => Utils.renderDomainCard(domainStates.get(domain)))
            .join('');

        const recentSystem = systemLines.slice(-3);
        if (recentSystem.length) {
            html += recentSystem.map(({ log, status }) => Utils.renderSystemLine(status, log)).join('');
        }
        return html;
    },

    renderLogRows(entries) {
        return entries.map(({ log, status }) => {
            const level = Utils.streamLevel(log, status);
            const detail = status.detail || log.message || status.tag || '';
            return `<div class="stream-log-row" title="${Utils.escapeHtml(detail)}">
                <time class="stream-log-time">${Utils.escapeHtml(Utils.formatLogTime(log.created_at))}</time>
                <span class="stream-level ${level.css}">${Utils.escapeHtml(level.label)}</span>
                <span class="stream-log-domain">${Utils.escapeHtml(status.domain || 'SYSTEM')}</span>
                <span class="stream-log-detail">${Utils.escapeHtml(detail)}</span>
            </div>`;
        }).join('');
    },

    updateStreamMeta(visibleCount, totalCount) {
        const meta = document.getElementById('streamMeta');
        if (meta) {
            meta.innerText = visibleCount === totalCount
                ? `${totalCount} events`
                : `${visibleCount} of ${totalCount} events`;
        }
        const button = document.getElementById('streamNewEvents');
        if (button) {
            button.innerText = `${State.logNewCount} new event${State.logNewCount === 1 ? '' : 's'}`;
            button.classList.toggle('hidden', State.logNewCount === 0 || !State.logUserScrolledAway);
        }
    },

    getFilteredResults(source = State.currentResults) {
        const query = document.getElementById('domainSearch').value.trim();
        let filtered = [...source];

        if (query) {
            const re = Utils.compileSearchRegex(query);
            filtered = re ? filtered.filter(r => re.test(r.domain)) : filtered.filter(r => r.domain.toLowerCase().includes(query.toLowerCase()));
        }

        filtered.sort((a, b) => {
            const res = a.domain.localeCompare(b.domain);
            return State.sortDirection === 'asc' ? res : -res;
        });

        return filtered;
    },

    applySearch(q) {
        document.getElementById('domainSearch').value = q;
        this.renderResults();
    },

    debouncedRender() {
        if (State.searchTimeout) clearTimeout(State.searchTimeout);
        State.searchTimeout = setTimeout(() => this.renderResults(), 300);
    },

    toggleSelectAll() {
        const checked = document.getElementById('selectAll').checked;
        if (checked) this.getFilteredResults().forEach(r => State.selectedDomains.add(r.domain));
        else State.selectedDomains.clear();
        this.renderResults();
    },

    toggleSort() {
        State.sortDirection = State.sortDirection === 'asc' ? 'desc' : 'asc';
        document.getElementById('sortIcon').style.transform = State.sortDirection === 'asc' ? 'rotate(0deg)' : 'rotate(180deg)';
        document.getElementById('domainSort').setAttribute('aria-sort', State.sortDirection === 'asc' ? 'ascending' : 'descending');
        this.renderResults();
    },

    setStreamConnection(state) {
        const connection = document.getElementById('streamConnection');
        if (!connection) return;
        const normalized = ['live', 'reconnecting', 'closed'].includes(state) ? state : 'closed';
        const labels = { live: 'Live', reconnecting: 'Reconnecting', closed: 'Offline' };
        connection.className = `stream-connection stream-connection-${normalized}`;
        connection.innerText = labels[normalized];
        State.streamConnected = normalized === 'live';
    },

    setStreamView(view) {
        State.streamView = view === 'logs' ? 'logs' : 'activity';
        for (const tab of document.querySelectorAll('[role="tab"]')) {
            const active = tab.id === `streamTab${State.streamView === 'logs' ? 'Logs' : 'Activity'}`;
            tab.classList.toggle('active', active);
            tab.setAttribute('aria-selected', String(active));
            tab.tabIndex = active ? 0 : -1;
            if (active) document.getElementById('logConsoleContainer').setAttribute('aria-labelledby', tab.id);
        }
        this.scheduleLogRender();
    },

    setLogFilter(filter) {
        State.logFilter = ['all', 'results', 'retry', 'errors'].includes(filter) ? filter : 'all';
        for (const button of document.querySelectorAll('[data-log-filter]')) {
            const active = button.dataset.logFilter === State.logFilter;
            button.classList.toggle('active', active);
            button.setAttribute('aria-pressed', String(active));
        }
        this.scheduleLogRender();
    },

    setLogQuery(query) {
        State.logQuery = query || '';
        this.scheduleLogRender();
    },

    setLogFollow(enabled) {
        State.logFollowEnabled = Boolean(enabled);
        if (State.logFollowEnabled) {
            State.logUserScrolledAway = false;
            State.logNewCount = 0;
            const consoleEl = document.getElementById('logConsole');
            if (consoleEl) consoleEl.scrollTop = consoleEl.scrollHeight;
        }
        this.updateStreamMeta(this.getFilteredLogEntries(State.streamLogs).length, State.streamLogs.length);
    },

    handleLogScroll() {
        const consoleEl = document.getElementById('logConsole');
        if (!consoleEl) return;
        const atBottom = consoleEl.scrollHeight - consoleEl.scrollTop - consoleEl.clientHeight < 24;
        State.logUserScrolledAway = !atBottom;
        if (atBottom) State.logNewCount = 0;
        this.updateStreamMeta(this.getFilteredLogEntries(State.streamLogs).length, State.streamLogs.length);
    },

    showNewEvents() {
        State.logUserScrolledAway = false;
        State.logNewCount = 0;
        const checkbox = document.getElementById('logFollow');
        if (checkbox) checkbox.checked = true;
        State.logFollowEnabled = true;
        const consoleEl = document.getElementById('logConsole');
        if (consoleEl) consoleEl.scrollTo({ top: consoleEl.scrollHeight, behavior: 'smooth' });
        this.updateStreamMeta(this.getFilteredLogEntries(State.streamLogs).length, State.streamLogs.length);
    },

    clearStreamView() {
        State.streamLogs = [];
        State.logNewCount = 0;
        this.renderLogStream(State.streamLogs);
    },

    async copyVisibleLogs() {
        const text = this.getFilteredLogEntries(State.streamLogs)
            .map(({ log, status }) => `${Utils.formatLogTime(log.created_at)} ${status.tag || 'LOG'} ${status.domain || 'SYSTEM'} ${status.detail || log.message || ''}`)
            .join('\n');
        if (!text || !navigator.clipboard) return;
        try {
            await navigator.clipboard.writeText(text);
            const meta = document.getElementById('streamMeta');
            if (meta) meta.innerText = 'Copied visible events';
        } catch (_) { /* Clipboard access may be unavailable on HTTP. */ }
    }
};

/**
 * Interactivity Handlers
 */
const Handlers = {
    async selectScan(id) {
        API.closeScanStream();
        State.currentId = id;
        State.lastLogId = 0;
        State.selectedDomains.clear();
        State.currentResults = [];
        State.resultDomains.clear();
        document.getElementById('currentId').innerText = id;
        UI.setMonitorActive(true);
        document.getElementById('logConsole').innerHTML = '<p class="activity-empty">Connecting to the live stream…</p>';
        UI.syncPublishActions();
        const resultAfter = await API.loadResults(id);
        if (State.currentId !== id) return;
        API.openScanStream(id, resultAfter);
        API.loadRecentScans();
    },

    setScanFilter(filter) {
        State.scanFilter = filter;
        UI.renderScanList(State.scans);
    },

    async startScan() {
        let payload = {};

        if (State.taskMode === 'combinatorial') {
            payload = {
                length: parseInt(document.getElementById('length').value),
                suffix: document.getElementById('suffix').value,
                pattern: document.getElementById('pattern').value,
            };
        } else if (State.taskMode === 'dictionary') {
            const selects = document.querySelectorAll('.dict-select');
            const selectedDictIds = Array.from(selects).map(s => s.value).filter(v => v);

            if (selectedDictIds.length === 0) {
                alert("Please select at least one dictionary.");
                return;
            }

            const template = document.getElementById('dict_template').value.trim() || '{0}';

            payload = {
                dictionary_ids: selectedDictIds,
                format_template: template,
                suffix: document.getElementById('dict_suffix').value,
                length: 1,
                pattern: "d",
                regex: null,
            };
        }

        try {
            const newId = await API.fetchJson('api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            this.selectScan(newId);
        } catch (e) { alert(e.message); }
    },

    async rescanTask() {
        const scan = State.scans.find(item => item.id === State.currentId);
        if (!scan || scan.found === 0) return;
        if (scan.found > 50000) {
            alert('A rescan can contain at most 50,000 domains. Export the list and split it into smaller scans.');
            return;
        }
        try {
            const results = scan.found > State.currentResults.length
                ? await API.loadAllResults(State.currentId)
                : State.currentResults;
            const newId = await API.fetchJson('api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domains: results.map(r => r.domain) })
            });
            this.selectScan(newId);
        } catch (e) { alert(e.message); }
    },

    async reorderScan(id, direction) {
        try {
            await API.fetchJson(`api/scan/${id}/reorder`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ direction })
            });
            API.loadRecentScans();
        } catch (e) { console.error(e); }
    },

    async pauseScan(id) {
        if (!id) return;
        try {
            const resp = await fetch(Routes.api(`api/scan/${id}/pause`), { method: 'POST' });
            if (!resp.ok && resp.status !== 202 && resp.status !== 204) {
                const payload = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
                throw new Error(payload.error || 'Pause failed');
            }
            API.loadRecentScans();
        } catch (e) { alert(e.message); }
    },

    async resumeScan(id) {
        if (!id) return;
        try {
            const resp = await fetch(Routes.api(`api/scan/${id}/resume`), { method: 'POST' });
            if (!resp.ok && resp.status !== 202 && resp.status !== 204) {
                const payload = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
                throw new Error(payload.error || 'Resume failed');
            }
            this.selectScan(id);
        } catch (e) { alert(e.message); }
    },

    async deletePublished(id) {
        const published = State.publishedList.find(item => item.id === id);
        if (!published) return;
        if (!confirm(`Delete published release "${published.title}"?`)) return;

        try {
            const resp = await fetch(Routes.api(`api/published/${id}`), { method: 'DELETE' });
            if (!resp.ok && resp.status !== 204) {
                const payload = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
                throw new Error(payload.error || 'Delete failed');
            }

            State.publishedList = State.publishedList.filter(item => item.id !== id);
            delete State.publishedByScanId[published.scan_id];
            UI.renderPublishedList();
            UI.renderScanList(State.scans);
            UI.syncPublishActions();
        } catch (e) { alert(e.message); }
    },

    async publishCurrent() {
        if (!State.currentId) return;
        await this.publishScan(State.currentId);
    },

    async publishScan(id) {
        const scan = State.scans.find(item => item.id === id);
        if (!scan) return;
        if (scan.found <= 0) {
            alert('No domains without registration records to publish.');
            return;
        }
        if (scan.status !== 'finished') {
            alert('Only finished scans can be published.');
            return;
        }

        const defaultTitle = Utils.buildPublishTitle(scan);
        const title = prompt('Publish title', defaultTitle);
        if (title === null) return;
        if (!title.trim()) {
            alert('Publish title cannot be empty.');
            return;
        }

        const defaultDescription = Utils.buildPublishDescription(scan);
        const description = prompt('Publish description (optional)', defaultDescription);
        if (description === null) return;

        try {
            const published = await API.fetchJson(`api/scan/${id}/publish`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    title: title.trim(),
                    description: description.trim() || null
                })
            });

            State.publishedByScanId[published.scan_id] = published;
            State.publishedList = [
                published,
                ...State.publishedList.filter(item => item.id !== published.id)
            ];
            UI.renderPublishedList();
            UI.renderScanList(State.scans);
            UI.syncPublishActions();
        } catch (e) { alert(e.message); }
    },

    async clearTerminalScans() {
        const terminalScans = State.scans.filter(scan => ['finished', 'failed', 'cancelled'].includes(scan.status));
        if (!terminalScans.length) {
            alert('No terminal scans to clear.');
            return;
        }

        if (!confirm(`Delete ${terminalScans.length} terminal scans from local history?`)) return;

        let failed = 0;
        for (const scan of terminalScans) {
            try {
                const resp = await fetch(Routes.api(`api/scan/${scan.id}`), { method: 'DELETE' });
                if (!resp.ok) failed += 1;
            } catch (_) {
                failed += 1;
            }
        }

        if (State.currentId && terminalScans.some(scan => scan.id === State.currentId)) {
            API.closeScanStream();
            State.currentId = null;
            UI.setMonitorActive(false);
            State.currentResults = [];
            State.resultDomains.clear();
            UI.syncPublishActions();
            UI.renderResults();
        }

        await API.loadRecentScans();
        if (failed > 0) {
            alert(`${failed} scans could not be deleted.`);
        }
    },

    toggleDomain(domain) {
        if (State.selectedDomains.has(domain)) State.selectedDomains.delete(domain);
        else State.selectedDomains.add(domain);
        UI.renderResults();
    },

    async exportResults() {
        let data;
        if (State.selectedDomains.size > 0) {
            data = Array.from(State.selectedDomains);
        } else {
            const scan = State.scans.find(item => item.id === State.currentId);
            const results = scan && scan.found > State.currentResults.length
                ? await API.loadAllResults(State.currentId)
                : State.currentResults;
            data = UI.getFilteredResults(results).map(r => r.domain);
        }
        if (data.length === 0) return;
        const blob = new Blob([data.join('\n')], { type: 'text/plain' });
        const a = Object.assign(document.createElement('a'), {
            href: URL.createObjectURL(blob),
            download: `export_${State.currentId ? State.currentId.split('-')[0] : 'domains'}.txt`
        });
        a.click();
        URL.revokeObjectURL(a.href);
    }
};

/**
 * Utilities and Logic
 */
const Utils = {
    escapeHtml: v => String(v).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m])),
    parseJson: value => {
        try { return JSON.parse(value); } catch (_) { return null; }
    },

    formatScanSummary(s) {
        if (s.has_domains) return `List: ${s.total || '0'} items`;
        if (s.has_dictionary) return `Dict: ${s.total || '0'} × ${s.suffix || ''}`;
        const label = { d: '0-9', D: 'a-z', a: 'a-z0-9' }[s.pattern] || '?';
        const parts = [`${s.length}${s.suffix || ''} (${label})`];
        if (s.regex) parts.push(`RX:${s.regex}`);
        return parts.join(' | ');
    },

    formatScanTime(s) {
        const value = s.finished_at || s.started_at || s.created_at;
        if (!value) return s.status === 'pending' ? 'QUEUED' : 'ACTIVE';
        return String(value).split('.')[0].replace('T', ' ');
    },

    buildPublishTitle(scan) {
        return `Unregistered candidates for ${this.formatScanSummary(scan)}`;
    },

    buildPublishDescription(scan) {
        return `Published results generated from scan ${scan.id.split('-')[0]} with ${scan.found} domains lacking registration records. Purchase availability is not confirmed.`;
    },

    compileSearchRegex(q) {
        try {
            const m = q.match(/^\/(.+)\/([a-z]*)$/i);
            return m ? new RegExp(m[1], m[2] || 'i') : new RegExp(q, 'i');
        } catch (_) { return null; }
    },

    formatLogMessage(log) {
        const parsed = this.parseJson(log.message);

        if (parsed && parsed.event) {
            const chipMap = {
                'task.picked': { tag: 'TASK', css: 'card-system' },
                'task.cancelled': { tag: 'HALT', css: 'card-system' },
                'task.paused': { tag: 'PAUSED', css: 'card-system' },
                'task.summary': { tag: 'DONE', css: 'card-system' },
                'task.config': { tag: 'CONFIG', css: 'card-system' },
                'task.signal_changed': { tag: 'SIGNAL', css: 'card-system' },
                'task.exception_replay_scheduled': { tag: 'REPLAY', css: 'card-system' },
                'task.throttle_adjusted': { tag: 'THROTTLE', css: 'card-system' },
                'storage.counters_persist_failed': { tag: 'STORAGE', css: 'card-error' },
                'storage.result_batch_persist_failed': { tag: 'STORAGE', css: 'card-error' },
                'domain.queued': { tag: 'QUEUED', css: 'card-queued' },
                'domain.scanning': { tag: 'SCAN', css: 'card-scanning' },
                'domain.trace': { tag: 'TRACE', css: 'card-trace' },
                'domain.no_registration_record': { tag: 'NO RECORD', css: 'card-no-record' },
                // Legacy logs used "available" for the absence of a registration record.
                // Keep the UI aligned with the current semantics: purchase availability is not confirmed.
                'domain.available': { tag: 'NO RECORD', css: 'card-no-record' },
                'domain.registered': { tag: 'TAKEN', css: 'card-registered' },
                'domain.registration_status_unknown': { tag: 'UNKNOWN', css: 'card-unknown' },
                'domain.deferred_retry_recorded': { tag: 'RETRY', css: 'card-retry' },
                'domain.retry_exhausted': { tag: 'RETRY EXHAUSTED', css: 'card-error' },
                'domain.error': { tag: 'ERR', css: 'card-error' }
            };
            const meta = chipMap[parsed.event] || { tag: parsed.event.split('.').pop().toUpperCase(), css: 'card-system' };
            const detailMap = {
                'domain.available': 'No registration record found (legacy signal)',
                'domain.no_registration_record': 'No registration record found',
                'domain.registered': 'Registration record found',
                'domain.registration_status_unknown': 'Registration status is unknown'
            };
            return {
                tag: meta.tag,
                domain: parsed.domain || null,
                detail: parsed.message || this.formatFields(parsed.fields) || detailMap[parsed.event] || parsed.event,
                cardClass: meta.css,
                event: parsed.event
            };
        }

        // Fallback for plain messages
        return { tag: log.level || 'LOG', domain: null, detail: log.message, cardClass: 'card-system', event: 'plain' };
    },

    formatFields: f => f ? Object.entries(f).filter(([_, v]) => v != null).map(([k, v]) => `${k}=${v}`).join(' | ') : '',

    formatLogTime(value) {
        const date = new Date(value || 0);
        if (Number.isNaN(date.getTime())) return '--:--:--';
        return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    },

    formatDuration(seconds) {
        if (!Number.isFinite(seconds) || seconds < 0) return '--';
        const minutes = Math.floor(seconds / 60);
        const remainder = Math.floor(seconds % 60);
        return minutes > 0 ? `${minutes}m ${String(remainder).padStart(2, '0')}s` : `${remainder}s`;
    },

    streamLevel(log, status) {
        const tag = String(status.tag || '').toUpperCase();
        const level = String(log.level || '').toUpperCase();
        if (['NO RECORD', 'TAKEN'].includes(tag)) return { label: 'RESULT', css: 'stream-level-result' };
        if (level === 'ERROR' || ['ERR', 'UNKNOWN', 'RETRY EXHAUSTED', 'STORAGE'].includes(tag)) {
            return { label: 'ERROR', css: 'stream-level-error' };
        }
        if (level === 'WARN' || tag === 'RETRY' || tag === 'THROTTLE') {
            return { label: 'WARN', css: 'stream-level-warn' };
        }
        return { label: 'INFO', css: 'stream-level-info' };
    },

    renderDomainCard(s) {
        const cardClass = s.cardClass || 'card-scanning';
        const shortTag = {
            'NO RECORD': 'NO REC',
            'RETRY EXHAUSTED': 'FAILED'
        }[s.tag] || (s.tag.length > 7 ? s.tag.slice(0, 6) : s.tag);
        return `<div class="domain-card ${cardClass}"><span title="${Utils.escapeHtml(s.domain)}">${Utils.escapeHtml(s.domain)}</span><span class="micro" title="${Utils.escapeHtml(s.tag)}">${Utils.escapeHtml(shortTag)}</span></div>`;
    },
    renderSystemLine(s, log) {
        const level = Utils.streamLevel(log, s);
        const detail = s.detail ? Utils.escapeHtml(s.detail) : '';
        return `<div class="stream-system"><time>${Utils.escapeHtml(Utils.formatLogTime(log.created_at))}</time> <span class="stream-level ${level.css}">${Utils.escapeHtml(level.label)}</span> <span>${Utils.escapeHtml(s.tag)}</span> ${detail}</div>`;
    }
};

function setupSuffixAutocomplete(inputId, dropdownId) {
    const input = document.getElementById(inputId);
    const dropdown = document.getElementById(dropdownId);
    if (!input || !dropdown) return;

    let activeIndex = -1;
    let currentMatches = [];

    function close() {
        dropdown.classList.add('hidden');
        input.setAttribute('aria-expanded', 'false');
        input.removeAttribute('aria-activedescendant');
    }

    function renderMatches(matches) {
        currentMatches = matches;
        if (matches.length === 0) {
            close();
            return;
        }

        dropdown.innerHTML = matches.map((match, idx) =>
            `<button type="button" class="select-option" id="${dropdownId}-${idx}" role="option" tabindex="-1" aria-selected="${idx === activeIndex}" data-index="${idx}">${Utils.escapeHtml(match)}</button>`
        ).join('');
        dropdown.classList.remove('hidden');
        input.setAttribute('aria-expanded', 'true');
        if (activeIndex >= 0) {
            input.setAttribute('aria-activedescendant', `${dropdownId}-${activeIndex}`);
            dropdown.children[activeIndex].scrollIntoView({ block: 'nearest' });
        } else input.removeAttribute('aria-activedescendant');
    }

    function selectMatch(match) {
        input.value = match;
        close();
        input.dispatchEvent(new Event('change'));
    }

    function filter() {
        const val = input.value.trim().toLowerCase();
        let matches = State.tlds || [];
        if (val) {
            const cleanQuery = val.startsWith('.') ? val.slice(1) : val;
            matches = matches.filter(tld => {
                const cleanTld = tld.startsWith('.') ? tld.slice(1) : tld;
                return cleanTld.toLowerCase().includes(cleanQuery.toLowerCase());
            });
        }

        // Limit to 10 candidates
        matches = matches.slice(0, 10);
        activeIndex = -1;
        renderMatches(matches);
    }

    input.addEventListener('focus', filter);
    input.addEventListener('input', filter);

    dropdown.addEventListener('mousedown', event => event.preventDefault());
    dropdown.addEventListener('click', (e) => {
        const item = e.target.closest('[data-index]');
        if (item) {
            const idx = parseInt(item.getAttribute('data-index'));
            const match = currentMatches[idx];
            if (match !== undefined) {
                selectMatch(match);
            }
        }
    });

    input.addEventListener('keydown', (e) => {
        if (dropdown.classList.contains('hidden')) return;

        if (e.key === 'ArrowDown') {
            e.preventDefault();
            activeIndex = (activeIndex + 1) % currentMatches.length;
            renderMatches(currentMatches);
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            activeIndex = (activeIndex - 1 + currentMatches.length) % currentMatches.length;
            renderMatches(currentMatches);
        } else if (e.key === 'Enter') {
            if (activeIndex >= 0 && activeIndex < currentMatches.length) {
                e.preventDefault();
                selectMatch(currentMatches[activeIndex]);
            }
        } else if (e.key === 'Escape') {
            close();
        }
    });

    input.addEventListener('blur', event => {
        if (!dropdown.contains(event.relatedTarget)) close();
    });
}

const RateLimits = {
    pollInterval: null,
    startPolling() {
        this.poll();
        this.pollInterval = setInterval(() => this.poll(), 5000);
    },
    async poll() {
        try {
            const limits = await API.fetchJson('api/rate_limits');
            this.render(limits);
        } catch (e) {
            console.error('Failed to fetch rate limits', e);
        }
    },
    render(limits) {
        const container = document.getElementById('rateLimitBannerContainer');
        const list = document.getElementById('rateLimitList');
        if (!limits || limits.length === 0) {
            container.classList.add('hidden');
            list.innerHTML = '';
            return;
        }

        list.innerHTML = limits.map(l => {
            const minutes = Math.floor(l.cooldown_remaining_secs / 60);
            const seconds = l.cooldown_remaining_secs % 60;
            const timeStr = minutes > 0 ? `${minutes}m ${seconds}s` : `${seconds}s`;
            return `<li><strong>${Utils.escapeHtml(l.service)}</strong> (${Utils.escapeHtml(l.endpoint)}): Cooling down for ${timeStr}</li>`;
        }).join('');
        container.classList.remove('hidden');
    }
};

// Entry Point
function initScanner() {
    document.getElementById('logConsole')?.addEventListener('scroll', () => UI.handleLogScroll());
    document.querySelectorAll('a[href="published.html"]').forEach(anchor => {
        anchor.href = Routes.build('published.html');
    });
    RateLimits.startPolling();
    API.loadRecentScans();
    API.openScansStream();
    API.loadTlds().catch(() => { });
    API.listDictionaries().then(dicts => {
        State.dictionaries = dicts;
        UI.populateDictionarySelect();
    }).catch(() => { });

    setupSuffixAutocomplete('suffix', 'suffix-dropdown');
    setupSuffixAutocomplete('dict_suffix', 'dict_suffix-dropdown');

    document.querySelector('[aria-label="Stream view"]').addEventListener('keydown', event => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const activity = event.key === 'Home' || (event.key !== 'End' && State.streamView === 'logs');
        UI.setStreamView(activity ? 'activity' : 'logs');
        document.getElementById(activity ? 'streamTabActivity' : 'streamTabLogs').focus();
    });
}

initScanner();
