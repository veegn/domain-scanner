const state = {
    scans: [],
    selectedSuffix: 'all',
    scanPageSize: 9,
    searchLimit: 50,
    currentSearchQuery: '',
    searchTimeout: null,
    searchAbort: null,
    searchRequestId: 0,
    suggestions: ['ai', '88', '123', 'app', 'data', 'cloud']
};

const els = {
    searchForm: document.getElementById('searchForm'),
    refreshBtn: document.getElementById('refreshBtn'),
    searchBtn: document.getElementById('searchBtn'),
    searchMoreBtn: document.getElementById('searchMoreBtn'),
    searchLimit: document.getElementById('searchLimit'),
    searchInput: document.getElementById('searchInput'),
    clearSearchBtn: document.getElementById('clearSearchBtn'),
    searchSuggestions: document.getElementById('searchSuggestions'),
    searchResults: document.getElementById('searchResults'),
    searchSummary: document.getElementById('searchSummary'),
    listFilter: document.getElementById('listFilter'),
    sortOrder: document.getElementById('sortOrder'),
    suffixFilters: document.getElementById('suffixFilters'),
    scanSummary: document.getElementById('scanSummary'),
    scanList: document.getElementById('scanList'),
    scanMoreBtn: document.getElementById('scanMoreBtn'),
    releaseTotal: document.getElementById('releaseTotal')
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

const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
})[char]);

const spaceshipSearchUrl = (domain) => `https://www.spaceship.com/domain-search/?query=${encodeURIComponent(domain)}`;

async function fetchJson(url, options = {}) {
    const response = await fetch(Routes.api(url), options);
    if (!response.ok) {
        let message = `Request failed: ${response.status}`;
        try {
            const payload = await response.json();
            if (payload.error) message = payload.error;
        } catch (_) {
            // Keep the generic status message when the response is not JSON.
        }
        throw new Error(message);
    }
    return response.json();
}

function formatPattern(pattern) {
    return { d: '0-9', D: 'a-z', a: 'a-z0-9' }[pattern] || pattern;
}

function formatDate(value) {
    if (!value) return 'Unknown';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function normalizeSearchQuery(value) {
    let query = String(value ?? '').trim().toLowerCase();
    query = query.replace(/^https?:\/\//, '').replace(/^www\./, '');
    query = query.split(/[/?#\s]/)[0] || query;
    return query.replace(/[^a-z0-9.-]/g, '');
}

function setSearchBusy(isBusy) {
    els.searchBtn.textContent = isBusy ? 'Searching…' : 'Search ↗';
    els.searchBtn.disabled = isBusy;
    els.searchResults.setAttribute('aria-busy', String(isBusy));
}

function renderDomainWithHighlight(domain, query) {
    const cleanDomain = String(domain ?? '');
    const lowerDomain = cleanDomain.toLowerCase();
    const lowerQuery = query.toLowerCase();
    if (!lowerQuery || !lowerDomain.startsWith(lowerQuery)) return escapeHtml(cleanDomain);

    return `<span class="mark-hit">${escapeHtml(cleanDomain.slice(0, lowerQuery.length))}</span>${escapeHtml(cleanDomain.slice(lowerQuery.length))}`;
}

function resultMeta(row) {
    const bits = [];
    if (row.signatures) bits.push(row.signatures);
    if (row.expiration_date) bits.push(`Expires ${row.expiration_date}`);
    return bits.length ? bits.join(' · ') : 'No signature metadata';
}

function renderSearchSuggestions() {
    const seen = new Set();
    const suffixExamples = state.scans
        .map((scan) => scan.suffix)
        .filter(Boolean)
        .slice(0, 6)
        .map((suffix) => suffix.replace(/^\./, ''));
    const values = [...state.suggestions, ...suffixExamples]
        .map(normalizeSearchQuery)
        .filter((value) => value && !seen.has(value) && seen.add(value))
        .slice(0, 10);

    els.searchSuggestions.innerHTML = '<span class="micro">Try</span>' + values.map((value) => `
        <button type="button" data-search-suggestion="${escapeHtml(value)}" class="button small">
            ${escapeHtml(value)}
        </button>
    `).join('');
}

function clearSearchResults() {
    clearTimeout(state.searchTimeout);
    state.searchAbort?.abort();
    state.searchRequestId++;
    state.currentSearchQuery = '';
    setSearchBusy(false);
    els.searchSummary.textContent = 'Start typing to search published domains.';
    els.searchResults.innerHTML = '';
    els.searchMoreBtn.classList.add('hidden');
}

function getFilteredScans() {
    const query = els.listFilter.value.trim().toLowerCase();
    const sort = els.sortOrder.value;
    let rows = query
        ? state.scans.filter((scan) => [scan.title, scan.slug, scan.description || '', scan.suffix].join(' ').toLowerCase().includes(query))
        : [...state.scans];

    if (state.selectedSuffix !== 'all') {
        rows = rows.filter((scan) => scan.suffix === state.selectedSuffix);
    }

    rows.sort((a, b) => {
        if (sort === 'oldest') return new Date(a.published_at) - new Date(b.published_at);
        if (sort === 'hits') return b.result_count - a.result_count || new Date(b.published_at) - new Date(a.published_at);
        if (sort === 'title') return a.title.localeCompare(b.title);
        return new Date(b.published_at) - new Date(a.published_at);
    });

    return rows;
}

function renderSuffixFilters() {
    const suffixes = Array.from(new Set(state.scans.map((scan) => scan.suffix))).sort();
    const filters = [{ label: 'All', value: 'all' }, ...suffixes.map((suffix) => ({ label: suffix, value: suffix }))];

    els.suffixFilters.innerHTML = filters.map((filter) => `
        <button
            type="button"
            data-suffix="${escapeHtml(filter.value)}"
            class="button small"
            aria-pressed="${state.selectedSuffix === filter.value}"
        >${escapeHtml(filter.label)}</button>
    `).join('');
}

function renderScanList() {
    const rows = getFilteredScans();
    const visible = rows.slice(0, state.scanPageSize);
    els.scanSummary.textContent = `${visible.length} of ${rows.length} scans shown`;

    if (rows.length === 0) {
        els.scanList.innerHTML = `<p class="view-message">${state.scans.length ? 'No releases match the current filters.' : 'No scans have been published yet.'}</p>`;
        els.scanMoreBtn.classList.add('hidden');
        return;
    }

    els.scanList.innerHTML = visible.map((scan) => `
        <article class="release-card">
            <div class="release-card-top">
                <span class="micro">(${escapeHtml(scan.suffix)})</span>
                <span class="release-count"><strong>${Number(scan.result_count).toLocaleString()}</strong><span class="micro">Hits</span></span>
            </div>
            <div class="release-card-body">
                <h3>${escapeHtml(scan.title)}</h3>
                ${scan.description ? `<p>${escapeHtml(scan.description)}</p>` : ''}
                <span class="micro">${scan.length}${escapeHtml(scan.suffix)} · ${escapeHtml(formatPattern(scan.pattern))}</span>
            </div>
            <div class="release-card-bottom">
                <time class="micro">${escapeHtml(formatDate(scan.scan_finished_at || scan.published_at))}</time>
                <a href="${Routes.published(scan.slug)}" class="button small">Open report ↗</a>
            </div>
        </article>
    `).join('');

    els.scanMoreBtn.classList.toggle('hidden', visible.length >= rows.length);
}

async function loadScans() {
    els.refreshBtn.disabled = true;
    try {
        state.scans = await fetchJson('api/public/published');
        state.scanPageSize = 9;
        if (!state.scans.some(scan => scan.suffix === state.selectedSuffix)) state.selectedSuffix = 'all';
        els.releaseTotal.textContent = state.scans.length.toLocaleString();
        renderSearchSuggestions();
        renderSuffixFilters();
        renderScanList();
    } catch (error) {
        els.scanList.innerHTML = `<p class="view-message" data-error>${escapeHtml(error.message)}</p>`;
        els.scanSummary.textContent = 'Failed to load published scans.';
        els.scanMoreBtn.classList.add('hidden');
    } finally {
        els.refreshBtn.disabled = false;
    }
}

async function runSearch({ append = false } = {}) {
    clearTimeout(state.searchTimeout);
    const q = normalizeSearchQuery(els.searchInput.value);
    els.searchInput.value = q;
    els.clearSearchBtn.classList.toggle('hidden', !q);

    if (!q) {
        clearSearchResults();
        return;
    }

    if (!append) {
        state.searchLimit = parseInt(els.searchLimit.value, 10) || 50;
    }

    if (state.searchAbort) state.searchAbort.abort();
    const requestId = ++state.searchRequestId;
    state.searchAbort = new AbortController();
    state.currentSearchQuery = q;
    els.searchSummary.textContent = `Searching "${q}"...`;
    setSearchBusy(true);

    try {
        const rows = await fetchJson(`api/public/search?q=${encodeURIComponent(q)}&limit=${state.searchLimit}`, {
            signal: state.searchAbort.signal
        });
        if (requestId !== state.searchRequestId) return;

        if (rows.length === 0) {
            els.searchSummary.textContent = `No published domains matched "${q}".`;
            els.searchResults.innerHTML = `
                <p class="view-message">
                    Try a shorter prefix, for example "${escapeHtml(q.slice(0, Math.max(1, q.length - 1)))}".
                </p>
            `;
            els.searchMoreBtn.classList.add('hidden');
            return;
        }

        const capped = rows.length >= state.searchLimit;
        els.searchSummary.textContent = `${rows.length}${capped ? '+' : ''} domains matched "${q}". Showing newest releases first.`;

        const display = rows.slice(0, 500);
        let html = display.map((row) => `
            <article class="catalogue-match">
                <div>
                    <a href="${Routes.published(row.slug)}" class="underlined catalogue-match-name">${renderDomainWithHighlight(row.domain, q)}</a>
                    <p>${escapeHtml(row.title)}</p>
                </div>
                <div>
                    <p>${escapeHtml(resultMeta(row))}</p>
                    <p>Scan ${escapeHtml(formatDate(row.scan_finished_at || row.published_at))}</p>
                </div>
                <div class="action-row">
                    <button type="button" data-copy-domain="${escapeHtml(row.domain)}" class="button small">Copy</button>
                    <a href="${spaceshipSearchUrl(row.domain)}" target="_blank" rel="noopener noreferrer" class="button small">Spaceship ↗</a>
                </div>
            </article>
        `).join('');

        if (rows.length > 500) {
            html += '<p class="view-message">Showing the first 500 matching domains.</p>';
        }

        els.searchResults.innerHTML = html;
        els.searchMoreBtn.classList.toggle('hidden', rows.length < state.searchLimit || state.searchLimit >= 1000);
    } catch (error) {
        if (error.name === 'AbortError' || requestId !== state.searchRequestId) return;
        els.searchSummary.textContent = 'Search failed';
        els.searchResults.innerHTML = `<p class="view-message" data-error>${escapeHtml(error.message)}</p>`;
        els.searchMoreBtn.classList.add('hidden');
    } finally {
        if (requestId === state.searchRequestId) {
            setSearchBusy(false);
        }
    }
}

function debouncedSearch() {
    if (state.searchTimeout) clearTimeout(state.searchTimeout);
    state.searchTimeout = setTimeout(() => runSearch(), 400);
}

function setSuffixFilter(value) {
    state.selectedSuffix = value;
    state.scanPageSize = 9;
    renderSuffixFilters();
    renderScanList();
}

els.refreshBtn.addEventListener('click', loadScans);
els.searchForm.addEventListener('submit', event => {
    event.preventDefault();
    runSearch();
});
els.searchMoreBtn.addEventListener('click', async () => {
    const step = parseInt(els.searchLimit.value, 10) || 50;
    const nextLimit = Math.min(1000, state.searchLimit + step);
    if (!state.currentSearchQuery || nextLimit === state.searchLimit) return;
    state.searchLimit = nextLimit;
    await runSearch({ append: true });
});
els.searchInput.addEventListener('input', () => {
    els.clearSearchBtn.classList.toggle('hidden', !els.searchInput.value.trim());
    if (els.searchInput.value.trim()) {
        debouncedSearch();
    } else {
        clearSearchResults();
    }
});
els.searchLimit.addEventListener('change', () => {
    if (state.currentSearchQuery) {
        runSearch();
    }
});
els.clearSearchBtn.addEventListener('click', () => {
    els.searchInput.value = '';
    els.clearSearchBtn.classList.add('hidden');
    clearSearchResults();
    els.searchInput.focus();
});
els.searchSuggestions.addEventListener('click', (event) => {
    const button = event.target.closest('[data-search-suggestion]');
    if (!button) return;
    els.searchInput.value = button.dataset.searchSuggestion;
    runSearch();
});
els.searchResults.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-copy-domain]');
    if (!button) return;
    const domain = button.dataset.copyDomain;
    try {
        await navigator.clipboard.writeText(domain);
        const oldText = button.textContent;
        button.textContent = 'Copied';
        setTimeout(() => {
            button.textContent = oldText;
        }, 1200);
    } catch (_) {
        window.prompt('Copy domain', domain);
    }
});
window.addEventListener('keydown', (event) => {
    const target = event.target;
    const isTyping = target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName);
    if ((event.key === '/' && !isTyping) || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k')) {
        event.preventDefault();
        els.searchInput.focus();
        els.searchInput.select();
    }
});
els.listFilter.addEventListener('input', () => {
    state.scanPageSize = 9;
    renderScanList();
});
els.suffixFilters.addEventListener('click', event => {
    const button = event.target.closest('[data-suffix]');
    if (!button) return;
    setSuffixFilter(button.dataset.suffix);
    [...els.suffixFilters.children].find(item => item.dataset.suffix === state.selectedSuffix)?.focus();
});
els.sortOrder.addEventListener('change', () => {
    state.scanPageSize = 9;
    renderScanList();
});
els.scanMoreBtn.addEventListener('click', () => {
    state.scanPageSize += 9;
    renderScanList();
});

loadScans();
