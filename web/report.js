const state = { rows: [], visibleCount: 500, searchTimeout: null, ready: false };
const rowsEl = document.getElementById('rows');
const summaryEl = document.getElementById('summary');

// Filter inputs
const searchEl = document.getElementById('search');
const searchModeBtns = document.querySelectorAll('.search-mode-tabs .tab-btn');
const patternChips = document.querySelectorAll('.pattern-chips .chip');
const excludeEl = document.getElementById('exclude');

const vowelsOnlyEl = document.getElementById('filter-vowels-only');
const consonantsOnlyEl = document.getElementById('filter-consonants-only');
const noVowelsEl = document.getElementById('filter-no-vowels');
const alternatingEl = document.getElementById('filter-alternating');

const resetBtn = document.getElementById('btn-reset');
const exportBtn = document.getElementById('btn-export');
const regexErrorEl = document.getElementById('regex-error');
const downloadStatus = document.getElementById('download-status');

const loadMoreBtn = document.getElementById('load-more');
const loadMoreContainer = document.getElementById('load-more-container');

// Mobile sidebar elements
const sidebarEl = document.getElementById('sidebar');
const toggleMobileTrigger = document.getElementById('btn-toggle-filters-mobile-trigger');

// State helper values
let searchMode = 'text';

const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
})[char]);

const spaceshipSearchUrl = (domain) => `https://www.spaceship.com/domain-search/?query=${encodeURIComponent(domain)}`;

// Helper to convert wildcard to regex
const wildcardToRegex = (wildcard) => {
    let regexStr = '^' + wildcard
        .replace(/[-\/\\^$+.()|[\]{}]/g, '\\$&')
        .replace(/\*/g, '.*')
        .replace(/\?/g, '.') + '$';
    return new RegExp(regexStr, 'i');
};

toggleMobileTrigger.addEventListener('click', () => {
    const open = sidebarEl.classList.toggle('open');
    toggleMobileTrigger.setAttribute('aria-expanded', String(open));
    toggleMobileTrigger.textContent = open ? 'Hide filters / 隐藏筛选' : 'Show filters / 显示筛选';
});

function setSearchMode(mode) {
    searchMode = mode;
    searchModeBtns.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.mode === mode)));
}

// Mode tabs toggles
searchModeBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        setSearchMode(btn.dataset.mode);
        state.visibleCount = 500;
        debouncedRender();
    });
});

// Pattern chips toggles
patternChips.forEach(chip => {
    chip.addEventListener('click', () => {
        chip.setAttribute('aria-pressed', String(chip.getAttribute('aria-pressed') !== 'true'));
        state.visibleCount = 500;
        debouncedRender();
    });
});

// Other inputs listeners
const inputTriggerList = [searchEl, excludeEl, vowelsOnlyEl, consonantsOnlyEl, noVowelsEl, alternatingEl];
inputTriggerList.forEach(el => {
    if (el) {
        el.addEventListener('input', () => {
            state.visibleCount = 500;
            debouncedRender();
        });
        if (el.type === 'checkbox') {
            el.addEventListener('change', () => {
                state.visibleCount = 500;
                debouncedRender();
            });
        }
    }
});

// Reset button
resetBtn.addEventListener('click', () => {
    searchEl.value = '';
    excludeEl.value = '';
    vowelsOnlyEl.checked = false;
    consonantsOnlyEl.checked = false;
    noVowelsEl.checked = false;
    alternatingEl.checked = false;
    patternChips.forEach(chip => chip.setAttribute('aria-pressed', 'false'));
    setSearchMode('text');
    state.visibleCount = 500;
    render();
});

function setPatternError(message = '') {
    regexErrorEl.textContent = message;
    regexErrorEl.hidden = !message;
    if (message) searchEl.setAttribute('aria-invalid', 'true');
    else searchEl.removeAttribute('aria-invalid');
}

const getFilteredList = () => {
    const query = searchEl.value.trim();
    const excludeChars = excludeEl.value.trim().toLowerCase().replace(/[^a-z0-9]/g, '');
    const activePatterns = [...patternChips].filter(chip => chip.getAttribute('aria-pressed') === 'true').map(chip => chip.dataset.pattern);

    const vowelsOnly = vowelsOnlyEl.checked;
    const consonantsOnly = consonantsOnlyEl.checked;
    const noVowels = noVowelsEl.checked;
    const alternating = alternatingEl.checked;

    let filterFn = () => true;

    setPatternError();
    if (query) {
        if (searchMode === 'text') {
            const queryLower = query.toLowerCase();
            filterFn = (row) => row._queryTarget.includes(queryLower);
        } else if (searchMode === 'wildcard') {
            try {
                const regex = wildcardToRegex(query);
                filterFn = (row) => regex.test(row.domain);
            } catch (e) {
                setPatternError('Invalid wildcard pattern / 通配符格式错误');
                return [];
            }
        } else if (searchMode === 'regex') {
            try {
                const regex = new RegExp(query, 'i');
                filterFn = (row) => regex.test(row.domain);
            } catch (e) {
                setPatternError('Invalid regex / 正则表达式错误: ' + e.message);
                return [];
            }
        }
    }

    return state.rows.filter((row) => {
        if (!filterFn(row)) return false;

        if (excludeChars) {
            for (const char of excludeChars) {
                if (row._label.includes(char)) return false;
            }
        }

        if (activePatterns.length > 0) {
            if (!activePatterns.includes(row._pattern)) return false;
        }

        if (vowelsOnly && !row._isVowelOnly) return false;
        if (consonantsOnly && !row._isConsonantOnly) return false;
        if (noVowels && row._hasVowel) return false;
        if (alternating && !row._isAlternating) return false;

        return true;
    });
};

// Download matching list as TXT
exportBtn.addEventListener('click', () => {
    const filtered = getFilteredList();
    if (filtered.length === 0) return;
    const text = filtered.map(r => r.domain).join('\\r\\n');
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${document.body.dataset.releaseSlug}_filtered_${filtered.length}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    downloadStatus.hidden = false;
    downloadStatus.textContent = `Downloaded ${filtered.length.toLocaleString()} domains / 已下载 ${filtered.length.toLocaleString()} 个域名`;
});

const render = () => {
    if (!state.ready) return;
    const filtered = getFilteredList();
    const visibleResults = filtered.slice(0, state.visibleCount);
    const shown = visibleResults.length.toLocaleString();
    const matching = filtered.length.toLocaleString();
    const total = state.rows.length.toLocaleString();
    summaryEl.textContent = `${shown} of ${matching} matching (${total} total) / ${shown} / ${matching} 个匹配（共 ${total} 个）`;
    exportBtn.disabled = !filtered.length;
    downloadStatus.hidden = true;

    if (filtered.length === 0) {
        rowsEl.innerHTML = '<p class="view-message">No domains matched the current filter.</p>';
        loadMoreContainer.hidden = true;
        return;
    }

    rowsEl.innerHTML = visibleResults.map((row) => {
        const meta = [row.signatures, row.expiration_date].filter(Boolean).map(escapeHtml).join(' · ');
        return `
            <div class="report-result">
                <span class="report-domain">${escapeHtml(row.domain)}</span>
                ${meta ? `<span class="report-candidate-meta">${meta}</span>` : ''}
                <a href="${spaceshipSearchUrl(row.domain)}" target="_blank" rel="noopener noreferrer" class="button small" aria-label="Search ${escapeHtml(row.domain)} on Spaceship">Spaceship ↗</a>
            </div>
        `;
    }).join('');

    loadMoreContainer.hidden = visibleResults.length >= filtered.length;
};

const debouncedRender = () => {
    if (state.searchTimeout) clearTimeout(state.searchTimeout);
    state.searchTimeout = setTimeout(render, 150);
};

loadMoreBtn.addEventListener('click', () => {
    state.visibleCount += 500;
    render();
});

fetch('./data.json')
    .then(response => {
        if (!response.ok) throw new Error('Could not load the publication.');
        return response.json();
    })
    .then(async (payload) => {
        const rows = Array.isArray(payload.domains) ? [...payload.domains] : [];
        const chunks = Array.isArray(payload.chunks) ? payload.chunks : [];
        // Keep concurrent requests bounded on large publications while
        // still loading substantially faster than a serial waterfall.
        for (let i = 0; i < chunks.length; i += 4) {
            const batch = await Promise.all(chunks.slice(i, i + 4).map(async (name) => {
                const response = await fetch('./' + encodeURIComponent(name));
                if (!response.ok) throw new Error(`Failed to load ${name}`);
                const chunk = await response.json();
                return Array.isArray(chunk) ? chunk : [];
            }));
            batch.forEach(chunk => rows.push(...chunk));
        }
        return rows;
    })
    .then((rows) => {
        const vowels = new Set(['a', 'e', 'i', 'o', 'u']);
        state.rows = rows.map(r => {
                const domainLower = r.domain.toLowerCase();
                const label = domainLower.split('.')[0];

                // Precompute vowel/consonant stats
                let vowelCount = 0;
                let consonantCount = 0;
                let hasVowel = false;
                for (const char of label) {
                    if (char >= 'a' && char <= 'z') {
                        if (vowels.has(char)) {
                            vowelCount++;
                            hasVowel = true;
                        } else {
                            consonantCount++;
                        }
                    }
                }
                const isVowelOnly = vowelCount === label.length;
                const isConsonantOnly = consonantCount === label.length;

                // Precompute alternating
                let isAlternating = true;
                if (label.length > 1) {
                    let prevIsVowel = vowels.has(label[0]);
                    for (let i = 1; i < label.length; i++) {
                        let currentIsVowel = vowels.has(label[i]);
                        if (currentIsVowel === prevIsVowel) {
                            isAlternating = false;
                            break;
                        }
                        prevIsVowel = currentIsVowel;
                    }
                } else {
                    isAlternating = false;
                }

                // Precompute structural pattern (e.g., abba -> ABBA)
                const map = new Map();
                let nextChar = 65; // 'A'
                let pattern = '';
                for (const char of label) {
                    if (char >= 'a' && char <= 'z') {
                        if (!map.has(char)) {
                            map.set(char, String.fromCharCode(nextChar++));
                        }
                        pattern += map.get(char);
                    }
                }

                return {
                    ...r,
                    _label: label,
                    _queryTarget: domainLower,
                    _isVowelOnly: isVowelOnly,
                    _isConsonantOnly: isConsonantOnly,
                    _hasVowel: hasVowel,
                    _isAlternating: isAlternating,
                    _pattern: pattern
                };
            });
        state.ready = true;
        render();
    })
    .catch(() => {
        rowsEl.innerHTML = '<p class="view-message" data-error>Failed to load published data.</p>';
        summaryEl.textContent = 'Data unavailable / 无法载入数据';
    });
