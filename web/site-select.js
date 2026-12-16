(() => {
    'use strict';

    const enhanced = new WeakSet();
    let openSelect;
    let nextId = 0;

    function enhance(select) {
        if (enhanced.has(select) || select.multiple || select.size > 1) return;
        enhanced.add(select);

        const hadFocus = document.activeElement === select;
        const labels = [...select.labels];
        const wrapper = document.createElement('div');
        wrapper.className = 'select-field';
        const id = select.id || `site-select-${++nextId}`;
        const trigger = document.createElement('button');
        trigger.type = 'button';
        trigger.className = 'select-trigger';
        trigger.id = `${id}-trigger`;
        trigger.setAttribute('role', 'combobox');
        trigger.setAttribute('aria-haspopup', 'listbox');
        trigger.setAttribute('aria-expanded', 'false');
        trigger.innerHTML = '<span></span><svg viewBox="0 0 7 5" shape-rendering="crispEdges" aria-hidden="true"><path d="M0 0h7v1H6v1H5v1H4v2H3V3H2V2H1V1H0z"/></svg>';
        const value = trigger.firstElementChild;
        labels.forEach((label, index) => {
            label.id ||= `${id}-label-${index}`;
            label.htmlFor = trigger.id;
        });
        for (const name of ['aria-label', 'aria-labelledby', 'aria-describedby']) {
            if (select.hasAttribute(name)) trigger.setAttribute(name, select.getAttribute(name));
        }
        const menu = document.createElement('div');
        menu.className = 'select-menu';
        menu.id = `${id}-options`;
        menu.setAttribute('role', 'listbox');
        const labelledBy = select.getAttribute('aria-labelledby') || labels.map(label => label.id).join(' ');
        if (labelledBy) menu.setAttribute('aria-labelledby', labelledBy);
        else if (select.getAttribute('aria-label')) menu.setAttribute('aria-label', select.getAttribute('aria-label'));
        menu.hidden = true;
        trigger.setAttribute('aria-controls', menu.id);
        select.before(wrapper);
        wrapper.append(select, trigger, menu);
        select.hidden = true;

        let items = [];
        let enabled = [];
        let active = -1;
        let typed = '';
        let lastTypedAt = 0;

        function close() {
            menu.hidden = true;
            trigger.setAttribute('aria-expanded', 'false');
            trigger.removeAttribute('aria-activedescendant');
            if (openSelect?.wrapper === wrapper) openSelect = undefined;
        }

        function setActive(index, scroll = true) {
            items[active]?.removeAttribute('data-active');
            active = index;
            if (!items[index]) {
                trigger.removeAttribute('aria-activedescendant');
                return;
            }
            items[index].setAttribute('data-active', '');
            trigger.setAttribute('aria-activedescendant', items[index].id);
            if (scroll) {
                const item = items[index];
                const { top, bottom } = item.getBoundingClientRect();
                const view = menu.getBoundingClientRect();
                if (top < view.top) menu.scrollTop += top - view.top;
                if (bottom > view.bottom) menu.scrollTop += bottom - view.bottom;
            }
        }

        function sync() {
            const selected = select.selectedIndex;
            value.textContent = select.options[selected]?.label ?? 'Select an option';
            trigger.disabled = select.matches(':disabled');
            items = [...select.options].map((option, index) => {
                const item = document.createElement('div');
                item.className = 'select-option';
                item.id = `${menu.id}-${index}`;
                item.dataset.index = index;
                item.textContent = option.label;
                item.setAttribute('role', 'option');
                item.setAttribute('aria-selected', String(index === selected));
                if (option.disabled || option.closest('optgroup')?.disabled) item.setAttribute('aria-disabled', 'true');
                return item;
            });
            enabled = items.flatMap((item, index) => item.hasAttribute('aria-disabled') ? [] : [index]);
            menu.replaceChildren(...items);
            if (!menu.hidden) {
                if (trigger.disabled || !enabled.length) close();
                else setActive(enabled.includes(active) ? active : enabled[0]);
            }
        }

        function show(index = select.selectedIndex) {
            if (!enabled.length) return;
            openSelect?.close();
            wrapper.dataset.direction = 'down';
            menu.hidden = false;
            const rect = trigger.getBoundingClientRect();
            if (innerHeight - rect.bottom < menu.offsetHeight && rect.top > innerHeight - rect.bottom) {
                wrapper.dataset.direction = 'up';
            }
            trigger.setAttribute('aria-expanded', 'true');
            openSelect = { wrapper, close };
            setActive(enabled.includes(index) ? index : enabled[0]);
        }

        function choose(index) {
            if (!enabled.includes(index)) return;
            if (select.selectedIndex !== index) {
                select.selectedIndex = index;
                select.dispatchEvent(new Event('input', { bubbles: true }));
                select.dispatchEvent(new Event('change', { bubbles: true }));
            }
            close();
        }

        trigger.addEventListener('click', () => { if (menu.hidden) show(); else close(); });
        trigger.addEventListener('blur', close);
        trigger.addEventListener('keydown', event => {
            const { key } = event;
            if (key === 'Escape' && !menu.hidden) {
                event.preventDefault();
                event.stopPropagation();
                close();
            } else if (key === 'Enter' || key === ' ') {
                event.preventDefault();
                if (menu.hidden) show();
                else choose(active);
            } else if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(key)) {
                event.preventDefault();
                if (menu.hidden) {
                    show(key === 'Home' ? enabled[0] : key === 'End' ? enabled.at(-1) : select.selectedIndex);
                    return;
                }
                const at = enabled.indexOf(active);
                const index = key === 'Home' ? 0 : key === 'End' ? enabled.length - 1 :
                    Math.max(0, Math.min(enabled.length - 1, at + (key === 'ArrowDown' ? 1 : -1)));
                setActive(enabled[index]);
            } else if (key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
                event.preventDefault();
                const now = performance.now();
                const letter = key.toLowerCase();
                typed = now - lastTypedAt > 550 ? letter : typed + letter;
                lastTypedAt = now;
                const query = [...typed].every(char => char === letter) ? letter : typed;
                const offset = enabled.indexOf(menu.hidden ? select.selectedIndex : active) + 1;
                const order = [...enabled.slice(offset), ...enabled.slice(0, offset)];
                const match = order.find(index => items[index].textContent.trim().toLowerCase().startsWith(query));
                if (match !== undefined) {
                    if (menu.hidden) show(match);
                    else setActive(match);
                }
            }
        });
        menu.addEventListener('mousedown', event => event.preventDefault());
        menu.addEventListener('pointerover', event => {
            const index = Number(event.target.closest('[data-index]')?.dataset.index);
            if (event.pointerType === 'mouse' && enabled.includes(index)) setActive(index, false);
        });
        menu.addEventListener('click', event => {
            const item = event.target.closest('[data-index]');
            if (item) choose(Number(item.dataset.index));
        });
        select.addEventListener('change', sync);
        select.form?.addEventListener('reset', () => queueMicrotask(sync));
        new MutationObserver(sync).observe(select, { childList: true, subtree: true, attributes: true, characterData: true });
        sync();
        if (hadFocus) trigger.focus();
    }

    const selector = 'select';
    document.querySelectorAll(selector).forEach(enhance);
    new MutationObserver(records => {
        for (const { addedNodes } of records) {
            for (const node of addedNodes) {
                if (!(node instanceof Element)) continue;
                if (node.matches(selector)) enhance(node);
                else node.querySelectorAll(selector).forEach(enhance);
            }
        }
    }).observe(document.body, { childList: true, subtree: true });
    document.addEventListener('pointerdown', event => {
        if (openSelect && !openSelect.wrapper.contains(event.target)) openSelect.close();
    });
})();
