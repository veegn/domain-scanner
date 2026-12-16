(() => {
    'use strict';

    const glyphs = {
        D: ['1111100', '1111110', '1100011', '1100011', '1100011', '1100011', '1100011', '1111110', '1111100'],
        O: ['0111110', '1111111', '1100011', '1100011', '1100011', '1100011', '1100011', '1111111', '0111110'],
        M: ['1100011', '1110111', '1111111', '1101011', '1100011', '1100011', '1100011', '1100011', '1100011'],
        A: ['0011100', '0111110', '1100011', '1100011', '1111111', '1111111', '1100011', '1100011', '1100011'],
        I: ['1111111', '1111111', '0011100', '0011100', '0011100', '0011100', '0011100', '1111111', '1111111'],
        N: ['1100011', '1110011', '1110011', '1111011', '1101011', '1101111', '1100111', '1100111', '1100011'],
        S: ['0111111', '1111111', '1100000', '1111100', '0111110', '0000111', '0000011', '1111111', '1111110'],
        C: ['0111111', '1111111', '1100000', '1100000', '1100000', '1100000', '1100000', '1111111', '0111111'],
        F: ['1111111', '1111111', '1100000', '1100000', '1111110', '1111110', '1100000', '1100000', '1100000'],
        '0': ['0111110', '1111111', '1100011', '1100011', '1100011', '1100011', '1100011', '1111111', '0111110'],
        '1': ['0011000', '0111000', '1111000', '0011000', '0011000', '0011000', '0011000', '1111110', '1111110'],
        '2': ['0111110', '1111111', '0000011', '0001111', '0011110', '0111000', '1100000', '1111111', '1111111'],
        '3': ['1111110', '1111111', '0000011', '0011110', '0011110', '0000011', '0000011', '1111111', '1111110'],
        '4': ['0001110', '0011110', '0110110', '1100110', '1100110', '1111111', '1111111', '0000110', '0000110'],
        '5': ['1111111', '1111111', '1100000', '1111110', '1111111', '0000011', '0000011', '1111111', '1111110'],
        '6': ['0111110', '1111110', '1100000', '1111110', '1111111', '1100011', '1100011', '1111111', '0111110'],
        '7': ['1111111', '1111111', '0000011', '0000110', '0001100', '0011000', '0011000', '0110000', '0110000'],
        '8': ['0111110', '1111111', '1100011', '0111110', '1111111', '1100011', '1100011', '1111111', '0111110'],
        '9': ['0111110', '1111111', '1100011', '1100011', '1111111', '0111111', '0000011', '0111111', '0111110']
    };

    const root = document.documentElement;
    const styles = getComputedStyle(root);
    const colors = Object.fromEntries(
        ['sodium', 'paper', 'ink', 'blue', 'pink', 'green', 'lavender', 'coral', 'mint']
            .map(name => [name, styles.getPropertyValue('--' + name).trim()])
    );

    function svgElement(tag, attributes) {
        const element = document.createElementNS('http://www.w3.org/2000/svg', tag);
        for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
        return element;
    }

    function rowPath(width, height, include, step = 1, size = step) {
        const segments = [];
        for (let y = 0; y < height; y++) {
            for (let x = 0; x < width;) {
                if (!include(x, y)) {
                    x++;
                    continue;
                }
                const start = x++;
                if (size === step) {
                    while (x < width && include(x, y)) x++;
                }
                const span = (x - start - 1) * step + size;
                segments.push(`M${start * step} ${y * step}h${span}v${size}h-${span}z`);
            }
        }
        return segments.join('');
    }

    const bitmapWidth = word => word.length * 8 - 1;
    const hasPixel = (word, x, y) => glyphs[word[Math.floor(x / 8)]]?.[y][x % 8] === '1';

    function drawBitmap(svg, word) {
        const width = bitmapWidth(word);
        svg.setAttribute('viewBox', `0 0 ${width} 9`);
        svg.setAttribute('width', width);
        svg.setAttribute('height', 9);
        svg.replaceChildren(svgElement('path', { fill: 'currentColor', d: rowPath(width, 9, (x, y) => hasPixel(word, x, y)) }));
    }

    document.querySelectorAll('[data-bitmap]').forEach(svg => drawBitmap(svg, svg.dataset.bitmap));

    document.querySelectorAll('[data-display-number]').forEach(display => {
        const label = display.querySelector('span');
        const svg = display.querySelector('svg');
        const sync = () => {
            const digits = label.textContent.replace(/[^0-9]/g, '');
            display.classList.toggle('bitmap-ready', Boolean(digits));
            if (digits) drawBitmap(svg, digits.padStart(2, '0'));
        };
        new MutationObserver(sync).observe(label, { childList: true, characterData: true, subtree: true });
        sync();
    });

    const pageArt = {
        releases: {
            palette: ['blue', 'sodium', 'ink'],
            pixels(x, y) {
                const shelf = y - 4;
                if (x < 7 || x > 28 || shelf < 0 || shelf >= 12) return (x + y) % 6 === 0 && (x - y) % 4 === 0 ? 1 : 0;
                if (shelf % 4 === 3 || x === 7 || x === 28) return 2;
                return x < 13 && shelf % 4 === 1 ? 2 : 1;
            }
        },
        dictionary: {
            palette: ['lavender', 'mint', 'ink'],
            pixels(x, y) {
                const spine = Math.abs(x - 17.5);
                const offset = Math.floor(spine / 4);
                if (spine < 12 && y >= 4 - offset && y <= 14 - offset) {
                    if (spine < 1 || y === 14 - offset || (y + offset) % 3 === 0 && spine > 2 && spine < 9) return 2;
                    return 1;
                }
                return (x % 5 === 3 && y % 4 === 1) ? 2 : 0;
            }
        },
        settings: {
            palette: ['mint', 'ink', 'sodium'],
            pixels(x, y) {
                if (x < 5 || x > 30) return y % 5 === 2 && x % 3 === 0 ? 1 : 0;
                const row = Math.floor((y - 3) / 5);
                if (row < 0 || row > 2) return 0;
                const center = [12, 24, 17][row];
                const dy = (y - 3) % 5;
                if (Math.abs(x - center) <= 2 && dy < 3) return Math.abs(x - center) === 2 || dy !== 1 ? 1 : 2;
                return dy === 1 ? 1 : 0;
            }
        }
    };

    document.querySelectorAll('[data-page-art]').forEach(svg => {
        const art = pageArt[svg.dataset.pageArt];
        if (!art) return;
        svg.replaceChildren(
            svgElement('rect', { width: 36, height: 20, fill: colors[art.palette[0]] }),
            ...art.palette.slice(1).map((token, i) => svgElement('path', {
                fill: colors[token],
                d: rowPath(36, 20, (x, y) => art.pixels(x, y) === i + 1)
            }))
        );
    });

    const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
    const motionButtons = [...document.querySelectorAll('[data-motion-toggle]')];
    const motionListeners = [];
    let motionWanted = true;
    try { motionWanted = localStorage.getItem('domain-scanner-motion') !== 'off'; } catch { /* storage may be disabled */ }
    let moving = false;

    function updateMotion() {
        moving = motionWanted && !reducedMotion.matches;
        root.dataset.motion = moving ? 'on' : 'off';
        for (const button of motionButtons) {
            button.textContent = `(Motion: ${moving ? 'on' : 'off'})`;
            button.setAttribute('aria-pressed', String(moving));
            button.setAttribute('aria-disabled', String(reducedMotion.matches));
            button.title = reducedMotion.matches ? 'Reduced motion is enabled in your system settings' : '';
        }
        motionListeners.forEach(listener => listener());
    }

    motionButtons.forEach(button => button.addEventListener('click', () => {
        if (reducedMotion.matches) return;
        motionWanted = !motionWanted;
        try { localStorage.setItem('domain-scanner-motion', motionWanted ? 'on' : 'off'); } catch { /* storage may be disabled */ }
        updateMotion();
    }));
    reducedMotion.addEventListener('change', updateMotion);
    updateMotion();

    function resizeCanvas(canvas, width, height) {
        const ratio = Math.min(devicePixelRatio || 1, 2);
        canvas.width = Math.max(1, Math.round(width * ratio));
        canvas.height = Math.max(1, Math.round(height * ratio));
        const context = canvas.getContext('2d');
        context.setTransform(ratio, 0, 0, ratio, 0, 0);
        context.imageSmoothingEnabled = false;
        return context;
    }

    const header = document.querySelector('.site-header');
    const surfaces = [...document.querySelectorAll('main > [data-surface], main > form > [data-surface], .site-footer[data-surface]')];
    const navLinks = [...document.querySelectorAll('.site-nav a[href^="#"]')];
    let scrollFrame = 0;
    let clearTrail = () => {};

    function syncSurface() {
        const probe = header.offsetHeight + 2;
        const surface = surfaces.find(section => section.getBoundingClientRect().bottom > probe) ?? surfaces.at(-1);
        if (header.dataset.surface !== surface.dataset.surface) header.dataset.surface = surface.dataset.surface;
        if (surface.dataset.surface === 'ink') clearTrail();
        const activeHash = surface.id ? '#' + surface.id : navLinks.at(-1)?.hash;
        for (const link of navLinks) {
            if (link.hash === activeHash) link.setAttribute('aria-current', 'location');
            else link.removeAttribute('aria-current');
        }
    }

    function queueSurfaceSync() {
        if (scrollFrame) return;
        scrollFrame = requestAnimationFrame(() => {
            scrollFrame = 0;
            syncSurface();
        });
    }

    addEventListener('scroll', queueSurfaceSync, { passive: true });
    addEventListener('resize', queueSurfaceSync, { passive: true });
    new ResizeObserver(queueSurfaceSync).observe(document.querySelector('main'));
    syncSurface();

    const revealObserver = new IntersectionObserver(entries => {
        for (const entry of entries) {
            if (!entry.isIntersecting) continue;
            if (moving) entry.target.classList.add('revealed');
            revealObserver.unobserve(entry.target);
        }
    }, { threshold: .25 });
    document.querySelectorAll('[data-reveal]').forEach(heading => revealObserver.observe(heading));

    function setupHero() {
        const canvas = document.querySelector('#hero-canvas');
        if (!canvas) return;
        const control = document.querySelector('#hero-advance');
        const position = document.querySelector('#word-position');
        const buttons = [...document.querySelectorAll('[data-word]')];
        const words = ['DOMAIN', 'SCAN', 'FIND'];
        const maxWidth = bitmapWidth(words[0]);
        const bitmaps = words.map(word => {
            const width = bitmapWidth(word);
            const offset = Math.floor((maxWidth - width) / 2);
            const points = [];
            for (let x = 0; x < width; x++) {
                for (let y = 0; y < 9; y++) {
                    if (hasPixel(word, x, y)) points.push({ x: x + offset, y });
                }
            }
            return points;
        });
        const accents = [colors.blue, colors.pink, colors.green, colors.lavender, colors.coral, colors.mint];
        const particles = Array.from({ length: Math.max(...bitmaps.map(points => points.length)) }, (_, index) => ({
            from: bitmaps[0][index],
            to: bitmaps[0][index],
            dx: 0, dy: 0, vx: 0, vy: 0
        }));
        let active = 0;
        let context;
        let width = 0;
        let height = 0;
        let cell = 0;
        let offsetX = 0;
        let offsetY = 0;
        let pointer = null;
        let frame = 0;
        let started = 0;
        let lastPaint = 0;
        let nextWord = 0;
        let visible = false;

        function positionParticle(particle, time) {
            const start = particle.from ?? particle.scatter;
            const end = particle.to ?? particle.scatter;
            if (!particle.scatter || time === 0 || time === 1) return time === 0 ? start : end;
            const midpoint = .38;
            if (time < midpoint) {
                const mix = time / midpoint;
                return { x: start.x + (particle.scatter.x - start.x) * mix, y: start.y + (particle.scatter.y - start.y) * mix };
            }
            const mix = (time - midpoint) / (1 - midpoint);
            return { x: particle.scatter.x + (end.x - particle.scatter.x) * mix, y: particle.scatter.y + (end.y - particle.scatter.y) * mix };
        }

        function draw(now) {
            if (!context) return false;
            const progress = started && moving ? Math.min(1, Math.floor(((now - started) / 640) * 16) / 16) : 1;
            const t = Math.max(progress, 0);
            if (t >= 1) started = 0;
            context.clearRect(0, 0, width, height);
            let displaced = false;
            for (const particle of particles) {
                if (!particle.from && !particle.to) continue;
                if ((!particle.to && t >= .8125) || (!particle.from && t < .1875)) continue;
                const position = positionParticle(particle, t);
                const x = offsetX + position.x * cell;
                const y = offsetY + position.y * cell;
                let repelX = 0;
                let repelY = 0;
                if (pointer) {
                    const dx = x + cell / 2 - pointer.x;
                    const dy = y + cell / 2 - pointer.y;
                    const distance = Math.hypot(dx, dy);
                    const radius = 3 * cell;
                    if (distance < radius) {
                        const force = (radius - distance) * .68 / (distance || 1);
                        repelX = distance ? dx * force : cell;
                        repelY = dy * force;
                    }
                }
                particle.vx = (particle.vx + (repelX - particle.dx) * .26) * .62;
                particle.vy = (particle.vy + (repelY - particle.dy) * .26) * .62;
                particle.dx += particle.vx;
                particle.dy += particle.vy;
                displaced ||= Math.abs(particle.dx) + Math.abs(particle.dy) > .25;
                context.fillStyle = particle.spark && t >= .125 && t <= .625 && Math.round(t * 16) % 3 !== 0 ? particle.spark : colors.ink;
                context.fillRect(Math.round(x + particle.dx), Math.round(y + particle.dy), cell, cell);
            }
            return Boolean(started || displaced);
        }

        function animate(now) {
            frame = 0;
            if (now - lastPaint < 25) {
                requestDraw();
                return;
            }
            lastPaint = now;
            if (draw(now)) requestDraw();
        }

        function requestDraw() {
            if (!frame && moving) frame = requestAnimationFrame(animate);
        }

        function resize() {
            const bounds = control.getBoundingClientRect();
            width = bounds.width;
            height = bounds.height;
            context = resizeCanvas(canvas, width, height);
            const inset = width > 700 ? 64 : 12;
            cell = Math.max(1, Math.floor(Math.min((width - inset) / maxWidth, (height - 38) / 9)));
            offsetX = Math.floor((width - maxWidth * cell) / 2);
            offsetY = Math.floor((height - 9 * cell) / 2);
            draw(performance.now());
        }

        function restartTimer() {
            clearTimeout(nextWord);
            if (moving && visible && !document.hidden && !control.matches(':hover, :focus-visible')) {
                nextWord = setTimeout(() => chooseWord((active + 1) % words.length), 6800);
            }
        }

        function chooseWord(index) {
            if (index === active) return;
            const previous = active;
            const t = started ? Math.min(1, Math.max(0, (performance.now() - started) / 640)) : 1;
            active = index;
            particles.forEach((particle, i) => {
                particle.from = t < 1 && particle.scatter ? positionParticle(particle, t) : bitmaps[previous][i];
                particle.to = bitmaps[index][i];
                const source = particle.from ?? particle.to;
                particle.scatter = source && {
                    x: source.x + (Math.random() - .5) * 18,
                    y: source.y + (Math.random() - .5) * 8
                };
                particle.spark = null;
            });
            const participating = particles.filter(particle => particle.from || particle.to);
            participating.map(particle => ({ particle, order: Math.random() }))
                .sort((a, b) => a.order - b.order)
                .slice(0, Math.round(participating.length * .12))
                .forEach(({ particle }, i) => { particle.spark = accents[i % accents.length]; });
            buttons.forEach((button, i) => button.setAttribute('aria-pressed', String(i === active)));
            position.textContent = `0${active + 1} / 0${words.length}`;
            started = moving ? performance.now() : 0;
            if (moving) requestDraw();
            else draw(performance.now());
            restartTimer();
        }

        control.addEventListener('click', () => chooseWord((active + 1) % words.length));
        control.addEventListener('pointermove', event => {
            if (!moving || event.pointerType !== 'mouse') return;
            const bounds = canvas.getBoundingClientRect();
            pointer = { x: event.clientX - bounds.left, y: event.clientY - bounds.top };
            requestDraw();
        });
        control.addEventListener('pointerleave', () => {
            pointer = null;
            requestDraw();
            restartTimer();
        });
        control.addEventListener('pointerenter', restartTimer);
        control.addEventListener('focus', restartTimer);
        control.addEventListener('blur', restartTimer);
        buttons.forEach((button, i) => button.addEventListener('click', () => chooseWord(i)));
        new IntersectionObserver(([entry]) => {
            visible = entry.isIntersecting;
            restartTimer();
        }, { threshold: .25 }).observe(control);
        document.addEventListener('visibilitychange', restartTimer);
        motionListeners.push(() => {
            if (!moving) {
                cancelAnimationFrame(frame);
                frame = 0;
                started = 0;
                pointer = null;
                particles.forEach(particle => Object.assign(particle, { dx: 0, dy: 0, vx: 0, vy: 0 }));
                draw(performance.now());
            }
            restartTimer();
        });
        new ResizeObserver(resize).observe(control);
        resize();
    }

    function setupMonitor() {
        const canvas = document.querySelector('#monitor-art');
        if (!canvas) return;
        const monitor = document.querySelector('#idleMonitor');
        const context = canvas.getContext('2d');
        const palette = [colors.ink, colors.blue, colors.sodium, colors.mint];
        const size = 32;
        const matrix = Array.from({ length: size }, (_, y) => Array.from({ length: size }, (_, x) => {
            const scale = Math.hypot(x - 15.5, y - 15.5);
            const scan = y - 15.5 + (x - 15.5) * .64;
            if (x === 1 || x === 30 || y === 1 || y === 30) return (x + y) % 3 ? 0 : 2;
            if (Math.abs(scan) < .65 && x > 2 && x < 29) return 3;
            if (scale > 12) return x % 5 === 1 && y % 5 === 1 ? 1 : 0;
            if (scale > 10.6) return 2;
            if ([6, 11, 16, 21, 26].includes(y)) return 2;
            if (Math.abs(x - 15.5) < .6 || Math.abs(Math.abs(x - 15.5) - (8 - Math.abs(y - 15.5) * .42)) < .65) return 2;
            return (x + y) % 3 ? 1 : 0;
        }));
        const end = (size - 1) * 2;
        let phase = -1;
        let target = -1;
        let animation = 0;

        function paint() {
            matrix.forEach((row, y) => row.forEach((index, x) => {
                const swap = index < 2 && x + y <= phase;
                context.fillStyle = palette[swap ? 1 - index : index];
                context.fillRect(x, y, 1, 1);
            }));
        }

        function swapColors(to) {
            target = to;
            cancelAnimationFrame(animation);
            if (!moving) {
                phase = target;
                paint();
                return;
            }
            const start = phase;
            const time = performance.now();
            function step(now) {
                const progress = Math.min(1, Math.floor((now - time) / 36) / 12);
                phase = Math.round(start + (target - start) * progress);
                paint();
                if (progress < 1) animation = requestAnimationFrame(step);
            }
            animation = requestAnimationFrame(step);
        }

        monitor.addEventListener('pointerenter', event => { if (event.pointerType === 'mouse') swapColors(end); });
        monitor.addEventListener('pointerleave', () => swapColors(-1));
        motionListeners.push(() => { if (!moving) swapColors(target); });
        paint();
    }

    function setupMetrics() {
        const columns = 40;
        const rows = 16;
        const step = 4;
        const capacity = columns * rows;
        const lattice = rowPath(columns, rows, () => true, step, 1.5);
        const units = {
            suffixes: 'catalogued suffixes',
            modes: 'console scan modes',
            characters: 'generator character sets'
        };
        const metrics = new Map();
        const observer = new IntersectionObserver(entries => {
            for (const { target, isIntersecting } of entries) {
                if (!isIntersecting) continue;
                metrics.get(target.dataset.metric).show();
                observer.unobserve(target);
            }
        }, { threshold: .2 });
        for (const card of document.querySelectorAll('[data-metric]')) {
            const key = card.dataset.metric;
            const countLabel = card.querySelector('[data-metric-count]');
            const value = countLabel.parentElement;
            const numeral = value.querySelector('svg');
            const grid = card.querySelector('[data-metric-grid]');
            const tooltip = grid.querySelector('[role="tooltip"]');
            const svg = grid.querySelector('svg');
            const pagination = card.querySelector('[data-metric-pages]');
            const previous = pagination?.querySelector('[data-metric-prev]');
            const next = pagination?.querySelector('[data-metric-next]');
            const range = pagination?.querySelector('[data-metric-range]');
            const empty = svgElement('path', { d: lattice, fill: colors.sodium });
            const filled = svgElement('path', { fill: colors[card.dataset.color] });
            svg.replaceChildren(empty, filled);

            let count = null;
            let visible = false;
            let current = 0;
            let frame = 0;
            let page = 0;
            const initialText = tooltip.textContent;
            let description = initialText;

            function paint(next) {
                current = next;
                filled.setAttribute('d', rowPath(columns, rows, (x, y) => y * columns + x < next, step, 3.2));
            }

            function render() {
                cancelAnimationFrame(frame);
                if (!visible || count === null) return;
                const goal = Math.min(count - page * capacity, capacity);
                if (!moving || current === goal) {
                    paint(goal);
                    return;
                }
                const start = performance.now();
                const from = current;
                function stepFrame(now) {
                    const progress = Math.min(1, Math.floor((now - start) / 35) / 16);
                    paint(Math.round(from + (goal - from) * progress));
                    if (progress < 1) frame = requestAnimationFrame(stepFrame);
                }
                frame = requestAnimationFrame(stepFrame);
            }

            function setCount(total) {
                count = total;
                const word = String(total).padStart(2, '0');
                countLabel.textContent = word;
                drawBitmap(numeral, word);
                value.classList.add('bitmap-ready');
                description = key === 'suffixes' ? `${total.toLocaleString()} ${units[key]}` : initialText;
                tooltip.textContent = description;
                grid.setAttribute('aria-label', `${units[key]}, ${total}`);
                setPage(0);
            }

            function setPage(index) {
                page = index;
                if (pagination) {
                    pagination.classList.toggle('hidden', count <= capacity);
                    previous.setAttribute('aria-disabled', String(page === 0));
                    next.setAttribute('aria-disabled', String((page + 1) * capacity >= count));
                    range.textContent = `${page * capacity + 1}–${Math.min((page + 1) * capacity, count)} / ${count}`;
                }
                paint(0);
                render();
            }

            previous?.addEventListener('click', () => { if (page > 0) setPage(page - 1); });
            next?.addEventListener('click', () => { if ((page + 1) * capacity < count) setPage(page + 1); });
            grid.addEventListener('pointermove', event => {
                if (event.pointerType !== 'mouse' || count === null) return;
                const bounds = svg.getBoundingClientRect();
                const x = Math.floor((event.clientX - bounds.left) / bounds.width * columns);
                const y = Math.floor((event.clientY - bounds.top) / bounds.height * rows);
                const unit = page * capacity + y * columns + x + 1;
                tooltip.textContent = unit > 0 && unit <= count ? `Cell ${unit} / ${count} · ${description}` : description;
            });
            grid.addEventListener('pointerenter', () => grid.removeAttribute('data-tooltip-dismissed'));
            grid.addEventListener('pointerleave', () => { tooltip.textContent = description; });
            grid.addEventListener('click', () => {
                grid.removeAttribute('data-tooltip-dismissed');
                grid.toggleAttribute('data-tooltip-open');
            });
            grid.addEventListener('blur', () => {
                grid.removeAttribute('data-tooltip-open');
                grid.removeAttribute('data-tooltip-dismissed');
            });
            grid.addEventListener('keydown', event => {
                if (event.key === 'Escape') {
                    grid.removeAttribute('data-tooltip-open');
                    grid.setAttribute('data-tooltip-dismissed', '');
                }
            });
            metrics.set(key, {
                setCount,
                show() { visible = true; render(); },
                unavailable() {
                    description = 'Suffix inventory unavailable.';
                    tooltip.textContent = description;
                    grid.setAttribute('aria-label', 'Catalogued suffixes unavailable');
                }
            });
            if (card.hasAttribute('data-count')) setCount(Number(card.dataset.count));
            observer.observe(card);
            motionListeners.push(render);
        }
        const suffixes = metrics.get('suffixes');
        if (suffixes) {
            document.addEventListener('scanner:suffixes', event => suffixes.setCount(event.detail));
            document.addEventListener('scanner:suffixes-unavailable', () => suffixes.unavailable());
        }
    }

    function setupPosters() {
        const palettes = [
            ['blue', 'sodium'], ['ink', 'lavender'], ['green', 'paper'], ['ink', 'coral'],
            ['pink', 'ink'], ['ink', 'mint'], ['sodium', 'green'], ['coral', 'paper']
        ];
        const textures = {
            plus: (x, y) => {
                const dx = Math.abs(x % 6 - 2.5);
                const dy = Math.abs(y % 6 - 2.5);
                return Math.min(dx, dy) < 1 && Math.max(dx, dy) < 2;
            },
            cross: (x, y) => (x + y) % 6 === 0 || (x - y) % 6 === 0,
            basket: (x, y) => (Math.floor(x / 6) + Math.floor(y / 6)) % 2 ? x % 6 < 2 : y % 6 < 2,
            tartan: (x, y) => (x % 6 < 3 && y % 4 < 2) || (y % 6 < 3 && x % 4 < 2)
        };
        [...document.querySelectorAll('.poster[data-pattern]')].forEach((poster, index) => {
            const svg = poster.querySelector('svg');
            const phaseLabel = poster.querySelector('[data-phase]');
            const base = svgElement('rect', { width: 120, height: 72 });
            const ink = svgElement('path', {});
            const texture = textures[poster.dataset.pattern];
            svg.replaceChildren(base, ink);
            let phase = 0;
            function render() {
                const [background, foreground] = palettes[(index + phase * 3) % palettes.length];
                base.setAttribute('fill', colors[background]);
                ink.setAttribute('fill', colors[foreground]);
                ink.setAttribute('d', rowPath(60, 36, (x, y) => texture(x + phase, y + phase * 2), 2));
                phaseLabel.textContent = `0${phase + 1} / 04`;
            }
            poster.addEventListener('click', () => {
                phase = (phase + 1) % 4;
                render();
            });
            render();
        });
    }

    function setupTrail() {
        const canvas = document.querySelector('.cursor-trail');
        if (!canvas) return;
        const desktop = matchMedia('(min-width: 1024px) and (hover: hover) and (pointer: fine)');
        let context, frame = 0, lastCell = '', trail = [];

        function resize() {
            context = resizeCanvas(canvas, innerWidth, innerHeight);
            clearTrail();
        }

        clearTrail = () => {
            if (!trail.length && !frame && !lastCell) return;
            cancelAnimationFrame(frame);
            frame = 0;
            trail = [];
            lastCell = '';
            context.clearRect(0, 0, innerWidth, innerHeight);
        };

        function draw(now) {
            frame = 0;
            context.clearRect(0, 0, innerWidth, innerHeight);
            trail = trail.filter(pixel => now - pixel.at < 420);
            for (const pixel of trail) {
                const age = now - pixel.at;
                const size = age < 140 ? 16 : age < 280 ? 8 : 4;
                const inset = (16 - size) / 2;
                context.fillStyle = pixel.color;
                context.fillRect(pixel.x + inset, pixel.y + inset, size, size);
            }
            if (trail.length) frame = requestAnimationFrame(draw);
        }

        addEventListener('pointermove', event => {
            if (!moving || !desktop.matches || event.pointerType !== 'mouse') return;
            const surface = event.target.closest('[data-surface]')?.dataset.surface;
            if (!surface || surface === 'ink') {
                clearTrail();
                return;
            }
            const x = Math.floor(event.clientX / 16) * 16;
            const y = Math.floor(event.clientY / 16) * 16;
            const cell = `${x},${y}`;
            if (cell === lastCell) return;
            lastCell = cell;
            trail.push({ x, y, at: performance.now(), color: surface === 'sodium' ? colors.blue : colors.pink });
            if (!frame) frame = requestAnimationFrame(draw);
        }, { passive: true });
        addEventListener('resize', resize, { passive: true });
        desktop.addEventListener('change', clearTrail);
        motionListeners.push(clearTrail);
        resize();
    }

    function setupWipe() {
        const canvas = document.querySelector('.pixel-wipe');
        if (!canvas) return;
        const palette = [colors.blue, colors.sodium, colors.mint, colors.ink];
        let pending = null;

        function jumpTo(target, hash) {
            if (location.hash !== hash) history.pushState(null, '', hash);
            target.scrollIntoView({ block: 'start', behavior: 'instant' });
            target.setAttribute('tabindex', '-1');
            target.focus({ preventScroll: true });
            syncSurface();
        }

        function finish() {
            if (!pending) return;
            if (!pending.jumped) jumpTo(pending.target, pending.hash);
            canvas.hidden = true;
            pending = null;
        }

        function wipe(target, hash) {
            clearTrail();
            canvas.hidden = false;
            const context = resizeCanvas(canvas, innerWidth, innerHeight);
            const tile = 32;
            const columns = Math.ceil(innerWidth / tile);
            const rows = Math.ceil(innerHeight / tile);
            const diagonal = columns + rows - 2;
            const time = performance.now();
            pending = { target, hash, jumped: false };
            const transition = pending;
            function draw(now) {
                if (pending !== transition) return;
                const elapsed = now - time;
                if (elapsed >= 520) {
                    finish();
                    return;
                }
                if (elapsed >= 260 && !transition.jumped) {
                    jumpTo(target, hash);
                    transition.jumped = true;
                }
                const revealing = elapsed >= 260;
                const phase = Math.min(1, Math.floor((elapsed % 260) / 20) / 12);
                const edge = Math.round(phase * (diagonal + 1));
                context.clearRect(0, 0, innerWidth, innerHeight);
                for (let y = 0; y < rows; y++) {
                    for (let x = 0; x < columns; x++) {
                        if (revealing ? x + y < edge : x + y >= edge) continue;
                        context.fillStyle = palette[(x + y * 3 + Math.floor(x / 2)) % palette.length];
                        context.fillRect(x * tile, y * tile, tile, tile);
                    }
                }
                requestAnimationFrame(draw);
            }
            requestAnimationFrame(draw);
        }

        document.addEventListener('click', event => {
            if (event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
            const anchor = event.target.closest('a[href^="#"]');
            const hash = anchor?.hash;
            if (!hash) return;
            const target = document.getElementById(hash.slice(1));
            if (!target || !target.hasAttribute('data-surface')) return;
            event.preventDefault();
            if (pending) finish();
            if (moving && Math.abs(target.getBoundingClientRect().top - header.offsetHeight) > 4 && !anchor.classList.contains('skip-link')) wipe(target, hash);
            else jumpTo(target, hash);
        });
        addEventListener('resize', finish, { passive: true });
        motionListeners.push(() => { if (!moving) finish(); });
    }

    setupHero();
    setupMonitor();
    setupMetrics();
    setupPosters();
    setupTrail();
    setupWipe();
})();
