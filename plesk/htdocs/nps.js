(() => {
    'use strict';
    const root = document.getElementById('nps');
    if (!root || root.dataset.enhanced) return;
    root.dataset.enhanced = '1';
    const all = (node, query) => Array.from(node.querySelectorAll(query));
    const panels = all(root, '[data-panel]');
    const links = all(root, 'nav a');
    function show(id) {
        panels.forEach(panel => panel.hidden = panel.id !== id);
        links.forEach(link => {
            if (link.hash === '#' + id) link.setAttribute('aria-current', 'page');
            else link.removeAttribute('aria-current');
        });
    }
    all(root, 'a[href^="#nps-"]').forEach(link => link.addEventListener('click', event => {
        event.preventDefault();
        show(link.hash.slice(1));
    }));
    show('nps-cases');

    for (const filters of all(root, '[data-filter]')) {
        const panel = filters.closest('[data-panel]');
        const controls = all(filters, '[data-field]');
        const rows = all(panel, '[data-row]');
        const count = panel.querySelector('[data-count]');
        const empty = panel.querySelector('[data-empty]');
        if (!rows.length) continue;
        function filter() {
            let hits = 0;
            for (const row of rows) {
                row.hidden = controls.some(control => {
                    const key = control.dataset.field;
                    const value = control.value.trim().toLowerCase();
                    const item = row.dataset[key].toLowerCase();
                    return value && (key === 'search' ? !item.includes(value) : item !== value);
                });
                if (!row.hidden) hits++;
            }
            count.textContent = String(hits);
            empty.hidden = hits > 0;
        }
        filters.hidden = false;
        filters.addEventListener('input', filter);
        filter();
    }

    for (const btn of all(root, '[data-report]')) {
        btn.hidden = false;
        btn.addEventListener('click', () => {
            const file = new Blob([btn.dataset.report], {type:'application/json'});
            const a = document.createElement('a');
            a.href = URL.createObjectURL(file);
            a.download = 'nps-report.json';
            a.click();
            setTimeout(() => URL.revokeObjectURL(a.href), 5000);
        });
    }

    // Stop presenting an old snapshot as current even when the tab stays open.
    const ttl = Number(root.dataset.ttl);
    if (!ttl) return;
    const start = Date.now();
    const updateAge = () => {
        const elapsed = Math.floor(Math.max(performance.now(), Date.now() - start) / 1000);
        if (elapsed < ttl) {
            root.querySelector('#nps-age').textContent = String(61 - ttl + elapsed);
            return;
        }
        all(root, '[data-current], [data-filter]').forEach(node => node.hidden = true);
        root.querySelector('#nps-expired').hidden = false;
        clearInterval(interval);
        document.removeEventListener('visibilitychange', updateAge);
    };
    const interval = setInterval(updateAge, 1000);
    document.addEventListener('visibilitychange', updateAge);
    updateAge();
})();
