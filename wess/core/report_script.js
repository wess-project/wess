(function () {
    'use strict';
    const table = document.querySelector('table');
    if (!table || !table.tHead || !table.tBodies.length) {
        return;
    }
    const head = table.tHead.rows[0];
    const body = table.tBodies[0];
    const search = document.getElementById('wess-search');
    const status = document.getElementById('wess-status');
    const nomatch = document.getElementById('wess-nomatch');
    const rows = Array.prototype.slice.call(body.rows);
    let sortCol = -1;
    let sortDir = 1;

    function value(row, col) {
        const cell = row.cells[col];
        if (!cell) {
            return '';
        }
        const key = cell.getAttribute('data-sort');
        return (key === null ? cell.textContent : key).trim();
    }

    function compare(a, b) {
        const na = Number(a);
        const nb = Number(b);
        if (a !== '' && b !== '' && !isNaN(na) && !isNaN(nb)) {
            return na - nb;
        }
        return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
    }

    // Zebra striping follows the visible rows in their current DOM order, so
    // filtering does not skip stripes and sorting keeps them aligned.
    function stripe() {
        let shown = 0;
        Array.prototype.forEach.call(body.rows, function (row) {
            if (row.hidden) {
                return;
            }
            row.classList.toggle('alt', shown % 2 === 1);
            shown += 1;
        });
    }

    function report(shown) {
        const phrase = 'Showing ' + shown + ' of ' + rows.length + ' finding(s)';
        if (status) {
            status.textContent = shown === rows.length ? phrase + '.' : phrase + ' matching the filter.';
        }
        if (nomatch) {
            nomatch.hidden = shown !== 0;
        }
    }

    function filter() {
        const terms = (search.value || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
        let shown = 0;
        rows.forEach(function (row) {
            const text = row.textContent.toLowerCase();
            row.hidden = !terms.every(function (term) {
                return text.indexOf(term) !== -1;
            });
            if (!row.hidden) {
                shown += 1;
            }
        });
        stripe();
        report(shown);
    }

    function markHeaders() {
        Array.prototype.forEach.call(head.cells, function (th, i) {
            th.classList.remove('sort-asc');
            th.classList.remove('sort-desc');
            if (i === sortCol) {
                th.classList.add(sortDir === 1 ? 'sort-asc' : 'sort-desc');
            }
            th.setAttribute('aria-sort', i === sortCol ? (sortDir === 1 ? 'ascending' : 'descending') : 'none');
        });
    }

    function sortBy(col) {
        if (sortCol === col) {
            sortDir = -sortDir;
        } else {
            sortCol = col;
            sortDir = 1;
        }
        // Ties fall back to the order the rows are in now, and the whole
        // comparison (tie-break included) flips with the direction, so a second
        // click mirrors the first and the shipped (severity, confidence)
        // ranking survives sorts on the other columns.
        const current = Array.prototype.slice.call(body.rows);
        rows.slice()
            .sort(function (x, y) {
                let d = compare(value(x, col), value(y, col));
                if (d === 0) {
                    d = current.indexOf(x) - current.indexOf(y);
                }
                return d * sortDir;
            })
            .forEach(function (row) {
                body.appendChild(row);
            });
        markHeaders();
        stripe();
    }

    Array.prototype.forEach.call(head.cells, function (th, i) {
        th.tabIndex = 0;
        th.setAttribute('aria-sort', 'none');
        th.addEventListener('click', function () {
            sortBy(i);
        });
        th.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') {
                ev.preventDefault();
                sortBy(i);
            }
        });
    });
    if (search) {
        search.addEventListener('input', filter);
    }
    if (status) {
        report(rows.length);
    }
})();
