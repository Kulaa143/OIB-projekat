// Components page: interactive dependency graph (Cytoscape.js), filters, details panel and table.
// Security: all text from the SBOM is inserted with textContent (never innerHTML), and
// Cytoscape draws labels on a canvas, so package names cannot inject HTML or scripts.
(function () {
    'use strict';

    var page = document.getElementById('componentsPage');
    if (!page) {
        return;
    }

    // Graphs larger than this are not drawn automatically (the table still works).
    var MAX_AUTO_RENDER_NODES = 1500;
    // Phase 3: the table shows at most this many rows at a time ("Prikaži još" adds more).
    // Measured: 10,000 rows = ~90,000 DOM elements and ~1.1 s per layout; 200 rows render instantly.
    var TABLE_PAGE_SIZE = 200;
    var tableLimit = TABLE_PAGE_SIZE;
    // Maximum number of nodes placed in one row of a depth level before wrapping.
    var MAX_NODES_PER_ROW = 14;

    // Colours come from the design tokens in site.css; token(), label() and the layout are shared
    // with the "Graf zavisnosti" page (wwwroot/js/graph-common.js, Phase 5).
    var token = window.DsaGraph.token;
    var label = window.DsaGraph.label;

    var POSITION_COLOURS = {
        Root: token('--pos-root', '#0f172a'),
        Direct: token('--pos-direct', '#0284c7'),
        Transitive: token('--pos-transitive', '#7c3aed'),
        Unreachable: token('--pos-unreachable', '#d97706'),
        Isolated: token('--pos-isolated', '#64748b')
    };
    var GRAPH_COLOURS = {
        label: token('--graph-label', '#334155'),
        edge: token('--graph-edge', '#7c8aa0'),
        cyclic: token('--graph-edge-cyclic', '#dc2626'),
        selected: token('--graph-selected', '#0d6efd'),
        nodeBorder: token('--app-surface', '#ffffff')
    };

    // Serbian labels for the position values sent by the server (the values themselves stay in English).
    var POSITION_LABELS = {
        Root: 'Korenska',
        Direct: 'Direktna',
        Transitive: 'Tranzitivna',
        Unreachable: 'Nedostupna',
        Isolated: 'Izolovana'
    };

    var UNKNOWN_ECOSYSTEM = 'Nepoznat';

    var statusEl = document.getElementById('graphStatus');
    var graphEl = document.getElementById('dependencyGraph');
    var tableBody = document.getElementById('componentTableBody');
    var tableCount = document.getElementById('tableCount');
    var ecosystemSelect = document.getElementById('filterEcosystem');
    var maxDepthSelect = document.getElementById('filterMaxDepth');
    var positionChecks = ['filterDirect', 'filterTransitive', 'filterUnreachable', 'filterIsolated']
        .map(function (id) { return document.getElementById(id); });

    var data = null;
    var cy = null;
    var nodesById = {};
    var rowsById = {};
    var parentsById = {};
    var childrenById = {};
    var selectedId = null;

    // Changing the selected import reloads the page with ?runId=...
    var runSelect = document.getElementById('runId');
    if (runSelect) {
        runSelect.addEventListener('change', function () {
            document.getElementById('runSelectorForm').submit();
        });
    }

    function setStatus(text, isError) {
        statusEl.textContent = '';
        statusEl.classList.toggle('text-danger', !!isError);
        statusEl.classList.remove('d-none');
        statusEl.appendChild(document.createTextNode(text));
    }

    function hideStatus() {
        statusEl.classList.add('d-none');
    }

    // ----- Loading -----

    setStatus('Učitavanje grafa zavisnosti...');
    var spinner = document.createElement('div');
    spinner.className = 'spinner-border spinner-border-sm me-2';
    spinner.setAttribute('aria-hidden', 'true');
    statusEl.insertBefore(spinner, statusEl.firstChild);

    fetch(page.getAttribute('data-graph-url'), { headers: { 'Accept': 'application/json' } })
        .then(function (response) {
            if (!response.ok) {
                throw new Error('HTTP ' + response.status);
            }
            return response.json();
        })
        .then(function (json) {
            data = json;
            indexData();
            fillEcosystemFilter();

            if (data.nodes.length > MAX_AUTO_RENDER_NODES) {
                showLargeGraphNotice();
            } else {
                renderGraph();
            }

            applyFilters();
        })
        .catch(function () {
            setStatus('Graf zavisnosti nije moguće učitati. Osvežite stranicu.', true);
        });

    function indexData() {
        data.nodes.forEach(function (node) {
            nodesById[node.id] = node;
            parentsById[node.id] = [];
            childrenById[node.id] = [];
        });
        data.edges.forEach(function (edge) {
            childrenById[edge.source].push(edge.target);
            parentsById[edge.target].push(edge.source);
        });
    }

    function showLargeGraphNotice() {
        setStatus('Ovaj graf ima ' + data.nodes.length + ' komponenti. Crtanje može biti sporo. ');
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-outline-secondary btn-sm';
        button.textContent = 'Ipak nacrtaj graf';
        button.addEventListener('click', function () {
            renderGraph();
            applyFilters();
        });
        statusEl.appendChild(button);
    }

    // ----- Layout: shared rule from graph-common.js (one level per depth) -----

    function computePositions() {
        return window.DsaGraph.computePositions(data.nodes, MAX_NODES_PER_ROW);
    }

    function renderGraph() {
        if (typeof cytoscape !== 'function') {
            setStatus('Biblioteku za crtanje grafa nije moguće učitati.', true);
            return;
        }

        var positions = computePositions();
        var elements = [];

        data.nodes.forEach(function (node) {
            elements.push({
                group: 'nodes',
                data: { id: 'n' + node.id, componentId: node.id, label: label(node), position: node.position },
                position: positions[node.id],
                classes: node.isRoot ? 'root' : ''
            });
        });

        data.edges.forEach(function (edge, index) {
            elements.push({
                group: 'edges',
                data: { id: 'e' + index, source: 'n' + edge.source, target: 'n' + edge.target },
                classes: edge.inCycle ? 'cyclic' : ''
            });
        });

        cy = cytoscape({
            container: graphEl,
            elements: elements,
            layout: { name: 'preset', fit: true, padding: 30 },
            minZoom: 0.1,
            maxZoom: 3,
            boxSelectionEnabled: false,
            style: [
                {
                    selector: 'node',
                    style: {
                        'background-color': function (ele) { return POSITION_COLOURS[ele.data('position')] || POSITION_COLOURS.Isolated; },
                        'label': 'data(label)',
                        'font-size': 11,
                        'min-zoomed-font-size': 7, // unreadable labels are hidden when zoomed far out
                        'color': GRAPH_COLOURS.label,
                        'text-valign': 'bottom',
                        'text-margin-y': 5,
                        'text-wrap': 'ellipsis',
                        'text-max-width': 130,
                        'text-background-color': token('--app-graph-bg', '#fbfcfd'),
                        'text-background-opacity': 0.85,
                        'text-background-padding': 2,
                        'text-background-shape': 'round-rectangle',
                        'width': 22,
                        'height': 22,
                        'border-width': 2,
                        'border-color': GRAPH_COLOURS.nodeBorder
                    }
                },
                { selector: 'node.root', style: { 'shape': 'round-rectangle', 'width': 38, 'height': 38, 'font-weight': 'bold' } },
                {
                    selector: 'node:selected',
                    style: {
                        'border-color': GRAPH_COLOURS.selected,
                        'border-width': 4,
                        'underlay-color': GRAPH_COLOURS.selected,
                        'underlay-opacity': 0.18,
                        'underlay-padding': 7,
                        'underlay-shape': 'ellipse',
                        'z-index': 20
                    }
                },
                {
                    selector: 'edge',
                    style: {
                        'width': 1.25,
                        'line-opacity': 0.75,
                        'line-color': GRAPH_COLOURS.edge,
                        'target-arrow-color': GRAPH_COLOURS.edge,
                        'target-arrow-shape': 'triangle',
                        'arrow-scale': 0.8,
                        'curve-style': 'bezier'
                    }
                },
                { selector: 'edge.cyclic', style: { 'line-color': GRAPH_COLOURS.cyclic, 'target-arrow-color': GRAPH_COLOURS.cyclic, 'width': 2, 'line-style': 'dashed' } },
                { selector: '.faded', style: { 'opacity': 0.15 } },
                { selector: '.filtered', style: { 'display': 'none' } }
            ]
        });

        cy.on('tap', 'node', function (event) {
            selectComponent(event.target.data('componentId'), false);
        });
        cy.on('tap', function (event) {
            if (event.target === cy) {
                clearSelection();
            }
        });

        hideStatus();
    }

    // ----- Filters (applied to both the graph and the table) -----

    function fillEcosystemFilter() {
        var ecosystems = {};
        var hasUnknown = false;
        data.nodes.forEach(function (node) {
            if (node.isRoot) {
                return;
            }
            if (node.ecosystem) {
                ecosystems[node.ecosystem] = true;
            } else {
                hasUnknown = true;
            }
        });
        Object.keys(ecosystems).sort().forEach(function (name) {
            var option = document.createElement('option');
            option.value = name;
            option.textContent = name;
            ecosystemSelect.appendChild(option);
        });
        if (hasUnknown) {
            var unknown = document.createElement('option');
            unknown.value = '__unknown__';
            unknown.textContent = UNKNOWN_ECOSYSTEM;
            ecosystemSelect.appendChild(unknown);
        }
    }

    function isVisible(node) {
        if (node.isRoot) {
            return true;
        }

        var allowedPositions = positionChecks.filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
        if (allowedPositions.indexOf(node.position) < 0) {
            return false;
        }

        var ecosystem = ecosystemSelect.value;
        if (ecosystem === '__unknown__' && node.ecosystem) {
            return false;
        }
        if (ecosystem && ecosystem !== '__unknown__' && node.ecosystem !== ecosystem) {
            return false;
        }

        var maxDepth = maxDepthSelect.value;
        if (maxDepth && node.depth !== null && node.depth > Number(maxDepth)) {
            return false;
        }

        return true;
    }

    // resetLimit: true when a filter changed (start again from the first rows),
    // false when the user only asked for more rows.
    function applyFilters(resetLimit) {
        if (!data) {
            return;
        }
        if (resetLimit !== false) {
            tableLimit = TABLE_PAGE_SIZE;
        }

        var visibleCount = 0;
        var shownCount = 0;
        var fragment = document.createDocumentFragment();
        data.nodes.forEach(function (node) {
            var visible = isVisible(node);
            if (visible && !node.isRoot) {
                visibleCount++;
            }
            // Only the first tableLimit matching rows are put into the table (the root is always first).
            if (visible && (node.isRoot || shownCount < tableLimit)) {
                fragment.appendChild(getRow(node));
                if (!node.isRoot) {
                    shownCount++;
                }
            }
            if (cy) {
                cy.getElementById('n' + node.id).toggleClass('filtered', !visible);
            }
        });
        tableBody.replaceChildren(fragment);

        var total = data.nodes.length - (data.hasRoot ? 1 : 0);
        tableCount.textContent = shownCount < visibleCount
            ? 'Prikazano prvih ' + shownCount + ' od ' + visibleCount + ' komponenti koje odgovaraju filterima (ukupno ' + total + ')'
            : 'Prikazano ' + visibleCount + ' od ' + total + ' komponenti';
        showMoreButton.classList.toggle('d-none', shownCount >= visibleCount);
        showMoreButton.textContent = 'Prikaži još ' + Math.min(TABLE_PAGE_SIZE, visibleCount - shownCount);

        if (selectedId !== null && !isVisible(nodesById[selectedId])) {
            clearSelection();
        }
    }

    positionChecks.forEach(function (check) { check.addEventListener('change', applyFilters); });
    ecosystemSelect.addEventListener('change', applyFilters);
    maxDepthSelect.addEventListener('change', applyFilters);

    var showMoreButton = document.getElementById('showMoreRows');
    showMoreButton.addEventListener('click', function () {
        tableLimit += TABLE_PAGE_SIZE;
        applyFilters(false);
    });

    document.getElementById('resetFilters').addEventListener('click', function () {
        positionChecks.forEach(function (check) { check.checked = true; });
        ecosystemSelect.value = '';
        maxDepthSelect.value = '';
        applyFilters();
    });

    document.getElementById('fitGraph').addEventListener('click', function () {
        if (cy) {
            cy.fit(cy.elements(':visible'), 30);
        }
    });

    // ----- Table -----

    function cell(text, className) {
        var td = document.createElement('td');
        td.textContent = text;
        if (className) {
            td.className = className;
        }
        return td;
    }

    // Rows are created only when they are first shown, and then reused (cached in rowsById).
    function getRow(node) {
        if (rowsById[node.id]) {
            return rowsById[node.id];
        }

        var row = document.createElement('tr');
        row.className = 'component-row';
        row.tabIndex = 0;

        var nameCell = cell(node.name, 'text-break');
        if (node.isRoot) {
            var badge = document.createElement('span');
            badge.className = 'badge tone-dark ms-1';
            badge.textContent = 'koren';
            nameCell.appendChild(badge);
        }
        row.appendChild(nameCell);
        row.appendChild(cell(node.version || '—', 'value-break'));
        row.appendChild(cell(node.ecosystem || UNKNOWN_ECOSYSTEM, node.ecosystem ? '' : 'text-muted'));

        var positionCell = document.createElement('td');
        var dot = document.createElement('span');
        dot.className = 'legend-dot pos-' + node.position.toLowerCase();
        positionCell.appendChild(dot);
        positionCell.appendChild(document.createTextNode(POSITION_LABELS[node.position] || node.position));
        row.appendChild(positionCell);

        row.appendChild(cell(node.depth === null ? '—' : String(node.depth), 'text-end'));
        row.appendChild(cell(String(node.parentCount), 'text-end'));
        row.appendChild(cell(String(node.childCount), 'text-end'));

        row.addEventListener('click', function () { selectComponent(node.id, true); });
        row.addEventListener('keydown', function (event) {
            if (event.key === 'Enter') {
                selectComponent(node.id, true);
            }
        });

        rowsById[node.id] = row;
        return row;
    }

    // ----- Selection and details panel -----

    var POSITION_TEXT = {
        Root: 'Korenska komponenta (sama aplikacija)',
        Direct: 'Direktna zavisnost (deklariše je korenska komponenta)',
        Transitive: 'Tranzitivna zavisnost (deklariše je druga zavisnost)',
        Unreachable: 'Nedostupna (ima veze, ali nema deklarisane putanje od korenske komponente)',
        Isolated: 'Izolovana (nema deklarisanih veza)'
    };

    function setField(name, text) {
        var el = document.querySelector('#detailsList [data-field="' + name + '"]');
        el.textContent = text;
    }

    function names(ids) {
        if (ids.length === 0) {
            return '—';
        }
        return ids.map(function (id) { return label(nodesById[id]); }).join(', ');
    }

    function selectComponent(id, fromTable) {
        var node = nodesById[id];
        if (!node) {
            return;
        }
        selectedId = id;

        document.getElementById('detailsEmpty').classList.add('d-none');
        document.getElementById('detailsList').classList.remove('d-none');

        setField('name', node.name);
        setField('version', node.version || '—');
        setField('type', node.type || '—');
        setField('ecosystem', node.ecosystem || UNKNOWN_ECOSYSTEM);
        setField('purl', node.purl || '—');
        setField('bomRef', node.bomRef);
        setField('position', POSITION_TEXT[node.position] || node.position);
        setField('depth', node.depth === null ? 'Nepoznata (nema deklarisane putanje od korenske komponente)' : String(node.depth));
        setField('parents', names(parentsById[id]));
        setField('children', names(childrenById[id]));
        setField('path', node.shortestPath.length > 0 ? node.shortestPath.join(' → ') : 'Nema');
        setField('cycle', node.inCycle ? 'Da' : 'Ne');

        Object.keys(rowsById).forEach(function (key) {
            rowsById[key].classList.toggle('table-active', Number(key) === id);
        });

        if (cy) {
            var element = cy.getElementById('n' + id);
            cy.elements().unselect().removeClass('faded');
            element.select();
            var neighbourhood = element.closedNeighborhood();
            cy.elements().not(neighbourhood).addClass('faded');
            if (fromTable && element.visible()) {
                cy.animate({ center: { eles: element }, duration: 250 });
            }
        }
    }

    function clearSelection() {
        selectedId = null;
        document.getElementById('detailsEmpty').classList.remove('d-none');
        document.getElementById('detailsList').classList.add('d-none');
        Object.keys(rowsById).forEach(function (key) { rowsById[key].classList.remove('table-active'); });
        if (cy) {
            cy.elements().unselect().removeClass('faded');
        }
    }
})();
