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
    // Maximum number of nodes placed in one row of a depth level before wrapping.
    var MAX_NODES_PER_ROW = 14;

    var POSITION_COLOURS = {
        Root: '#0f172a',
        Direct: '#0284c7',
        Transitive: '#7c3aed',
        Unreachable: '#d97706',
        Isolated: '#94a3b8'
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

    function label(node) {
        return node.version ? node.name + '@' + node.version : node.name;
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
            buildTable();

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

    // ----- Layout: one horizontal level per depth (preset positions, easy to explain) -----
    // Level = depth (root = 0). Unreachable components go below the deepest level and isolated
    // components below them. Long levels wrap into several rows.

    function computePositions() {
        var levels = {};
        var maxDepth = 0;
        data.nodes.forEach(function (node) {
            if (node.depth !== null && node.depth > maxDepth) {
                maxDepth = node.depth;
            }
        });

        data.nodes.forEach(function (node) {
            var level;
            if (node.depth !== null) {
                level = node.depth;
            } else if (node.position === 'Unreachable') {
                level = maxDepth + 1;
            } else {
                level = maxDepth + 2;
            }
            (levels[level] = levels[level] || []).push(node);
        });

        var positions = {};
        var y = 0;
        Object.keys(levels).map(Number).sort(function (a, b) { return a - b; }).forEach(function (level) {
            var nodes = levels[level].sort(function (a, b) { return label(a).localeCompare(label(b)); });
            for (var start = 0; start < nodes.length; start += MAX_NODES_PER_ROW) {
                var row = nodes.slice(start, start + MAX_NODES_PER_ROW);
                row.forEach(function (node, index) {
                    positions[node.id] = { x: (index - (row.length - 1) / 2) * 150, y: y };
                });
                y += 90;
            }
            y += 40; // extra gap between levels
        });
        return positions;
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
                        'background-color': function (ele) { return POSITION_COLOURS[ele.data('position')] || '#94a3b8'; },
                        'label': 'data(label)',
                        'font-size': 10,
                        'color': '#334155',
                        'text-valign': 'bottom',
                        'text-margin-y': 4,
                        'text-wrap': 'ellipsis',
                        'text-max-width': 130,
                        'width': 22,
                        'height': 22,
                        'border-width': 2,
                        'border-color': '#ffffff'
                    }
                },
                { selector: 'node.root', style: { 'shape': 'round-rectangle', 'width': 34, 'height': 34, 'font-weight': 'bold' } },
                { selector: 'node:selected', style: { 'border-color': '#38bdf8', 'border-width': 4 } },
                {
                    selector: 'edge',
                    style: {
                        'width': 1.5,
                        'line-color': '#cbd5e1',
                        'target-arrow-color': '#cbd5e1',
                        'target-arrow-shape': 'triangle',
                        'arrow-scale': 0.8,
                        'curve-style': 'bezier'
                    }
                },
                { selector: 'edge.cyclic', style: { 'line-color': '#dc2626', 'target-arrow-color': '#dc2626', 'width': 2, 'line-style': 'dashed' } },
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

    function applyFilters() {
        if (!data) {
            return;
        }

        var visibleCount = 0;
        data.nodes.forEach(function (node) {
            var visible = isVisible(node);
            if (rowsById[node.id]) {
                rowsById[node.id].classList.toggle('d-none', !visible);
            }
            if (visible && !node.isRoot) {
                visibleCount++;
            }
            if (cy) {
                cy.getElementById('n' + node.id).toggleClass('filtered', !visible);
            }
        });

        tableCount.textContent = 'Prikazano ' + visibleCount + ' od ' + (data.nodes.length - (data.hasRoot ? 1 : 0)) + ' komponenti';

        if (selectedId !== null && !isVisible(nodesById[selectedId])) {
            clearSelection();
        }
    }

    positionChecks.forEach(function (check) { check.addEventListener('change', applyFilters); });
    ecosystemSelect.addEventListener('change', applyFilters);
    maxDepthSelect.addEventListener('change', applyFilters);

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

    function buildTable() {
        var fragment = document.createDocumentFragment();
        data.nodes.forEach(function (node) {
            var row = document.createElement('tr');
            row.className = 'component-row';
            row.tabIndex = 0;

            var nameCell = cell(node.name, 'text-break');
            if (node.isRoot) {
                var badge = document.createElement('span');
                badge.className = 'badge text-bg-dark ms-1';
                badge.textContent = 'koren';
                nameCell.appendChild(badge);
            }
            row.appendChild(nameCell);
            row.appendChild(cell(node.version || '—'));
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
            fragment.appendChild(row);
        });
        tableBody.appendChild(fragment);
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
