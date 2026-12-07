// "Graf zavisnosti" page (Phase 5): dependency graph coloured by vulnerability risk, with legend,
// filters, search and a details panel. Uses Cytoscape.js and the shared helpers from graph-common.js.
// Security: all text from the SBOM and from OSV is inserted with textContent (never innerHTML);
// Cytoscape draws labels on a canvas, so package names cannot inject HTML or scripts.
(function () {
    'use strict';

    var page = document.getElementById('graphPage');
    if (!page) {
        return;
    }

    // Only the nodes that pass the filters are given to Cytoscape. Above this many nodes the graph
    // is not drawn automatically (drawing thousands of nodes blocks the browser for seconds).
    var MAX_AUTO_RENDER_NODES = 1500;
    var MAX_NODES_PER_ROW = 14;
    var MAX_SEARCH_RESULTS = 20;
    var MAX_NEIGHBOUR_NAMES = 30;

    var token = window.DsaGraph.token;
    var label = window.DsaGraph.label;

    // Node fill colour by vulnerability state (tokens in site.css, contrast checked by tests).
    var STATE_COLOURS = {
        critical: token('--risk-critical', '#991b1b'),
        high: token('--risk-high', '#c2410c'),
        medium: token('--risk-medium', '#b45309'),
        low: token('--risk-low', '#4d7c0f'),
        noScore: token('--risk-noscore', '#3f3f46'),
        rejectedOnly: token('--app-surface', '#ffffff'),
        noKnown: token('--app-surface', '#ffffff'), // drawn as an outline in --vuln-none (see style below)
        unknown: token('--vuln-unknown', '#64748b'),
        root: token('--pos-root', '#16202b')
    };
    var COLOURS = {
        label: token('--graph-label', '#334155'),
        labelBackground: token('--app-graph-bg', '#fbfcfd'),
        edge: token('--graph-edge', '#7c8aa0'),
        cyclic: token('--graph-edge-cyclic', '#dc2626'),
        selected: token('--graph-selected', '#0b7d74'),
        noKnownBorder: token('--vuln-none', '#15803d'),
        rejectedBorder: token('--vuln-rejected', '#475569'),
        unknownDepthBorder: token('--pos-isolated', '#64748b'),
        nodeBorder: token('--app-surface', '#ffffff')
    };
    var VULNERABLE_STATES = ['critical', 'high', 'medium', 'low', 'noScore'];

    var POSITION_TEXT = {
        Root: 'Korenska komponenta (sama aplikacija)',
        Direct: 'Direktna zavisnost (deklariše je korenska komponenta)',
        Transitive: 'Tranzitivna zavisnost (deklariše je druga zavisnost)',
        Unreachable: 'Nedostupna: ima veze, ali nema deklarisane putanje od korenske komponente',
        Isolated: 'Izolovana: nema nijednu deklarisanu vezu'
    };

    var statusEl = document.getElementById('graphStatus');
    var graphEl = document.getElementById('dependencyGraph');
    var drawnCountEl = document.getElementById('drawnCount');
    var searchInput = document.getElementById('graphSearch');
    var searchResults = document.getElementById('graphSearchResults');
    var positionSelect = document.getElementById('filterPosition');
    var focusCheck = document.getElementById('filterFocus');
    var stateChecks = Array.prototype.slice.call(document.querySelectorAll('#stateFilters input'));
    var runId = page.getAttribute('data-run-id');
    var vulnerabilityUrl = page.getAttribute('data-vulnerability-url');

    var graph = null;
    var cy = null;
    var positions = {};
    var nodesById = {};
    var summaryById = {};
    var parentsById = {};
    var childrenById = {};
    var selectedId = null;
    var forceRender = false;

    var runSelect = document.getElementById('runId');
    runSelect.addEventListener('change', function () {
        document.getElementById('runSelectorForm').submit();
    });

    function setStatus(text, isError) {
        statusEl.textContent = '';
        statusEl.classList.toggle('text-danger', !!isError);
        statusEl.classList.remove('d-none');
        statusEl.appendChild(document.createTextNode(text));
    }

    function hideStatus() {
        statusEl.classList.add('d-none');
    }

    function stateOf(id) {
        var summary = summaryById[id];
        return summary ? summary.state : 'unknown';
    }

    // ----- Loading -----

    fetch(page.getAttribute('data-data-url'), { headers: { 'Accept': 'application/json' } })
        .then(function (response) {
            if (!response.ok) {
                throw new Error('HTTP ' + response.status);
            }
            return response.json();
        })
        .then(function (json) {
            graph = json.graph;
            json.components.forEach(function (summary) { summaryById[summary.componentId] = summary; });
            graph.nodes.forEach(function (node) {
                nodesById[node.id] = node;
                parentsById[node.id] = [];
                childrenById[node.id] = [];
            });
            graph.edges.forEach(function (edge) {
                childrenById[edge.source].push(edge.target);
                parentsById[edge.target].push(edge.source);
            });
            positions = window.DsaGraph.computePositions(graph.nodes, MAX_NODES_PER_ROW);

            // Large graphs start focused on vulnerable components (the user can switch it off).
            if (graph.nodes.length > MAX_AUTO_RENDER_NODES) {
                focusCheck.checked = true;
            }
            redraw();
        })
        .catch(function () {
            setStatus('Graf zavisnosti nije moguće učitati. Osvežite stranicu.', true);
        });

    // ----- Filters -----

    // One shortest declared path from the root: walk up through any parent that is one level higher.
    function pathToRoot(id, into) {
        var current = nodesById[id];
        var guard = 0;
        while (current && current.depth !== null && current.depth > 0 && guard++ < 1000) {
            into[current.id] = true;
            var depth = current.depth;
            var parentId = parentsById[current.id].filter(function (p) { return nodesById[p].depth === depth - 1; })[0];
            current = parentId === undefined ? null : nodesById[parentId];
        }
    }

    // Redesign ("path trace", visual only): the ids on the shortest declared path from the root to
    // the selected component, root first. It walks up the same way as pathToRoot (a parent one level
    // higher); when several parents qualify it prefers the one named in the server's shortestPath, so
    // the highlighted path and the path printed in the details panel are the same.
    function tracePath(id) {
        var node = nodesById[id];
        if (!node || node.depth === null) {
            return node && node.isRoot ? [node.id] : [];
        }
        var wanted = node.shortestPath || [];
        var result = [];
        var current = node;
        var guard = 0;
        while (current && guard++ < 1000) {
            result.unshift(current.id);
            if (current.depth === 0) {
                break;
            }
            var depth = current.depth;
            var candidates = parentsById[current.id].filter(function (p) { return nodesById[p].depth === depth - 1; });
            var preferred = candidates.filter(function (p) { return label(nodesById[p]) === wanted[depth - 1]; })[0];
            var parentId = preferred !== undefined ? preferred : candidates[0];
            current = parentId === undefined ? null : nodesById[parentId];
        }
        return result;
    }

    function visibleIds() {
        var states = stateChecks.filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
        var position = positionSelect.value;
        var focusSet = null;

        if (focusCheck.checked) {
            focusSet = {};
            graph.nodes.forEach(function (node) {
                if (VULNERABLE_STATES.indexOf(stateOf(node.id)) >= 0) {
                    focusSet[node.id] = true;
                    pathToRoot(node.id, focusSet);
                }
            });
        }

        var result = {};
        graph.nodes.forEach(function (node) {
            if (node.isRoot) {
                result[node.id] = true;
                return;
            }
            if (focusSet && !focusSet[node.id]) {
                return;
            }
            // Path nodes added by the focus filter stay visible even when their own state is unchecked,
            // otherwise the path from the root would be broken.
            var onFocusPath = focusSet && VULNERABLE_STATES.indexOf(stateOf(node.id)) < 0;
            if (!onFocusPath && states.indexOf(stateOf(node.id)) < 0) {
                return;
            }
            if (position === 'Direct' && node.position !== 'Direct') {
                return;
            }
            if (position === 'Transitive' && node.position !== 'Transitive') {
                return;
            }
            if (position === 'UnknownDepth' && node.depth !== null) {
                return;
            }
            result[node.id] = true;
        });
        return result;
    }

    function redraw() {
        if (!graph) {
            return;
        }
        var visible = visibleIds();
        var ids = Object.keys(visible).map(Number);
        var total = graph.nodes.length;

        if (ids.length > MAX_AUTO_RENDER_NODES && !forceRender) {
            if (cy) {
                cy.elements().remove();
            }
            setStatus('Filterima odgovara ' + ids.length + ' komponenti; crtanje toliko čvorova može da uspori browser. ' +
                'Suzite filtere (npr. „Samo ranjive komponente…“) ili ');
            var button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-outline-secondary btn-sm';
            button.textContent = 'ipak nacrtajte graf';
            button.addEventListener('click', function () {
                forceRender = true;
                redraw();
            });
            statusEl.appendChild(button);
            drawnCountEl.textContent = 'Nacrtano: 0 od ' + total;
            if (selectedId !== null) {
                document.getElementById('detailsHidden').classList.remove('d-none');
            }
            return;
        }

        if (typeof cytoscape !== 'function') {
            setStatus('Biblioteku za crtanje grafa nije moguće učitati.', true);
            return;
        }

        var elements = [];
        ids.forEach(function (id) {
            var node = nodesById[id];
            var state = node.isRoot ? 'root' : stateOf(id);
            var hasFindings = summaryById[id] && summaryById[id].findings.length > 0;
            var depthClass = node.isRoot ? '' : (node.depth === null ? 'depth-unknown' : (node.depth === 1 ? 'depth-direct' : 'depth-transitive'));
            elements.push({
                group: 'nodes',
                data: { id: 'n' + id, componentId: id, label: label(node), state: state },
                position: positions[id],
                classes: [node.isRoot ? 'root' : '', hasFindings ? 'vulnerable' : '', 'state-' + state, depthClass].join(' ')
            });
        });
        graph.edges.forEach(function (edge, index) {
            if (visible[edge.source] && visible[edge.target]) {
                elements.push({
                    group: 'edges',
                    data: { id: 'e' + index, source: 'n' + edge.source, target: 'n' + edge.target },
                    classes: [edge.inCycle ? 'cyclic' : '', nodesById[edge.source].isRoot ? 'from-root' : ''].join(' ')
                });
            }
        });

        if (!cy) {
            createCytoscape(elements);
        } else {
            cy.batch(function () {
                cy.elements().remove();
                cy.add(elements);
            });
            cy.fit(cy.elements(), 30);
        }

        drawnCountEl.textContent = 'Nacrtano: ' + ids.length + ' od ' + total;
        hideStatus();
        if (focusCheck.checked && ids.length <= 1 && total > 1) {
            setStatus('Nijedna komponenta nema nalaz koji nije ručno odbačen (ili OSV provera još nije pokrenuta). ' +
                'Isključite „Samo ranjive komponente…“ da biste videli ceo graf.');
        }
        if (selectedId !== null) {
            document.getElementById('detailsHidden').classList.toggle('d-none', highlight(selectedId, false));
        }
    }

    function createCytoscape(elements) {
        cy = cytoscape({
            container: graphEl,
            elements: elements,
            layout: { name: 'preset', fit: true, padding: 30 },
            minZoom: 0.05,
            maxZoom: 3,
            boxSelectionEnabled: false,
            style: [
                {
                    selector: 'node',
                    style: {
                        'background-color': function (ele) { return STATE_COLOURS[ele.data('state')] || STATE_COLOURS.unknown; },
                        'label': 'data(label)',
                        'font-size': 11,
                        'min-zoomed-font-size': 7, // unreadable labels are hidden when zoomed far out
                        'color': COLOURS.label,
                        'text-valign': 'bottom',
                        'text-margin-y': 5,
                        'text-wrap': 'ellipsis',
                        'text-max-width': 130,
                        'text-background-color': COLOURS.labelBackground,
                        'text-background-opacity': 0.85,
                        'text-background-padding': 2,
                        'text-background-shape': 'round-rectangle',
                        'width': 20,
                        'height': 20,
                        'border-width': 2,
                        'border-color': COLOURS.nodeBorder
                    }
                },
                { selector: 'node.vulnerable', style: { 'width': 30, 'height': 30, 'font-weight': 600 } },
                // Shape as well as colour, so the state is not told by colour alone.
                { selector: 'node.depth-unknown', style: { 'border-color': COLOURS.unknownDepthBorder, 'border-style': 'dotted', 'border-width': 2 } },
                { selector: 'node.state-noKnown', style: { 'border-color': COLOURS.noKnownBorder, 'border-width': 3, 'border-style': 'solid' } },
                { selector: 'node.state-unknown', style: { 'shape': 'diamond' } },
                { selector: 'node.state-rejectedOnly', style: { 'border-color': COLOURS.rejectedBorder, 'border-style': 'dashed', 'border-width': 2 } },
                { selector: 'node.root', style: { 'shape': 'round-rectangle', 'width': 38, 'height': 38, 'font-weight': 'bold', 'border-color': COLOURS.nodeBorder, 'border-style': 'solid' } },
                {
                    selector: 'edge',
                    style: {
                        'width': 1.25,
                        'line-color': COLOURS.edge,
                        'line-opacity': 0.75,
                        'target-arrow-color': COLOURS.edge,
                        'target-arrow-shape': 'triangle',
                        'arrow-scale': 0.75,
                        'curve-style': 'bezier'
                    }
                },
                { selector: 'edge.from-root', style: { 'width': 2, 'line-opacity': 0.9 } },
                { selector: 'edge.cyclic', style: { 'line-color': COLOURS.cyclic, 'target-arrow-color': COLOURS.cyclic, 'width': 2, 'line-style': 'dashed', 'line-opacity': 1 } },
                // Path trace: the shortest declared path from the root to the selected component (teal = selection).
                { selector: 'edge.on-path', style: { 'line-color': COLOURS.selected, 'target-arrow-color': COLOURS.selected, 'width': 3.5, 'line-opacity': 1, 'line-style': 'solid', 'z-index': 10 } },
                { selector: 'node.on-path', style: { 'border-color': COLOURS.selected, 'border-width': 3, 'border-style': 'solid' } },
                {
                    selector: 'node:selected',
                    style: {
                        'border-color': COLOURS.selected,
                        'border-width': 4,
                        'border-style': 'solid',
                        'underlay-color': COLOURS.selected,
                        'underlay-opacity': 0.18,
                        'underlay-padding': 7,
                        'underlay-shape': 'ellipse',
                        'z-index': 20
                    }
                },
                { selector: '.faded', style: { 'opacity': 0.15 } }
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
    }

    stateChecks.forEach(function (check) { check.addEventListener('change', redraw); });
    positionSelect.addEventListener('change', redraw);
    focusCheck.addEventListener('change', redraw);

    document.getElementById('resetFilters').addEventListener('click', function () {
        stateChecks.forEach(function (check) { check.checked = true; });
        positionSelect.value = '';
        focusCheck.checked = graph !== null && graph.nodes.length > MAX_AUTO_RENDER_NODES;
        searchInput.value = '';
        renderSearch();
        redraw();
    });

    // Zoom buttons (keyboard-accessible alternative to the mouse wheel).
    function zoomBy(factor) {
        if (cy) {
            cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: graphEl.clientWidth / 2, y: graphEl.clientHeight / 2 } });
        }
    }
    document.getElementById('zoomIn').addEventListener('click', function () { zoomBy(1.25); });
    document.getElementById('zoomOut').addEventListener('click', function () { zoomBy(0.8); });

    document.getElementById('fitGraph').addEventListener('click', function () {
        if (cy) {
            cy.fit(cy.elements(), 30);
        }
    });

    // ----- Search -----

    var searchTimer = null;
    searchInput.addEventListener('input', function () {
        window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(renderSearch, 150);
    });
    searchInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') {
            event.preventDefault();
            var first = searchResults.querySelector('button');
            if (first) {
                first.click();
            }
        }
    });

    function renderSearch() {
        var text = searchInput.value.trim().toLowerCase();
        searchResults.replaceChildren();
        if (!graph || text.length === 0) {
            searchResults.classList.add('d-none');
            return;
        }

        var matches = graph.nodes.filter(function (node) {
            return label(node).toLowerCase().indexOf(text) >= 0 || (node.purl || '').toLowerCase().indexOf(text) >= 0;
        });
        matches.slice(0, MAX_SEARCH_RESULTS).forEach(function (node) {
            var item = document.createElement('li');
            item.className = 'list-group-item p-0';
            var button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-link btn-sm text-start w-100 text-decoration-none';
            var dot = document.createElement('span');
            dot.className = 'legend-dot state-' + (node.isRoot ? 'root' : stateOf(node.id).replace('rejectedOnly', 'rejected').toLowerCase());
            button.appendChild(dot);
            button.appendChild(document.createTextNode(label(node)));
            button.addEventListener('click', function () { selectComponent(node.id, true); });
            item.appendChild(button);
            searchResults.appendChild(item);
        });

        var info = document.createElement('li');
        info.className = 'list-group-item text-muted';
        info.textContent = matches.length === 0
            ? 'Nijedna komponenta ne odgovara pretrazi.'
            : (matches.length > MAX_SEARCH_RESULTS ? 'Prikazano prvih ' + MAX_SEARCH_RESULTS + ' od ' + matches.length + ' rezultata.' : 'Pronađeno: ' + matches.length + '.');
        searchResults.appendChild(info);
        searchResults.classList.remove('d-none');
    }

    // ----- Details panel -----

    function setField(name, text) {
        document.querySelector('#detailsList [data-field="' + name + '"]').textContent = text;
    }

    function names(ids) {
        if (ids.length === 0) {
            return '—';
        }
        var shown = ids.slice(0, MAX_NEIGHBOUR_NAMES).map(function (id) { return label(nodesById[id]); }).join(', ');
        return ids.length > MAX_NEIGHBOUR_NAMES ? shown + ' i još ' + (ids.length - MAX_NEIGHBOUR_NAMES) : shown;
    }

    function depthText(node) {
        if (node.isRoot) {
            return '0 (koren)';
        }
        if (node.depth !== null) {
            return String(node.depth);
        }
        return graph.hasDependencyData
            ? 'Nepoznata: graf ne sadrži deklarisanu putanju od korenske komponente'
            : 'Nepoznata: SBOM nema podatke o zavisnostima';
    }

    function badge(text, className) {
        var span = document.createElement('span');
        span.className = 'badge ' + className + ' ms-1';
        span.textContent = text;
        return span;
    }

    function score(value) {
        return value === null || value === undefined ? '—' : value.toFixed(1);
    }

    function renderVulnerabilities(id) {
        var list = document.getElementById('detailsVulns');
        list.replaceChildren();
        var summary = summaryById[id];

        if (!summary || summary.findings.length === 0) {
            var none = document.createElement('li');
            none.className = 'text-muted';
            none.textContent = summary && summary.state === 'noKnown'
                ? 'Nema poznatih ranjivosti (poslednja OSV provera je uspela).'
                : 'Nema sačuvanih nalaza. Status provere: ' + (summary ? summary.checkStatus : 'nepoznat') + '. To ne znači da komponenta nema ranjivosti.';
            list.appendChild(none);
            return;
        }

        summary.findings.forEach(function (finding) {
            var item = document.createElement('li');
            item.className = 'mb-2';
            var link = document.createElement('a');
            link.href = vulnerabilityUrl + '/' + encodeURIComponent(finding.vulnerabilityId) + '?runId=' + encodeURIComponent(runId);
            link.textContent = finding.osvId;
            item.appendChild(link);
            if (finding.cveIds.length > 0) {
                item.appendChild(document.createTextNode(' (' + finding.cveIds.join(', ') + ')'));
            }
            var line = document.createElement('div');
            line.className = 'text-muted';
            line.textContent = 'CVSS ' + score(finding.cvss) + ' · ' +
                (finding.risk !== null ? 'rizik ' + score(finding.risk) + ' – ' + finding.category : 'rizik nije izračunat') +
                ' · ' + finding.exposure;
            item.appendChild(line);
            item.appendChild(badge(finding.verification, finding.rejected ? 'tone-neutral' : 'tone-outline'));
            if (!finding.confirmedByLatestCheck) {
                item.appendChild(badge('ranije pronađeno', 'tone-neutral'));
            }
            list.appendChild(item);
        });
    }

    function selectComponent(id, centre) {
        var node = nodesById[id];
        if (!node) {
            return;
        }
        selectedId = id;
        document.getElementById('detailsEmpty').classList.add('d-none');
        document.getElementById('detailsBody').classList.remove('d-none');

        setField('name', node.name);
        setField('version', node.version || '—');
        setField('ecosystem', node.ecosystem || 'Nepoznat');
        setField('purl', node.purl || '—');
        setField('position', POSITION_TEXT[node.position] || node.position);
        setField('depth', depthText(node));
        setField('parents', names(parentsById[id]));
        setField('children', names(childrenById[id]));
        renderPath(node);
        setField('cycle', node.inCycle ? 'Da' : 'Ne');
        setField('check', summaryById[id] ? summaryById[id].checkStatus : '—');
        renderVulnerabilities(id);

        var drawn = highlight(id, centre);
        document.getElementById('detailsHidden').classList.toggle('d-none', drawn);
    }

    // Shortest declared path as an ordered list (root first). Text only (textContent).
    function renderPath(node) {
        var dd = document.querySelector('#detailsList [data-field="path"]');
        dd.replaceChildren();
        if (node.shortestPath.length === 0) {
            dd.textContent = 'Nema deklarisane putanje od korena';
            return;
        }
        var list = document.createElement('ol');
        list.className = 'graph-path';
        node.shortestPath.forEach(function (step) {
            var item = document.createElement('li');
            item.textContent = step;
            list.appendChild(item);
        });
        dd.appendChild(list);
    }

    // Returns false when the node is not drawn (filtered out).
    function highlight(id, centre) {
        if (!cy) {
            return false;
        }
        var element = cy.getElementById('n' + id);
        cy.elements().unselect().removeClass('faded on-path');
        if (element.empty()) {
            return false;
        }
        element.select();

        // Path trace: nodes and edges of the shortest declared path that are currently drawn.
        var path = tracePath(id);
        var pathElements = cy.collection();
        path.forEach(function (nodeId, index) {
            var pathNode = cy.getElementById('n' + nodeId);
            pathElements = pathElements.union(pathNode);
            if (index > 0) {
                pathElements = pathElements.union(cy.getElementById('n' + path[index - 1]).edgesTo(pathNode));
            }
        });
        pathElements.not(element).addClass('on-path');
        pathElements.filter('edge').addClass('on-path');

        cy.elements().not(element.closedNeighborhood().union(pathElements)).addClass('faded');
        if (centre) {
            cy.animate({ center: { eles: element }, duration: 250 });
        }
        return true;
    }

    function clearSelection() {
        selectedId = null;
        document.getElementById('detailsEmpty').classList.remove('d-none');
        document.getElementById('detailsBody').classList.add('d-none');
        if (cy) {
            cy.elements().unselect().removeClass('faded on-path');
        }
    }
})();
