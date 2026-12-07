// Shared helpers for the two pages that draw the dependency graph with Cytoscape.js:
// "Komponente" (components-graph.js) and "Graf zavisnosti" (dependency-graph.js).
// Phase 5: extracted from components-graph.js so the layout rule and the colour tokens exist only once.
(function () {
    'use strict';

    var rootStyle = window.getComputedStyle(document.documentElement);

    // Colours come from the design tokens in site.css (one source of truth, WCAG-checked by tests).
    // The second argument is only a fallback if the stylesheet could not be loaded.
    function token(name, fallback) {
        var value = rootStyle.getPropertyValue(name).trim();
        return value || fallback;
    }

    function label(node) {
        return node.version ? node.name + '@' + node.version : node.name;
    }

    // Layout: one horizontal level per depth (preset positions, easy to explain).
    // Level = depth (root = 0). Unreachable components go below the deepest level and isolated
    // components below them. Long levels wrap into rows of at most maxPerRow nodes.
    // Positions are calculated for ALL nodes once, so a node keeps its place when filters change.
    function computePositions(nodes, maxPerRow) {
        var levels = {};
        var maxDepth = 0;
        nodes.forEach(function (node) {
            if (node.depth !== null && node.depth > maxDepth) {
                maxDepth = node.depth;
            }
        });

        nodes.forEach(function (node) {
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
            var row = levels[level].sort(function (a, b) { return label(a).localeCompare(label(b)); });
            for (var start = 0; start < row.length; start += maxPerRow) {
                var part = row.slice(start, start + maxPerRow);
                part.forEach(function (node, index) {
                    positions[node.id] = { x: (index - (part.length - 1) / 2) * 150, y: y };
                });
                y += 90;
            }
            y += 40; // extra gap between levels
        });
        return positions;
    }

    window.DsaGraph = { token: token, label: label, computePositions: computePositions };
})();
