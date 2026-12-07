// Dashboard charts (Chart.js, loaded locally from wwwroot/lib/chartjs).
//
// This file only DRAWS data prepared on the server (RiskOverview + Views/Home/Index.cshtml).
// It does not count findings and does not calculate risk. Colours come from the CSS design
// tokens in site.css, so the charts use the same palette as badges and the graph.
(function () {
    'use strict';

    var dataElement = document.getElementById('dashboardChartData');
    if (!dataElement || typeof Chart === 'undefined') {
        return; // no data or the library did not load: the text tables still show the numbers
    }

    var data = JSON.parse(dataElement.textContent);
    var rootStyle = getComputedStyle(document.documentElement);

    function token(name) {
        return rootStyle.getPropertyValue(name).trim() || '#64748b';
    }

    // "#rrggbb" -> "rgba(r, g, b, alpha)"; used for the hollow look of unknown values.
    function withAlpha(hex, alpha) {
        var value = hex.replace('#', '');
        if (value.length !== 6) {
            return hex;
        }
        var r = parseInt(value.substring(0, 2), 16);
        var g = parseInt(value.substring(2, 4), 16);
        var b = parseInt(value.substring(4, 6), 16);
        return 'rgba(' + r + ', ' + g + ', ' + b + ', ' + alpha + ')';
    }

    var textColor = token('--app-text-secondary');
    var gridColor = token('--app-border');

    Chart.defaults.font.family = token('--app-font-sans');
    Chart.defaults.font.size = 12;
    Chart.defaults.color = textColor;
    Chart.defaults.animation = false;              // no motion: values appear immediately
    Chart.defaults.plugins.legend.display = false; // legends are HTML lists under each chart
    Chart.defaults.maintainAspectRatio = false;    // height comes from the .chart-box container

    var tooltip = {
        backgroundColor: token('--app-text'),
        titleColor: '#ffffff',
        bodyColor: '#ffffff',
        footerColor: '#ffffff',
        padding: 10,
        cornerRadius: 6,
        displayColors: false
    };

    // Unknown values: light gray fill with a solid gray border (never a "0" or a severity colour).
    function fillFor(item) {
        var colour = token(item.token);
        return item.unknown ? withAlpha(colour, 0.25) : colour;
    }

    // Small plugin: prints the count at the end of every bar of a single-series chart, so the
    // value can be read without hovering (also on touch screens).
    var valueLabels = {
        id: 'valueLabels',
        afterDatasetsDraw: function (chart) {
            var ctx = chart.ctx;
            var meta = chart.getDatasetMeta(0);
            ctx.save();
            ctx.font = '600 12px ' + Chart.defaults.font.family;
            ctx.fillStyle = token('--app-text');
            ctx.textBaseline = 'middle';
            meta.data.forEach(function (bar, index) {
                ctx.fillText(String(chart.data.datasets[0].data[index]), bar.x + 6, bar.y);
            });
            ctx.restore();
        }
    };

    function shorten(label, max) {
        return label.length > max ? label.substring(0, max - 1) + '…' : label;
    }

    function countAxis(stacked) {
        return {
            beginAtZero: true,
            stacked: stacked,
            grace: stacked ? 0 : '12%', // room for the value label at the end of the bar
            ticks: { precision: 0 },
            grid: { color: gridColor },
            border: { display: false }
        };
    }

    function categoryAxis(stacked, maxLabel) {
        return {
            stacked: stacked,
            grid: { display: false },
            border: { color: gridColor },
            ticks: {
                autoSkip: false,
                callback: function (value) {
                    return shorten(this.getLabelForValue(value), maxLabel);
                }
            }
        };
    }

    // A: estimated risk distribution (number of active findings per risk category).
    var riskCanvas = document.getElementById('riskChart');
    if (riskCanvas && data.risk) {
        new Chart(riskCanvas, {
            type: 'bar',
            data: {
                labels: data.risk.map(function (b) { return b.label; }),
                datasets: [{
                    data: data.risk.map(function (b) { return b.count; }),
                    backgroundColor: data.risk.map(fillFor),
                    borderColor: data.risk.map(function (b) { return token(b.token); }),
                    borderWidth: data.risk.map(function (b) { return b.unknown ? 1.5 : 0; }),
                    borderRadius: 3,
                    maxBarThickness: 22
                }]
            },
            options: {
                indexAxis: 'y',
                scales: { x: countAxis(false), y: categoryAxis(false, 18) },
                plugins: {
                    tooltip: Object.assign({}, tooltip, {
                        callbacks: {
                            label: function (item) { return 'Nalazi: ' + item.raw; },
                            afterLabel: function (item) { return data.risk[item.dataIndex].hint; }
                        }
                    })
                }
            },
            plugins: [valueLabels]
        });
    }

    // C: findings per dependency depth, stacked by CVSS severity.
    var depthCanvas = document.getElementById('depthChart');
    if (depthCanvas && data.depth) {
        new Chart(depthCanvas, {
            type: 'bar',
            data: {
                labels: data.depth.labels,
                datasets: data.depth.series.map(function (s) {
                    return {
                        label: s.label,
                        data: s.data,
                        backgroundColor: token(s.token),
                        borderColor: '#ffffff',
                        borderWidth: { left: 1, right: 1 },
                        maxBarThickness: 26
                    };
                })
            },
            options: {
                indexAxis: 'y',
                interaction: { mode: 'index', axis: 'y', intersect: false },
                scales: { x: countAxis(true), y: categoryAxis(true, 22) },
                plugins: {
                    tooltip: Object.assign({}, tooltip, {
                        displayColors: true,
                        filter: function (item) { return item.raw > 0; },
                        callbacks: {
                            label: function (item) { return item.dataset.label + ': ' + item.raw; },
                            footer: function (items) {
                                var total = 0;
                                items.forEach(function (i) { total += i.raw; });
                                return 'Ukupno: ' + total;
                            }
                        }
                    })
                }
            }
        });
    }

    // B: components with the most distinct vulnerabilities; click opens the component's findings.
    var topCanvas = document.getElementById('topChart');
    if (topCanvas && data.top && data.top.length > 0) {
        new Chart(topCanvas, {
            type: 'bar',
            data: {
                labels: data.top.map(function (c) { return c.label; }),
                datasets: [{
                    data: data.top.map(function (c) { return c.count; }),
                    backgroundColor: data.top.map(fillFor),
                    borderColor: data.top.map(function (c) { return token(c.token); }),
                    borderWidth: data.top.map(function (c) { return c.unknown ? 1.5 : 0; }),
                    borderRadius: 3,
                    maxBarThickness: 22
                }]
            },
            options: {
                indexAxis: 'y',
                scales: { x: countAxis(false), y: categoryAxis(false, window.innerWidth < 576 ? 16 : 30) },
                onClick: function (event, elements) {
                    if (elements.length > 0) {
                        window.location.href = data.top[elements[0].index].url;
                    }
                },
                onHover: function (event, elements) {
                    event.native.target.style.cursor = elements.length > 0 ? 'pointer' : 'default';
                },
                plugins: {
                    tooltip: Object.assign({}, tooltip, {
                        callbacks: {
                            label: function (item) { return data.top[item.dataIndex].lines; },
                            footer: function () { return 'Klik otvara nalaze komponente.'; }
                        }
                    })
                }
            },
            plugins: [valueLabels]
        });
    }
})();
