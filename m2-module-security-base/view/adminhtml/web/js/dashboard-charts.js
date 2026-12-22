// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

define(['chartjs'], function (Chart) {
    'use strict';

    function render(canvas, labels, datasets, stacked) {
        if (!canvas) {
            return;
        }

        new Chart(canvas, {
            type: 'bar',
            data: {labels: labels, datasets: datasets},
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: false,
                interaction: {mode: 'index', intersect: false},
                plugins: {legend: {display: stacked, labels: {boxWidth: 12}}},
                scales: {
                    x: {stacked: stacked, grid: {display: false}, ticks: {maxRotation: 0}},
                    y: {stacked: stacked, beginAtZero: true, ticks: {precision: 0}}
                }
            }
        });
    }

    return function (data, root) {
        render(root.querySelector('[data-chart="trend"]'), data.trend.labels.map(function (date) {
            return date.substring(5);
        }), data.trend.datasets.map(function (set) {
            return {label: set.label, data: set.data, backgroundColor: set.colour};
        }), true);
        render(root.querySelector('[data-chart="hourly"]'), data.hourly.labels, [
            {label: 'Events', data: data.hourly.data, backgroundColor: '#007b9f'}
        ], false);
    };
});
