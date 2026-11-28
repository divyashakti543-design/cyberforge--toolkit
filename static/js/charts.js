/**
 * charts.js — thin wrappers around Chart.js for the visualizations reused
 * across CyberForge modules (score donuts, header/port bar charts).
 */

(function () {
  "use strict";

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function scoreColor(score) {
    if (score >= 70) return cssVar("--success") || "#2fe6a8";
    if (score >= 40) return cssVar("--warning") || "#ffc857";
    return cssVar("--danger") || "#ff5470";
  }

  /**
   * Renders a donut "gauge" chart showing a 0-100 score with a centered
   * numeric label drawn via an accompanying DOM element (charts.js only
   * draws the ring; call renderScoreGauge which also updates the label).
   */
  function renderScoreGauge(canvasId, score, existingChart) {
    const el = document.getElementById(canvasId);
    if (!el) return null;
    if (existingChart) existingChart.destroy();

    const color = scoreColor(score);
    const track = cssVar("--bg-elevated-2") || "#1e2a42";

    return new Chart(el, {
      type: "doughnut",
      data: {
        datasets: [{
          data: [score, 100 - score],
          backgroundColor: [color, track],
          borderWidth: 0,
        }],
      },
      options: {
        cutout: "78%",
        responsive: true,
        maintainAspectRatio: true,
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
        animation: { animateRotate: true, duration: 900 },
      },
    });
  }

  function renderBarChart(canvasId, labels, values, existingChart, colorFn) {
    const el = document.getElementById(canvasId);
    if (!el) return null;
    if (existingChart) existingChart.destroy();

    const gridColor = cssVar("--border-subtle") || "#223050";
    const textColor = cssVar("--text-muted") || "#6b7690";
    const cyan = cssVar("--cyan") || "#35d0ff";

    return new Chart(el, {
      type: "bar",
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: colorFn ? labels.map((l, i) => colorFn(values[i])) : cyan,
          borderRadius: 6,
          maxBarThickness: 34,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: textColor, font: { size: 11 } }, grid: { display: false } },
          y: { ticks: { color: textColor, font: { size: 11 } }, grid: { color: gridColor }, beginAtZero: true },
        },
      },
    });
  }

  window.CFCharts = { renderScoreGauge, renderBarChart, scoreColor };
})();
