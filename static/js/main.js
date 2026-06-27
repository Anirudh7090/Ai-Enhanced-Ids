/* ===========================================================================
   AI-IDS — frontend behaviour
   Sidebar toggle · animated counters · Chart.js dashboards · form helpers
   =========================================================================== */
(function () {
  "use strict";

  /* ---------- Sidebar (mobile) ---------- */
  function initSidebar() {
    var toggle = document.getElementById("toggleSidebar");
    var scrim = document.getElementById("sidebarScrim");
    if (toggle) {
      toggle.addEventListener("click", function () {
        document.body.classList.toggle("nav-open");
      });
    }
    if (scrim) {
      scrim.addEventListener("click", function () {
        document.body.classList.remove("nav-open");
      });
    }
  }

  /* ---------- Animated stat counters ---------- */
  function animateCounter(el) {
    var target = parseFloat(el.getAttribute("data-counter")) || 0;
    var decimals = parseInt(el.getAttribute("data-decimals") || "0", 10);
    var suffix = el.getAttribute("data-suffix") || "";
    var duration = 900;
    var start = null;

    function fmt(v) {
      var s = decimals > 0 ? v.toFixed(decimals) : Math.round(v).toLocaleString();
      return s + suffix;
    }
    function step(ts) {
      if (start === null) start = ts;
      var p = Math.min((ts - start) / duration, 1);
      // ease-out cubic
      var eased = 1 - Math.pow(1 - p, 3);
      el.textContent = fmt(target * eased);
      if (p < 1) requestAnimationFrame(step);
      else el.textContent = fmt(target);
    }
    requestAnimationFrame(step);
  }

  function initCounters() {
    var els = document.querySelectorAll("[data-counter]");
    if (!els.length) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      els.forEach(function (el) {
        var t = parseFloat(el.getAttribute("data-counter")) || 0;
        var d = parseInt(el.getAttribute("data-decimals") || "0", 10);
        el.textContent = (d > 0 ? t.toFixed(d) : Math.round(t).toLocaleString()) +
          (el.getAttribute("data-suffix") || "");
      });
      return;
    }
    els.forEach(animateCounter);
  }

  /* ---------- Confidence / model bars: re-trigger CSS transition ---------- */
  function animateBars() {
    document.querySelectorAll(".conf-fill, .mc-fill").forEach(function (bar) {
      var w = bar.style.width;
      bar.style.width = "0%";
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { bar.style.width = w; });
      });
    });
  }

  /* ---------- Chart.js dashboards ---------- */
  var PALETTE = {
    blue: "#00d4ff", green: "#00ff88", red: "#ff4444",
    orange: "#ff9f1c", yellow: "#ffd60a", purple: "#b388ff", muted: "#6b7a9c",
  };
  var ATTACK_COLORS = {
    normal: PALETTE.green, dos: PALETTE.red, probe: PALETTE.orange,
    r2l: PALETTE.yellow, u2r: PALETTE.purple,
  };
  var PROTO_COLORS = { tcp: PALETTE.blue, udp: PALETTE.green, icmp: PALETTE.orange, other: PALETTE.muted };

  function setChartDefaults() {
    if (!window.Chart) return;
    Chart.defaults.color = "#aab8d4";
    Chart.defaults.font.family = "Inter, system-ui, sans-serif";
    Chart.defaults.font.size = 12;
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
    Chart.defaults.plugins.legend.labels.boxWidth = 8;
  }

  window.IDS_initDashboardCharts = function () {
    if (!window.Chart) return;
    var node = document.getElementById("chartData");
    if (!node) return;
    var data;
    try { data = JSON.parse(node.textContent); } catch (e) { return; }
    setChartDefaults();

    var grid = "rgba(255,255,255,0.05)";

    /* Attack distribution — doughnut */
    var ac = document.getElementById("attackChart");
    if (ac) {
      var labels = Object.keys(data.attack_dist || {});
      var values = labels.map(function (k) { return data.attack_dist[k]; });
      var colors = labels.map(function (k) { return ATTACK_COLORS[k] || PALETTE.blue; });
      if (!labels.length) { labels = ["No data"]; values = [1]; colors = [PALETTE.muted]; }
      new Chart(ac, {
        type: "doughnut",
        data: { labels: labels, datasets: [{ data: values, backgroundColor: colors, borderColor: "#0a0e1a", borderWidth: 2 }] },
        options: {
          responsive: true, maintainAspectRatio: false, cutout: "62%",
          plugins: { legend: { position: "bottom" } },
        },
      });
    }

    /* Alerts over time — line */
    var tc = document.getElementById("trendChart");
    if (tc) {
      var aot = data.alerts_over_time || { labels: [], data: [] };
      var ctx = tc.getContext("2d");
      var gradient = ctx.createLinearGradient(0, 0, 0, 230);
      gradient.addColorStop(0, "rgba(0,212,255,0.35)");
      gradient.addColorStop(1, "rgba(0,212,255,0.01)");
      new Chart(tc, {
        type: "line",
        data: {
          labels: (aot.labels || []).map(function (d) { return d.slice(5); }),
          datasets: [{
            label: "Alerts", data: aot.data || [],
            borderColor: PALETTE.blue, backgroundColor: gradient,
            fill: true, tension: 0.35, pointRadius: 3,
            pointBackgroundColor: PALETTE.blue, borderWidth: 2,
          }],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { grid: { color: grid }, ticks: { maxRotation: 0 } },
            y: { grid: { color: grid }, beginAtZero: true, ticks: { precision: 0 } },
          },
        },
      });
    }

    /* Protocol breakdown — bar */
    var pc = document.getElementById("protoChart");
    if (pc) {
      var plabels = Object.keys(data.proto_dist || {});
      var pvalues = plabels.map(function (k) { return data.proto_dist[k]; });
      var pcolors = plabels.map(function (k) { return PROTO_COLORS[k] || PALETTE.blue; });
      if (!plabels.length) { plabels = ["No data"]; pvalues = [0]; pcolors = [PALETTE.muted]; }
      new Chart(pc, {
        type: "bar",
        data: { labels: plabels, datasets: [{ data: pvalues, backgroundColor: pcolors, borderRadius: 6, maxBarThickness: 54 }] },
        options: {
          responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { grid: { display: false } },
            y: { grid: { color: grid }, beginAtZero: true, ticks: { precision: 0 } },
          },
        },
      });
    }
  };

  /* ---------- "Load attack sample" button ---------- */
  var ATTACK_SAMPLE = {
    duration: 0, src_bytes: 30, dst_bytes: 0, land: 0, wrong_fragment: 0,
    urgent: 0, hot: 0, num_failed_logins: 0, logged_in: 0, num_compromised: 0,
    count: 320, srv_count: 300, serror_rate: 0.92, rerror_rate: 0.08,
    protocol_type: "tcp", service: "private", flag: "S0",
  };
  function initAttackSample() {
    var btn = document.getElementById("loadAttackSample");
    if (!btn) return;
    btn.addEventListener("click", function () {
      Object.keys(ATTACK_SAMPLE).forEach(function (k) {
        var field = document.getElementById(k);
        if (field) field.value = ATTACK_SAMPLE[k];
      });
    });
  }

  /* ---------- Boot ---------- */
  document.addEventListener("DOMContentLoaded", function () {
    initSidebar();
    initCounters();
    initAttackSample();
    if (window.IDS_initDashboardCharts) window.IDS_initDashboardCharts();
    animateBars();
  });
})();
