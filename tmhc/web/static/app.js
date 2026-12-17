/* Live progress for every page: reports keep building on the server whatever page is open. */
(function () {
  "use strict";
  var panel = document.getElementById("activity");
  var btn = document.getElementById("act-btn");
  var label = document.getElementById("act-label");
  var seenActive = {};          // keys that were building/queued on the previous poll
  var minimized = false;
  try { minimized = sessionStorage.getItem("tmhc-min") === "1"; } catch (e) {}

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
    });
  }

  function toast(r) {
    var key = "tmhc-toast-" + r.key + "-" + r.status;
    try { if (sessionStorage.getItem(key)) return; sessionStorage.setItem(key, "1"); } catch (e) {}
    var t = document.createElement("a");
    t.className = "toast " + r.status;
    t.href = r.url;
    t.innerHTML = r.status === "done"
      ? "<b>Report ready</b><br>" + esc(r.client) + " &middot; " + esc(r.short) + " " + esc(r.quarter) + " &ndash; open to download"
      : "<b>Build stopped</b><br>" + esc(r.client) + " &middot; " + esc(r.short) + " " + esc(r.quarter) + " &ndash; open for details";
    panel.appendChild(t);
    setTimeout(function () { t.remove(); }, 12000);
  }

  function drawPanel(active) {
    var box = panel.querySelector(".apanel");
    if (!active.length) { if (box) box.remove(); return; }
    if (!box) {
      box = document.createElement("div");
      box.className = "apanel" + (minimized ? " min" : "");
      panel.insertBefore(box, panel.firstChild);
    }
    var html = '<div class="ah" onclick="TMHC.togglePanel()"><span>Generating<span class="n">' + active.length +
      '</span></span><span>' + (minimized ? "&#9650;" : "&#9660;") + '</span></div><div class="items">';
    active.forEach(function (j) {
      var pct = j.status === "building" ? j.pct + "%" : "queued";
      html += '<a class="aitem" href="' + esc(j.url) + '"><div class="t"><span>' + esc(j.client) + '</span><span>' +
        esc(j.short) + " " + esc(j.quarter) + " &middot; " + pct + '</span></div>' +
        '<div class="bar ' + esc(j.status) + '"><i style="width:' + (j.pct || 0) + '%"></i></div>' +
        '<div class="d">' + esc(j.detail) + '</div></a>';
    });
    box.innerHTML = html + "</div>";
  }

  function updateRows(active) {
    var byKey = {};
    active.forEach(function (j) { byKey[j.key] = j; });
    document.querySelectorAll(".live[data-key]").forEach(function (el) {
      var j = byKey[el.dataset.key];
      var was = el.dataset.status;
      if (j) {
        var bar = el.querySelector(".bar");
        if (bar) {
          bar.className = "bar " + j.status;
          bar.querySelector("i").style.width = (j.pct || 0) + "%";
          var lbl = el.querySelector(".lbl");
          if (lbl) lbl.textContent = j.status + (j.status === "building" ? " · " + j.pct + "%" : "");
          var d = el.querySelector(".live-detail");
          if (d) d.textContent = j.detail;
        } else if (was !== j.status) {
          location.reload();             // a report on this page started building
        }
        el.dataset.status = j.status;
      } else if (was === "building" || was === "queued") {
        location.reload();               // finished - show the downloads
      }
    });
    var s = document.getElementById("stat-active");
    if (s) s.textContent = active.length;
  }

  var timer = null;
  function poll() {
    fetch("/api/activity", {credentials: "same-origin", cache: "no-store"}).then(function (r) {
      if (r.status === 401) { location.href = "/login"; return null; }
      return r.json();
    }).then(function (data) {
      if (!data) return;
      var active = data.active || [];
      if (btn) {
        btn.classList.toggle("busy", active.length > 0);
        label.textContent = active.length ? active.length + " report" + (active.length > 1 ? "s" : "") + " generating"
          : "No reports building";
      }
      drawPanel(active);
      updateRows(active);
      (data.recent || []).forEach(toast);           // finished in the last 2 minutes (once per tab)
      seenActive = {};
      active.forEach(function (j) { seenActive[j.key] = 1; });
      timer = setTimeout(poll, active.length ? 2000 : 8000);
    }).catch(function () { timer = setTimeout(poll, 10000); });
  }

  /* report page: big progress card */
  function pollJob() {
    var card = document.getElementById("job-progress");
    if (!card) return;
    var steps = card.querySelectorAll("#jp-steps span");
    function draw(st) {
      card.hidden = !(st.status === "building" || st.status === "queued");
      document.getElementById("jp-pct").textContent = (st.status === "queued" ? 0 : st.pct) + "%";
      document.getElementById("jp-title").textContent = st.status === "building" ? "Generating the report" : "Queued – starting";
      var bar = document.getElementById("jp-bar");
      bar.className = "bar big " + st.status;
      bar.querySelector("i").style.width = (st.pct || 0) + "%";
      document.getElementById("jp-detail").textContent = st.detail;
      for (var i = 0; i < steps.length; i++) {
        var at = +steps[i].dataset.at, next = i + 1 < steps.length ? +steps[i + 1].dataset.at : 101;
        steps[i].className = st.pct >= next ? "done" : (st.pct >= at && st.status === "building" ? "now" : "");
      }
    }
    function tick() {
      fetch(card.dataset.api, {credentials: "same-origin", cache: "no-store"}).then(function (r) { return r.json(); })
        .then(function (st) {
          var was = card.dataset.status;
          card.dataset.status = st.status;
          if ((was === "building" || was === "queued") && (st.status === "done" || st.status === "error")) {
            location.reload();
            return;
          }
          draw(st);
          setTimeout(tick, (st.status === "building" || st.status === "queued") ? 1500 : 6000);
        }).catch(function () { setTimeout(tick, 8000); });
    }
    if (card.dataset.status === "building" || card.dataset.status === "queued") {
      draw({status: card.dataset.status, pct: parseInt(document.getElementById("jp-pct").textContent) || 0,
            detail: document.getElementById("jp-detail").textContent});
    }
    tick();
  }

  /* uploads with a progress bar; the report itself is generated on the server afterwards */
  function wireUploads() {
    document.querySelectorAll("form[data-upload]").forEach(function (form) {
      form.addEventListener("submit", function (ev) {
        if (!window.XMLHttpRequest || !window.FormData) return;     // plain form post
        if (form.checkValidity && !form.checkValidity()) return;
        ev.preventDefault();
        var box = form.querySelector(".upl");
        var bar = box ? box.querySelector(".bar i") : null;
        var pctEl = box ? box.querySelector("[data-pct]") : null;
        var button = form.querySelector("button");
        if (button) { button.disabled = true; button.dataset.txt = button.textContent; button.textContent = "Uploading..."; }
        if (box) box.classList.add("on");
        var xhr = new XMLHttpRequest();
        xhr.open("POST", form.action);
        xhr.upload.onprogress = function (e) {
          if (!e.lengthComputable) return;
          var p = Math.round(100 * e.loaded / e.total);
          if (bar) bar.style.width = p + "%";
          if (pctEl) pctEl.textContent = p + "%";
          if (p >= 100 && button) button.textContent = "Starting...";
        };
        xhr.onload = function () {
          var url = xhr.responseURL || "";
          if (xhr.status === 200 && url && url.indexOf(form.action) === -1) { location.href = url; return; }
          if (xhr.status >= 400) {             // an error: say it on the page, keep the form usable
            var msg = "Upload failed (" + xhr.status + ")";
            try { var j = JSON.parse(xhr.responseText); if (j.detail) msg = typeof j.detail === "string" ? j.detail : msg; } catch (e) {}
            if (button) { button.disabled = false; button.textContent = button.dataset.txt; }
            var live = form.querySelector(".live-detail");
            if (live) { live.textContent = msg + " - choose the file again and retry."; live.classList.add("err"); }
            else alert(msg);
            return;
          }
          // the form came back with a message (missing build, duplicate report...)
          document.open(); document.write(xhr.responseText); document.close();
        };
        xhr.onerror = function () {
          if (button) { button.disabled = false; button.textContent = button.dataset.txt; }
          alert("Upload failed - check the connection to the server and try again.");
        };
        xhr.send(new FormData(form));
      });
    });
    document.querySelectorAll(".drop").forEach(function (d) {
      d.addEventListener("dragover", function () { d.classList.add("over"); });
      d.addEventListener("dragleave", function () { d.classList.remove("over"); });
      d.addEventListener("drop", function () { d.classList.remove("over"); });
    });
  }

  window.TMHC = {
    togglePanel: function () {
      minimized = !minimized;
      try { sessionStorage.setItem("tmhc-min", minimized ? "1" : "0"); } catch (e) {}
      var box = panel.querySelector(".apanel");
      if (box) box.classList.toggle("min", minimized);
    },
    filterClients: function (q) {
      q = (q || "").toLowerCase();
      document.querySelectorAll("#cgrid .ccard").forEach(function (c) {
        c.style.display = c.dataset.name.indexOf(q) === -1 ? "none" : "";
      });
    }
  };

  wireUploads();
  pollJob();
  poll();
})();

/* Service buttons (CECP): at least one service; on the checklist page they show
   only the selected services' tables (hidden tables' fields are not sent). */
(function () {
  "use strict";
  document.querySelectorAll(".svc-pick").forEach(function (pick) {
    var boxes = [].slice.call(pick.querySelectorAll("input[data-svc-id]"));
    var none = pick.querySelector(".svc-none");
    var toggle = pick.hasAttribute("data-toggle");
    var form = pick.closest("form");
    var changed = form && form.querySelector(".svc-changed");
    var start = boxes.map(function (b) { return b.checked; }).join();

    function on() { return boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.dataset.svcId; }); }
    function apply() {
      var ids = on();
      if (none) none.hidden = ids.length > 0;
      if (changed) changed.hidden = boxes.map(function (b) { return b.checked; }).join() === start;
      if (!toggle) return;
      document.querySelectorAll("[data-svc]").forEach(function (el) {
        var show = ids.indexOf(el.dataset.svc) >= 0;
        el.hidden = !show;
        el.style.display = show ? "" : "none";
        el.querySelectorAll("input,select,textarea").forEach(function (i) { i.disabled = !show; });
      });
      document.querySelectorAll("[data-count]").forEach(function (c) {   // "Not captured (n)"
        var card = c.closest(".card");
        if (!card) return;
        c.textContent = [].filter.call(card.querySelectorAll("tr"), function (tr) {
          return !tr.hidden && !tr.querySelector("th") && !tr.classList.contains("cl-sec");
        }).length;
      });
    }
    boxes.forEach(function (b) { b.addEventListener("change", apply); });
    if (form) form.addEventListener("submit", function (e) {
      var marker = pick.querySelector("input[name=_svc_form]");
      if (marker && marker.disabled) return;           // other product selected: not used
      if (!on().length) { e.preventDefault(); if (none) none.hidden = false; pick.scrollIntoView({block: "center"}); }
    });
    apply();
  });
})();

/* Fill in settings: action lists ("Spam: Quarantine" per threat type) and licences
   (date picker + units) are written into the hidden field that is saved. */
(function () {
  "use strict";
  document.querySelectorAll("[data-actions]").forEach(function (box) {
    var out = box.querySelector("[data-actions-value]");
    var mode = box.querySelector("[data-actions-mode]");
    var table = box.querySelector(".cl-act-table");
    function write() {
      var custom = mode && mode.value === mode.options[mode.options.length - 1].value;
      if (table && mode) table.hidden = !custom;
      var lines = [];
      box.querySelectorAll("[data-actions-type]").forEach(function (s) {
        if (s.value) lines.push(s.dataset.actionsType + ": " + s.value);
      });
      if (!mode) out.value = lines.join("\n");                       // e.g. Spam: Quarantine
      else if (!custom) out.value = mode.value;                       // TrendAI recommended action
      else out.value = mode.value + (lines.length ? ":\n" + lines.join("\n") : "");
    }
    box.querySelectorAll("select").forEach(function (s) {
      s.addEventListener("change", write);
    });
  });

  document.querySelectorAll("[data-licences]").forEach(function (box) {
    var out = box.querySelector("[data-lic-value]");
    var add = box.querySelector("[data-lic-add]");
    function write() {
      var parts = [];
      box.querySelectorAll("[data-lic-row]").forEach(function (row) {
        var d = row.querySelector("[data-lic-date]").value, u = row.querySelector("[data-lic-units]").value;
        if (d) parts.push(u ? d + " (" + u + " units)" : d);
      });
      out.value = parts.join("; ");
    }
    function wire(row) {
      row.querySelectorAll("input").forEach(function (i) { i.addEventListener("input", write); });
      row.querySelector("[data-lic-del]").addEventListener("click", function () {
        if (box.querySelectorAll("[data-lic-row]").length > 1) row.remove();
        else row.querySelectorAll("input").forEach(function (i) { i.value = ""; });
        write();
      });
    }
    box.querySelectorAll("[data-lic-row]").forEach(wire);
    add.addEventListener("click", function () {
      var rows = box.querySelectorAll("[data-lic-row]");
      var row = rows[rows.length - 1].cloneNode(true);
      row.querySelectorAll("input").forEach(function (i) { i.value = ""; });
      add.before(row); wire(row); row.querySelector("input").focus();
    });
  });
})();

/* "How to fill the settings": filling in manually needs no screenshots upload */
(function () {
  "use strict";
  var boxes = document.querySelectorAll("input[name=fill_mode]");
  if (!boxes.length) return;
  function apply() {
    var manual = [].some.call(boxes, function (b) { return b.checked && b.value === "manual"; });
    document.querySelectorAll("[data-ocr-only]").forEach(function (el) {
      el.hidden = manual; el.style.display = manual ? "none" : "";
      el.querySelectorAll("input").forEach(function (i) { i.disabled = manual; });
    });
  }
  boxes.forEach(function (b) { b.addEventListener("change", apply); });
  apply();
})();

/* Step 2 (settings) and step 3: no Save buttons.
   - every change in the settings form is saved a moment later (autosave)
   - "Still to fill" / "All settings" filter
   - choosing a file uploads it straight away
   - while the screenshots are read, the page reloads itself when the reading is done */
(function () {
  "use strict";
  var form = document.querySelector("form[data-autosave]");
  var state = document.getElementById("savestate");
  function say(text, cls) {
    if (!state) return;
    state.textContent = text;
    state.className = "savestate" + (cls ? " " + cls : "");
  }

  if (form) {
    var timer = null, busy = false, again = false;
    function save() {
      if (busy) { again = true; return; }
      busy = true; again = false;
      say("Saving\u2026", "busy");
      fetch(form.action, {method: "POST", body: new FormData(form), credentials: "same-origin",
                          headers: {"X-Autosave": "1"}})
        .then(function (r) {
          if (!r.ok) throw new Error(r.status === 401 ? "signed out - sign in again" : "error " + r.status);
          return r.json();
        })
        .then(function (j) {
          say(j.saved || j.services_changed ? "Saved " + j.at + " \u00b7 the report is rebuilding" : "Saved " + j.at, "ok");
          if (j.services_changed) location.reload();
        })
        .catch(function (e) { say("Not saved (" + e.message + ") - change the value again to retry", "err"); })
        .then(function () { busy = false; if (again) save(); });
    }
    function later(e) {
      var row = e.target.closest("tr, .cl-polname");
      if (row) row.classList.toggle("cl-filled", !!(e.target.value || "").trim());
      clearTimeout(timer);
      timer = setTimeout(save, e.type === "input" ? 1200 : 300);
      say("Unsaved changes\u2026", "busy");
    }
    form.addEventListener("change", later);
    form.addEventListener("input", function (e) { if (e.target.matches("input[type=text], input[type=number]")) later(e); });
    form.addEventListener("submit", function (e) { e.preventDefault(); clearTimeout(timer); save(); });
    window.addEventListener("beforeunload", function (e) {
      if (busy || timer && state && state.classList.contains("busy")) { e.preventDefault(); e.returnValue = ""; }
    });

    // filter: only what is still blank, or everything
    var seg = document.querySelector("[data-filter]");
    var none = form.querySelector(".none-left");
    function show(which) {
      form.classList.toggle("show-need", which === "need");
      if (seg) seg.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b.dataset.show === which); });
      var cards = form.querySelectorAll(".cl-report"), left = 0;
      cards.forEach(function (c) {
        var n = c.querySelectorAll(".cl-need:not(.cl-filled)").length;
        left += n;
        c.classList.toggle("cl-done", n === 0);
      });
      if (none) none.hidden = which !== "need" || left > 0;
    }
    if (seg) seg.addEventListener("click", function (e) { var b = e.target.closest("button[data-show]"); if (b) show(b.dataset.show); });
    var all = form.querySelector("[data-show-all]");
    if (all) all.addEventListener("click", function (e) { e.preventDefault(); show("all"); });
    show(form.classList.contains("show-need") ? "need" : "all");
  }

  // a file chosen is uploaded at once (the form's progress bar shows it)
  document.querySelectorAll("form[data-autosubmit] input[type=file]").forEach(function (inp) {
    inp.addEventListener("change", function () {
      if (!inp.files || !inp.files.length) return;
      var f = inp.form;
      if (f.requestSubmit) f.requestSubmit(); else f.submit();
    });
  });

  // reading the screenshots: reload when the build has finished
  var wait = document.querySelector("[data-reload-when-done]");
  if (wait) {
    (function tick() {
      fetch(wait.dataset.reloadWhenDone, {credentials: "same-origin", cache: "no-store"})
        .then(function (r) { return r.json(); })
        .then(function (j) {
          var d = wait.querySelector("[data-detail]");
          if (d && j.detail) d.textContent = j.detail;
          if (j.status === "done" || j.status === "error") location.reload();
          else setTimeout(tick, 3000);
        })
        .catch(function () { setTimeout(tick, 6000); });
    })();
  }
})();
