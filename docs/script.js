// LoopHound landing page. Plain JavaScript, no requests.
// Loaded in <head>: the first part runs before the page paints, the rest on DOMContentLoaded.
(function () {
  "use strict";

  var root = document.documentElement;
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  root.classList.remove("no-js");
  root.classList.add("js");
  if (!reduceMotion.matches) root.classList.add("motion");

  document.addEventListener("DOMContentLoaded", function () {
    initMedia();
    initCopy();
    initTabs();
    initWalk();
    initLightbox();
    initReveal();
    initCounters();
  });

  /* ---------- Shared helpers ---------- */

  function each(selector, fn, scope) {
    Array.prototype.forEach.call((scope || document).querySelectorAll(selector), fn);
  }

  /* ---------- Images: grey box with the file name when missing; GIF pause ---------- */

  function initMedia() {
    each(".media", function (box) {
      var img = box.querySelector("img");
      if (!img) return;
      if (img.complete) {
        if (img.naturalWidth === 0) markMissing(box, img); else imageReady(box, img);
      } else {
        img.addEventListener("error", function () { markMissing(box, img); }, { once: true });
        img.addEventListener("load", function () { imageReady(box, img); }, { once: true });
      }
    });
  }

  function markMissing(box, img) {
    if (box.classList.contains("is-missing")) return;
    var file = box.getAttribute("data-file") || img.getAttribute("src");
    var small = box.classList.contains("media-logo");
    var ph = document.createElement("span");
    ph.className = "media-placeholder";
    ph.setAttribute("role", "img");
    ph.setAttribute("aria-label", img.alt);
    ph.title = file;
    ph.textContent = small ? file.split("/").pop() : file;
    img.hidden = true;
    box.classList.add("is-missing");
    box.appendChild(ph);
  }

  function imageReady(box, img) {
    if (box.classList.contains("media-gif")) initGifToggle(box, img);
  }

  // WCAG 2.2.2: a long animation needs a pause control. With reduced motion it starts paused.
  function initGifToggle(box, img) {
    var canvas = document.createElement("canvas");
    var button = document.createElement("button");
    canvas.className = "media-still";
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", img.alt);
    canvas.hidden = true;
    button.type = "button";
    button.className = "gif-toggle";
    box.appendChild(canvas);
    box.appendChild(button);

    function pause() {
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      try { canvas.getContext("2d").drawImage(img, 0, 0); } catch (err) { /* still shows the box */ }
      canvas.hidden = false;
      img.hidden = true;
      button.textContent = "play";
      button.setAttribute("aria-label", "Play animation");
    }
    function play() {
      img.hidden = false;
      canvas.hidden = true;
      button.textContent = "pause";
      button.setAttribute("aria-label", "Pause animation");
    }
    button.addEventListener("click", function () {
      if (img.hidden) play(); else pause();
    });
    if (reduceMotion.matches) pause(); else play();
  }

  /* ---------- Copy buttons ---------- */

  function initCopy() {
    var live = document.getElementById("live");
    each(".command", function (box) {
      var button = box.querySelector(".copy");
      var source = box.querySelector(".command-text");
      if (!button || !source) return;
      var timer = 0;
      button.setAttribute("aria-label", "Copy: " + source.textContent.trim().split("\n")[0]);
      button.addEventListener("click", function () {
        var text = source.textContent.trim();
        copyText(text).then(function () {
          flash("copied", "Copied to clipboard");
        }, function () {
          selectText(source);
          flash("copy failed", "Copy failed. The text is selected so you can copy it.");
        });
      });
      function flash(label, message) {
        button.textContent = label;
        button.classList.add("is-done");
        live.textContent = message;
        clearTimeout(timer);
        timer = setTimeout(function () {
          button.textContent = "copy";
          button.classList.remove("is-done");
          live.textContent = "";
        }, 2000);
      }
    });
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).catch(function () { return legacyCopy(text); });
    }
    return legacyCopy(text);
  }

  function legacyCopy(text) {
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.className = "copy-buffer";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (err) { ok = false; }
      document.body.removeChild(area);
      if (ok) resolve(); else reject(new Error("copy failed"));
    });
  }

  function selectText(node) {
    var range = document.createRange();
    range.selectNodeContents(node);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  /* ---------- Tabs (walkthrough, result sets, getting started) ---------- */

  // Without JavaScript every panel shows. With it, one panel per group, WAI-ARIA tab keys.
  function initTabs() {
    each("[data-tabs]", function (box) {
      var tabs = Array.prototype.slice.call(box.querySelectorAll("[role='tab']"));
      if (!tabs.length) return;
      var current = 0;

      function select(i, focus) {
        current = (i + tabs.length) % tabs.length;
        tabs.forEach(function (t, j) {
          var on = j === current;
          t.setAttribute("aria-selected", on ? "true" : "false");
          t.tabIndex = on ? 0 : -1;
          var panel = document.getElementById(t.getAttribute("aria-controls"));
          if (panel) panel.hidden = !on;
        });
        if (focus) tabs[current].focus();
      }

      tabs.forEach(function (t, i) {
        t.addEventListener("click", function () {
          select(i, false);
          box.dispatchEvent(new CustomEvent("tabs:user"));
        });
        t.addEventListener("keydown", function (e) {
          var to = -1;
          switch (e.key) {
            case "ArrowRight": case "ArrowDown": to = current + 1; break;
            case "ArrowLeft": case "ArrowUp": to = current - 1; break;
            case "Home": to = 0; break;
            case "End": to = tabs.length - 1; break;
            default: return;
          }
          e.preventDefault(); // the arrow keys move between tabs, not the page
          select(to, true);
          box.dispatchEvent(new CustomEvent("tabs:user"));
        });
      });

      var start = tabs.findIndex(function (t) { return t.getAttribute("aria-selected") === "true"; });
      select(Math.max(0, start), false);
      box.tabsNext = function () { select(current + 1, false); };
    });
  }

  /* ---------- Walkthrough autoplay ---------- */

  function initWalk() {
    each(".walk", function (walk) {
      var button = walk.querySelector("[data-play]");
      var ms = parseInt(walk.getAttribute("data-autoplay"), 10) || 6000;
      var timer = 0;
      if (!button || !walk.tabsNext) return;
      walk.style.setProperty("--walk-ms", ms + "ms");

      function restartBar() {
        // Re-trigger the progress bar animation on the newly selected tab.
        walk.classList.remove("is-playing");
        void walk.offsetWidth;
        walk.classList.add("is-playing");
      }
      function play() {
        clearInterval(timer);
        restartBar();
        timer = setInterval(function () { walk.tabsNext(); restartBar(); }, ms);
        button.textContent = "Pause";
        button.setAttribute("aria-pressed", "true");
      }
      function stop() {
        clearInterval(timer);
        timer = 0;
        walk.classList.remove("is-playing");
        button.textContent = "Play";
        button.setAttribute("aria-pressed", "false");
      }

      button.addEventListener("click", function () { if (timer) stop(); else play(); });
      walk.addEventListener("tabs:user", stop);

      // Start once when it scrolls into view, only with motion allowed.
      if (reduceMotion.matches || !("IntersectionObserver" in window)) return;
      var started = false;
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting && !started) { started = true; play(); }
          else if (!en.isIntersecting && timer) stop();
        });
      }, { threshold: 0.5 });
      io.observe(walk);
    });
  }

  /* ---------- Lightbox for screenshots ---------- */

  function initLightbox() {
    var dialog = document.getElementById("lightbox");
    var big = document.getElementById("lightbox-img");
    if (!dialog || typeof dialog.showModal !== "function") return;
    each("[data-lightbox]", function (button) {
      button.addEventListener("click", function () {
        var img = button.querySelector("img");
        if (!img || img.hidden) return;
        big.src = img.currentSrc || img.src;
        big.alt = img.alt;
        dialog.showModal();
      });
    });
    // A click on the dark area around the image closes it.
    dialog.addEventListener("click", function (e) { if (e.target === dialog) dialog.close(); });
  }

  /* ---------- Scroll reveal and counters ---------- */

  function initReveal() {
    var items = document.querySelectorAll(".reveal");
    if (reduceMotion.matches || !("IntersectionObserver" in window)) {
      each(".reveal", function (el) { el.classList.add("is-in"); });
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        en.target.classList.add("is-in");
        io.unobserve(en.target);
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    Array.prototype.forEach.call(items, function (el) { io.observe(el); });
  }

  function initCounters() {
    if (reduceMotion.matches || !("IntersectionObserver" in window)) return;
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        io.unobserve(en.target);
        countUp(en.target);
      });
    }, { threshold: 0.6 });
    each("[data-count]", function (el) { io.observe(el); });
  }

  function countUp(el) {
    var end = parseInt(el.getAttribute("data-count"), 10);
    if (!(end > 0)) return;
    var t0 = 0;
    var dur = 900;
    function frame(t) {
      if (!t0) t0 = t;
      var k = Math.min(1, (t - t0) / dur);
      el.textContent = String(Math.round(end * (1 - Math.pow(1 - k, 3))));
      if (k < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
    // Whatever happens to animation frames, end on the real number.
    setTimeout(function () { el.textContent = String(end); }, dur + 100);
  }
})();
