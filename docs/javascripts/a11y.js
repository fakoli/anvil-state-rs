/*
 * Accessibility fixes for the Material theme's shared chrome, loaded on every page.
 *
 * Material renders the navigation-drawer and search toggles, the drawer's
 * "back" titles and some of its section entries as <label for> elements bound
 * to hidden checkboxes. This script:
 *
 *   - gives those labels the role, name, state and key handling of a button;
 *   - treats the open drawer as a dialog: focus moves in, Tab cycles inside
 *     it, the page it covers is inert, and Escape closes it and returns focus;
 *   - keeps focus on a visible control when a nested panel opens or closes;
 *   - marks the current page and active tab with aria-current.
 */
(function () {
  "use strict";

  var NARROW = window.matchMedia("(max-width: 76.234375em)");

  function each(nodes, fn) {
    Array.prototype.forEach.call(nodes, fn);
  }

  function onActivate(label) {
    label.addEventListener("keydown", function (event) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        event.stopPropagation();
        label.click();
      }
    });
  }

  function setChecked(toggle, checked) {
    if (toggle.checked === checked) return;
    toggle.checked = checked;
    toggle.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function visibleControls(root) {
    return Array.prototype.filter.call(root.querySelectorAll('a[href], [tabindex="0"]'), function (node) {
      return node.getClientRects().length && getComputedStyle(node).visibility === "visible";
    });
  }

  function focusQuietly(node) {
    if (node) node.focus({ preventScroll: true });
  }

  function start() {
    var drawer = document.getElementById("__drawer");
    var drawerLabel = document.querySelector('.md-header__button[for="__drawer"]');
    var sidebar = document.querySelector(".md-sidebar--primary");

    if (drawer && drawerLabel && sidebar) {
      drawerLabel.setAttribute("role", "button");
      drawerLabel.setAttribute("tabindex", "0");
      drawerLabel.setAttribute("aria-label", "Navigation");
      drawerLabel.setAttribute("aria-expanded", "false");
      onActivate(drawerLabel);

      var panelLabels = Array.prototype.filter.call(
        sidebar.querySelectorAll(".md-nav .md-nav label.md-nav__title[for], .md-nav label.md-nav__link[for]"),
        function (label) {
          return label.getAttribute("tabindex") !== "0";
        }
      );
      each(panelLabels, onActivate);

      var applyLayout = function () {
        each(panelLabels, function (label) {
          if (NARROW.matches) {
            label.setAttribute("role", "button");
            label.setAttribute("tabindex", "0");
          } else {
            label.removeAttribute("role");
            label.removeAttribute("tabindex");
          }
        });
        if (!NARROW.matches) setChecked(drawer, false);
      };
      applyLayout();
      if (NARROW.addEventListener) NARROW.addEventListener("change", applyLayout);

      var behind = document.querySelectorAll(".md-content, .md-footer, .md-sidebar--secondary");
      drawer.addEventListener("change", function () {
        var open = drawer.checked;
        drawerLabel.setAttribute("aria-expanded", open ? "true" : "false");
        each(behind, function (node) {
          if (open) node.setAttribute("inert", "");
          else node.removeAttribute("inert");
        });
        if (open) {
          window.requestAnimationFrame(function () {
            focusQuietly(visibleControls(sidebar)[0]);
          });
        }
      });

      sidebar.addEventListener("change", function (event) {
        var toggle = event.target;
        if (!drawer.checked || !toggle.classList || !toggle.classList.contains("md-nav__toggle")) return;
        window.requestAnimationFrame(function () {
          var target = null;
          if (toggle.checked) {
            var panel = toggle.parentElement.querySelector(":scope > .md-nav");
            target = panel && visibleControls(panel)[0];
          } else {
            target = sidebar.querySelector('label.md-nav__link[for="' + toggle.id + '"]');
            if (target && getComputedStyle(target).visibility !== "visible") target = null;
          }
          focusQuietly(target || visibleControls(sidebar)[0] || drawerLabel);
        });
      });

      document.addEventListener("keydown", function (event) {
        if (!drawer.checked) return;
        if (event.key === "Escape") {
          setChecked(drawer, false);
          drawerLabel.focus();
          return;
        }
        if (event.key === "Tab") {
          var controls = visibleControls(sidebar);
          if (!controls.length) return;
          var first = controls[0];
          var last = controls[controls.length - 1];
          var inside = sidebar.contains(document.activeElement);
          if (event.shiftKey && (!inside || document.activeElement === first)) {
            event.preventDefault();
            last.focus();
          } else if (!event.shiftKey && (!inside || document.activeElement === last)) {
            event.preventDefault();
            first.focus();
          }
        }
      });
    }

    var searchLabel = document.querySelector('.md-header__button[for="__search"]');
    if (searchLabel) {
      searchLabel.setAttribute("role", "button");
      searchLabel.setAttribute("tabindex", "0");
      searchLabel.setAttribute("aria-label", "Search");
      onActivate(searchLabel);
    }

    each(document.querySelectorAll("a.md-nav__link--active"), function (link) {
      link.setAttribute("aria-current", "page");
    });
    each(document.querySelectorAll(".md-tabs__item--active > .md-tabs__link"), function (link) {
      link.setAttribute("aria-current", "true");
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
