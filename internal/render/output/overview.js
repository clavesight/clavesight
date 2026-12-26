// Filtering: hide the rows that do not match the search box and menus.
// Only the tables of the overview have a search box, so only they are
// filtered.
(function () {
  var search = document.getElementById("search");
  if (!search) { return; }
  // levelOf is what a row's answers say: "attention" if any is not green (the
  // overview's yes), "ready" if all are, "" if it has none.
  function levelOf(row) {
    if (row.querySelector(".no, .partly, .unknown")) { return "attention"; }
    return row.querySelector(".yes") ? "ready" : "";
  }

  // The overview's sections (Servers, Machines ...) are one group, of which a
  // browser keeps one open. While something is filtered, every section with a
  // row to show is open, and one with none is hidden, with its line of the
  // contents. Afterwards they are put back as they were.
  var sections = Array.from(document.querySelectorAll(".overview details.section"));
  var count = document.querySelector(".overview .toolbar .count");
  var saved = null;
  // menus says that a menu is filtering, and text is what is searched for: a
  // section with no table (Not scanned) has only its words to go by.
  function arrange(menus, text) {
    var filtering = menus || text !== "";
    if (filtering && saved === null) {
      saved = sections.map(function (section) {
        var name = section.getAttribute("name");
        section.removeAttribute("name");
        return { open: section.open, name: name };
      });
    }
    var shown = 0, total = 0;
    sections.forEach(function (section, i) {
      var rows = Array.from(section.querySelectorAll(".scroll > table > tbody > tr"));
      var matching = rows.filter(function (row) { return !row.hidden; }).length;
      shown += matching;
      total += rows.length;
      if (rows.length === 0 && !menus && section.textContent.toLowerCase().includes(text)) { matching = 1; }
      section.hidden = filtering && matching === 0;
      if (filtering) { section.open = matching > 0; }
      else if (saved !== null) {
        section.open = saved[i].open;
        section.setAttribute("name", saved[i].name);
      }
      var link = document.querySelector('.overview nav.contents a[href="#' + section.querySelector(".section-body").id + '"]');
      if (link) { link.parentNode.hidden = section.hidden; }
    });
    if (!filtering) { saved = null; }
    if (count) { count.textContent = filtering ? shown + " of " + total + " rows" : ""; }
  }

  function filter() {
    var text = search.value.toLowerCase();
    var keyExchange = document.getElementById("key-exchange").value;
    var overall = document.getElementById("overall").value;
    var siteMenu = document.getElementById("site");
    var site = siteMenu ? siteMenu.value : "";
    var shown = {};  // the reports that a row still showing links to
    var level = document.getElementById("show").value;
    document.querySelectorAll(".overview .scroll > table > tbody > tr").forEach(function (row) {
      row.hidden = !row.textContent.toLowerCase().includes(text) ||
        (level !== "" && levelOf(row) !== level) ||
        (keyExchange !== "" && row.dataset.keyExchange !== keyExchange) ||
        (overall !== "" && row.dataset.overall !== overall) ||
        (site !== "" && row.dataset.site !== site);
      var link = row.querySelector('a[href^="#part-"]');
      if (link && !row.hidden) { shown[link.getAttribute("href").slice(6)] = true; }
    });
    arrange(level !== "" || keyExchange !== "" || overall !== "" || site !== "", text);
    // On a page with the reports after the overview, a report goes with its row.
    document.querySelectorAll("div.report").forEach(function (report) {
      report.hidden = !shown[report.dataset.part];
    });
  }
  document.querySelectorAll(".overview .toolbar input, .overview .toolbar select").forEach(function (box) {
    box.addEventListener("input", filter);
  });

  // Sorting: click a column heading; click again to reverse.
  document.querySelectorAll(".overview th button").forEach(function (button) {
    button.addEventListener("click", function () {
      var heading = button.parentNode;
      var table = heading.closest("table");
      var column = heading.cellIndex;
      var down = heading.getAttribute("aria-sort") === "ascending";
      table.querySelectorAll("th").forEach(function (th) { th.removeAttribute("aria-sort"); });
      heading.setAttribute("aria-sort", down ? "descending" : "ascending");
      var body = table.tBodies[0];
      // A cell that the page's other script has shortened keeps its text in
      // a box; the rest is its button and popover.
      var value = function (row) {
        var cell = row.cells[column];
        var box = cell.querySelector(":scope > div.cell");
        return cell.dataset.sort || (box || cell).textContent.trim();
      };
      Array.from(body.rows)
        .sort(function (a, b) { return value(a).localeCompare(value(b), undefined, { numeric: true }) * (down ? -1 : 1); })
        .forEach(function (row) { body.appendChild(row); });
    });
  });
})();
