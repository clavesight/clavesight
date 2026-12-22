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
