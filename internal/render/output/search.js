// Searching and filtering one report: the search box and the Show menu in the
// toolbar at the top of a report page hide the table rows, headings and
// sections that do not match, and open the sections that do. It only hides
// and shows what is already in the page; nothing typed is written back into it.
//
// A row matches the search if it holds the words typed. Show picks the rows by
// their verdicts: "needs attention" is any row with a verdict that is not green
// (amber, red or unknown), "ready" any row whose verdicts are all green. A row
// with no verdict is shown by neither.
//
// A section's body is a flat run of headings, notes and tables, so it is
// cut into blocks, each starting at a heading (<h3> or <h4>). A block is
// shown if its own words (heading and notes) match the search, in which case
// all its rows that suit Show are shown, or if any of its rows match. A
// heading of a higher level stays when a block under it is shown, to say where
// the rows are.
(function () {
  var box = document.getElementById("page-search");
  if (!box) { return; }
  var show = document.getElementById("page-show");
  var message = document.getElementById("no-match");
  var count = document.querySelector(".toolbar .count");
  var sections = null;  // built on the first search: the page's sections and their blocks
  var saved = null;     // each section's open state and name before a search
  var total = 0;        // how many rows the report has

  // wordsOf is the text of a node as a reader sees it, without the
  // explanations behind the "?" buttons, which would match nearly everything.
  function wordsOf(node) {
    if (node.searchWords === undefined) {
      var words = "";
      node.childNodes.forEach(function (child) {
        if (child.nodeType === 3) { words += child.nodeValue + " "; }
        else if (child.nodeType === 1 && !child.classList.contains("tip")) { words += wordsOf(child) + " "; }
      });
      node.searchWords = words.toLowerCase();
    }
    return node.searchWords;
  }

  // levelOf is the worst verdict a row shows: "attention" if any is not green,
  // "ready" if all are green, "" if it has none.
  function levelOf(row) {
    if (row.verdictLevel === undefined) {
      if (row.querySelector(".fair, .bad, .unknown, .mark-fair, .mark-bad, .mark-unknown")) { row.verdictLevel = "attention"; }
      else if (row.querySelector(".good, .mark-good")) { row.verdictLevel = "ready"; }
      else { row.verdictLevel = ""; }
    }
    return row.verdictLevel;
  }

  function build() {
    sections = Array.from(document.querySelectorAll("details.section")).map(function (section) {
      var body = section.querySelector(":scope > div.section-body");
      var blocks = [], block = null;
      Array.from(body.children).forEach(function (item) {
        if (item.tagName === "H3" || item.tagName === "H4" || block === null) {
          block = { level: item.tagName === "H3" ? 3 : item.tagName === "H4" ? 4 : 2, items: [], tables: [], notes: [], rows: [] };
          blocks.push(block);
        }
        block.items.push(item);
        if (item.tagName === "TABLE") {
          block.tables.push(item);
          item.querySelectorAll("tr").forEach(function (row) {
            if (!row.closest("thead")) { block.rows.push(row); total++; }
          });
        } else {
          block.notes.push(item);
        }
      });
      return { element: section, title: section.querySelector("summary"), body: body, blocks: blocks };
    });
  }

  // search shows what suits the words and Show, and says how many rows.
  function search(words, level) {
    var rows = 0, any = false;
    sections.forEach(function (section) {
      var wholeSection = words !== "" && wordsOf(section.title).includes(words);
      section.blocks.forEach(function (block) {
        var own = wholeSection || words === "" || block.notes.some(function (note) { return wordsOf(note).includes(words); });
        var matched = false;
        block.rows.forEach(function (row) {
          row.hidden = !((own || wordsOf(row).includes(words)) && (level === "" || levelOf(row) === level));
          matched = matched || !row.hidden;
          if (!row.hidden) { rows++; }
        });
        // A block with no rows is only its words, which Show has nothing to say about.
        block.shown = block.rows.length > 0 ? matched : (level === "" && own);
      });
      // A heading stays when a block of a lower level under it is shown.
      section.blocks.forEach(function (block, i) {
        for (var j = i + 1; !block.shown && j < section.blocks.length && section.blocks[j].level > block.level; j++) {
          block.shown = section.blocks[j].shown;
        }
        block.items.forEach(function (item) { item.hidden = !block.shown; });
        block.tables.forEach(function (table) { table.hidden = !block.shown; });
      });
      var shown = section.blocks.some(function (block) { return block.shown; }) || (wholeSection && level === "");
      section.element.hidden = !shown;
      if (shown) { section.element.open = true; }
      any = any || shown;
    });
    return { any: any, rows: rows };
  }

  // clear puts the page back as it was.
  function clear() {
    sections.forEach(function (section, i) {
      section.blocks.forEach(function (block) {
        block.items.forEach(function (item) { item.hidden = false; });
        block.rows.forEach(function (row) { row.hidden = false; });
      });
      section.element.hidden = false;
      if (saved) {
        section.element.open = saved[i].open;
        if (saved[i].name !== null) { section.element.setAttribute("name", saved[i].name); }
      }
    });
    saved = null;
  }

  // The sections of a report are one group of which a browser keeps one
  // open, so the group's name is taken off while a search has several open.
  function remember() {
    saved = sections.map(function (section) {
      var name = section.element.getAttribute("name");
      section.element.removeAttribute("name");
      return { open: section.element.open, name: name };
    });
  }

  function apply() {
    var words = box.value.trim().toLowerCase();
    var level = show ? show.value : "";
    if (sections === null) { build(); }
    if (words === "" && level === "") {
      clear();
      if (message) { message.hidden = true; }
      if (count) { count.textContent = ""; }
      updateContents();
      return;
    }
    if (saved === null) { remember(); }
    var found = search(words, level);
    if (message) { message.hidden = found.any; }
    if (count) { count.textContent = found.rows + " of " + total + " rows"; }
    updateContents();
  }
  box.addEventListener("input", apply);
  if (show) { show.addEventListener("change", apply); }

  // The contents list keeps only the sections shown.
  function updateContents() {
    document.querySelectorAll("nav.contents li").forEach(function (item) {
      var link = item.querySelector('a[href^="#section-"]');
      var target = link && document.getElementById(link.getAttribute("href").slice(1));
      var section = target && target.closest("details.section");
      item.hidden = section ? section.hidden : false;
    });
  }
})();
