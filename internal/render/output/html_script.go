package output

// This file holds the one script of a report web page. It keeps long table
// cells short: a cell that wraps to more than cellLines lines is cut to that
// many, and a "more" button beside it opens the whole text in a popover (the
// same popover popup.go writes for lists). Only the browser knows how many
// lines a cell wraps to, as it depends on the window and the column, so this
// cannot be decided when the page is written.
//
// The script is fixed: it holds nothing from the scan, and copies a cell's
// nodes with cloneNode and writes text with textContent, never innerHTML.
// The page's Content-Security-Policy names the script by its hash
// (scriptHash), so it is the only script that can run, and text from a scan
// that got into the page could not add another. Without scripts (or with
// this one blocked) the page still shows every cell in full.
//
// A cell is measured when it is on screen, so the script runs again when a
// section opens (a closed one has no layout), when "Expand all sections and lists" is
// ticked and when the window changes size.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
)

// cellScript is the part of the script that shortens cells (the hash covers
// every byte of pageScript). Cells that already hold a button (a list in a popover,
// see popup.go) are left alone.
const cellScript = `
(function () {
  var LINES = 4, made = 0, timer;
  function lineHeight(el) {
    var lh = parseFloat(getComputedStyle(el).lineHeight);
    return lh > 0 ? lh : 18;
  }
  function limit(el) { return lineHeight(el) * (LINES + 0.5); }
  function heading(td) {
    var table = td.closest('table'), head = table && table.tHead;
    if (head && head.rows.length && head.rows[0].cells[td.cellIndex]) {
      return head.rows[0].cells[td.cellIndex].textContent;
    }
    var row = td.parentNode.cells && td.parentNode.cells[0];
    return row && row !== td ? row.textContent : 'Full text';
  }
  function button(cls, id, text) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = cls;
    b.setAttribute('popovertarget', id);
    b.textContent = text;
    return b;
  }
  function wrap(td) {
    var box = document.createElement('div'), id = 'cell-' + (++made);
    box.className = 'cell';
    while (td.firstChild) { box.appendChild(td.firstChild); }
    var more = button('more', id, '\u2261 more'), pop = document.createElement('div'),
        title = document.createElement('h3'), full = box.cloneNode(true), close = button('close', id, 'Close');
    more.hidden = true;
    pop.className = 'popup fromcell';
    pop.id = id;
    pop.setAttribute('popover', '');
    title.textContent = heading(td);
    close.setAttribute('popovertargetaction', 'hide');
    pop.appendChild(title);
    pop.appendChild(full);
    pop.appendChild(close);
    td.appendChild(box);
    td.appendChild(more);
    td.appendChild(pop);
    box.more = more;
    return box;
  }
  // run measures every cell, then changes the page, then measures again,
  // and so on. Reading a size after a change makes the browser lay the
  // whole page out again, so a read and a change for each cell in turn took
  // seconds on a big report; in batches the browser lays out once a batch.
  function run() {
    var cells = document.querySelectorAll('table:not(.overview table) td:not(.ref)'), tall = [], boxes = [], i, td;
    for (i = 0; i < cells.length; i++) {
      td = cells[i];
      if (td.box === undefined) {
        if (td.querySelector('.more, [popover]')) { td.box = null; continue; }
        var style = getComputedStyle(td), inner = td.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
        if (inner > limit(td)) { tall.push(td); }
      } else if (td.box) { boxes.push(td.box); }
    }
    for (i = 0; i < tall.length; i++) {
      tall[i].box = wrap(tall[i]);
      boxes.push(tall[i].box);
    }
    for (i = 0; i < boxes.length; i++) { boxes[i].classList.remove('clamped'); }
    var clamp = [];
    for (i = 0; i < boxes.length; i++) { clamp.push(boxes[i].offsetHeight > limit(boxes[i])); }
    for (i = 0; i < boxes.length; i++) {
      boxes[i].classList.toggle('clamped', clamp[i]);
      boxes[i].more.hidden = !clamp[i];
    }
  }
  function later() { clearTimeout(timer); timer = setTimeout(run, 150); }
  function soon() { requestAnimationFrame(run); }
  run();
  window.addEventListener('load', run);
  window.addEventListener('resize', later);
  document.addEventListener('toggle', soon, true);
  var all = document.getElementById('showall');
  if (all) { all.addEventListener('change', soon); }
})();
`

// pageScript is the script, between its <script> tags exactly: the one that
// shortens cells, then the overview's (overview.js) and the search of one
// report (search.js), each of which only does anything on a page that has
// its search box.
var pageScript = cellScript + overviewScript + searchScript + warningScript()

// scriptHash is the page script's SHA-256 hash, as the policy writes it.
var scriptHash = func() string {
	sum := sha256.Sum256([]byte(pageScript))
	return base64.StdEncoding.EncodeToString(sum[:])
}()

// searchScript is the search of one report (search.js).
//
//go:embed search.js
var searchScript string
