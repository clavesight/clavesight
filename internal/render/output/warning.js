// The warning at the top of a report page: when the page asks for it
// (data-random), swap the usual words for one of the others, chosen at random.
// The words come from the list below, which the program fills in when it
// writes the page. Text between ** ** is bold. Elements are built with
// createElement and textContent, so nothing here can add markup to the page.
(function () {
  var phrases = PHRASES;
  var boxes = document.querySelectorAll("div.warning[data-random] .words");
  for (var i = 0; i < boxes.length; i++) {
    var pieces = phrases[Math.floor(Math.random() * phrases.length)].split("**");
    var words = boxes[i];
    while (words.firstChild) { words.removeChild(words.firstChild); }
    for (var j = 0; j < pieces.length; j++) {
      if (pieces[j] === "") { continue; }
      var part = j % 2 === 1 ? document.createElement("strong") : document.createElement("span");
      part.textContent = pieces[j];
      words.appendChild(part);
    }
  }
})();
