# Web pages and Markdown reports

Clavesight can write a report as a web page or as Markdown, to read in a
browser, send to a colleague or keep with your notes. This page says what each
one gives you and how the web page folds away so that a long report stays easy
to read.

## Reading a report

Both mark each verdict, and keep the word beside the mark:

| Verdict | Web page | Markdown |
| --- | --- | --- |
| recommended or protected | green | ✅ |
| acceptable or partly protected | amber | ⚠️ |
| **non-compliant** or **exposed** | red | ❌ |
| **unclassified** or **unknown** | red | ❓ |

The **report page** (`--format html`) is a single file with no links elsewhere, so it opens without a
server or an internet connection. It has one small script, which can do
nothing but shorten long table cells (see below), and the page tells the
browser to run that script and no other. It also helps you talk about
and print results:

- Every section has a number, and every row has a reference that starts with
  it: row 7 of section 4 is 4.7. With several targets, the target's number
  comes first: 2.4.7.
- It prints landscape, in colour, with column names repeated on each page.
- Long paths wrap at their folders, so tables fit the window. Paths, files and
  settings are in a monospace font, as are the commands, settings and files that
  Clavesight names in its own messages, so they stand out from the words
  around them.
- Every section folds away, and opening one closes the others, so you read a
  section at a time. A report starts with its first section open (the host
  report starts with all of them closed, and the contents links open the section
  they point to). Tick **Expand all
  sections and lists** to open every section, show every cut cell in full and
  write every list out in place.
- Every report starts the same way: its title, one line that says what it is
  of, when it was made and under which policy, and the other facts folded
  away under **Machine details**, **Scan details** or **Client details**. The
  answers (harvest now, decrypt later; the certificate or host key; overall)
  are boxes side by side, in the style of the totals at the top of the
  readiness report, which is the same page with its overview in it.
- A yellow warning under the title says to share the report with care, as it
  describes weaknesses. Its words change each time you open the page ("In the
  right hands, a fix list. In the wrong hands, a way in. Share with care."),
  to catch the eye of a reader who has stopped seeing it. `--warning fixed`
  keeps the usual words and `--warning off` leaves it out. Your own words
  (`--warning "Internal use only."`) are shown as plain text, always the
  same. A folded **How to read this report** explains the answers in the boxes.
- Below the boxes is a toolbar that stays at the top of the window as you
  scroll. Its search box hides every row, heading and section that does not
  hold the words you type, and opens the sections that do. A heading that
  matches keeps its whole table. The explanations behind **?** buttons are not
  searched. Its **Show** menu keeps the rows that need attention (any verdict
  that is not green) or the rows that are ready. Clearing the box and the menu
  puts the page back as it was.
- A report with more than four sections has a contents list under the
  toolbar. The readiness report's lists its tables.
- A page of several reports has one toolbar, with its overview. Each report is
  a card with a stripe on its left edge that gives its overall answer (red, amber
  or green), a title and a link back to the overview, and its own contents.
- A long list, such as the other copies of a file or the programs that use a
  library, is behind a button with the list's size. Click it to read the list
  in a window; click outside it, press Esc or choose **Close** to put it away.
- A message that needs more than a few words to explain has a small **?**
  button after it. Hover over it to read the explanation as a tooltip, or
  click it to read the explanation in a window. Text, Markdown and JSON
  reports give the short message alone.
- A table cell that wraps to more than four lines is cut to four, with a
  **≡ more** button that opens the whole text. The button appears and goes
  as you resize the window or open a section.
- Printing, and copying, give what is on screen, so tick **Expand all sections
  and lists** first to print or copy everything. Without it, a long list or
  cut cell prints as it appears, with its button.

The folding needs a recent browser (Chrome or Edge 120, Safari 17.2 or Firefox
130 and newer). In an older one the page shows every section and list at once,
which is longer but complete. With scripts turned off, long cells show in full. Text, Markdown and JSON reports are not folded.

In **Markdown**, everything taken from a server is escaped, so it cannot add
links, images or HTML. Commands, settings and files that Clavesight names are
in code spans, as on the web page.

The host report starts with a table of contents in both. With several targets
(`scan --targets`) or clients (`listen --count 0`), you get one document: an overview
first, then each report. See
[Scanning many servers](SERVERS.md#scanning-many-servers).

## Next

- [Reports and results](REPORTS.md): choose a format and keep the results file.
- [Scan this machine](HOST.md): the host report, which has the contents list.
