# Web pages and Markdown reports

Clavesight can write a report as a web page or as Markdown, to read in a
browser, send to a colleague or keep with your notes. This page says what each
one gives you and how the web page folds away so that a long report stays easy
to read.

## Contents

- [Reading a report](#reading-a-report)
- [Next](#next)

## Reading a report

Both mark each verdict, and keep the word beside the mark:

| Verdict | Web page | Markdown |
| --- | --- | --- |
| compliant, *PQ only*, *PQ with fallback* or *Ready* | green | ✅ |
| compliant with a reason, *Classical preferred*, *PQ in some software*, *Classical* or *Certificate not ready* | amber | ⚠️ |
| **non-compliant**, *No PQ* or *Encryption optional* | red | ❌ |
| not covered, or *Unknown* | grey | ❓ |

*Key exchange not ready* is amber if some post-quantum is there, and red if not.

The **report page** (`--format html`) is a single file with no links elsewhere, so it opens without a
server or an internet connection. It has one small script, which only shortens long table cells (see below), and
the page lets the browser run no other. It also helps you talk about
and print results:

- Every section has a number, and every row has a reference that starts with
  it: row 7 of section 4 is 4.7. With several targets, the target's number
  comes first: 2.4.7.
- A report on a server or client is in three parts. **Findings** says what
  follows the policy and what does not, **Details** holds everything behind
  those findings, and **Notes and problems** says what else to know about the
  scan. The first and last have a tinted background, so the outcome stands out
  from the detail. A machine's report has no **Findings** part, because each
  finding is in the details, beside the software or key it is about.
- It prints landscape, in colour, with column names repeated on each page.
- Long paths wrap at their folders, so tables fit the window. Paths, files and
  settings are in a monospace font, as are the commands, settings and files that
  Clavesight names in its own messages, so they stand out from the words
  around them.
- The exact name of an algorithm, as you would type it in a settings file
  (`aes256-gcm@openssh.com`, `X25519MLKEM768`), is in that font too. A general
  name, such as AES-256, is in the ordinary font.
- Every section folds away, and opening one closes the others, so you read a
  section at a time. A report starts with its first section open (the host
  report starts with all of them closed, and the contents links open the section
  they point to). Tick **Expand all
  sections and lists** to open every section, show every cut cell in full and
  write every list out in place.
- Every report starts the same way: its title, one line that says what it is
  of and when it was made, the policy that judged it, and the other facts folded
  away under **Machine details**, **Scan details** or **Client details**. The
  answers (key exchange; the certificate or host key; PQ readiness)
  are boxes side by side, in the style of the totals at the top of the
  readiness report, which is the same page with its overview in it.
- A yellow warning at the very top says to share the report with care. Its
  words change each time you open the page ("In the right hands, a fix list.
  In the wrong hands, a way in. Share with care."). `--warning fixed` keeps
  the usual words, `--warning off` leaves it out, and your own words
  (`--warning "Internal use only."`) are shown as plain text. Text and
  Markdown reports have it too, always in the usual or your own words. A folded **How to read this report** lists the answers in the boxes and what each means.
- Below the boxes is a toolbar that stays at the top of the window as you
  scroll. Its search box hides every row, heading and section that does not
  hold the words you type, and opens the sections that do. A heading that
  matches keeps its whole table. The explanations behind **?** buttons are not
  searched. Its **Show** menu keeps the rows that need attention (any verdict
  that is not green) or the rows that are ready. Clearing the box and the menu
  puts the page back as it was.
- A report with more than four sections has a contents list under the
  toolbar. The readiness report's lists its sections.
- The readiness report's servers, machines, container images and clients are
  sections that fold away too, with the number of each in the heading. A search or
  a menu opens the sections that have a match and hides the rest.
- A page of several reports has one toolbar, with its overview. Each report is
  a card with a stripe on its left edge that gives its PQ readiness (red, amber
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

Headings and column names are in sentence case on the web page and in Markdown.
Plain text has them in capitals, as it has no other way to mark a heading.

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
