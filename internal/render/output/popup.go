package output

// This file keeps long lists out of the way in a web page. A list over
// popupMin items (a file's other copies, the programs that use a library)
// is shown as a button with the list's name and its size; the list itself
// opens in a popover when the button is clicked. Plain text and Markdown
// have no such thing, so there the list is written out as before.
//
// A list is written into a cell as a mark, as a verdict is (verdict.go),
// but only for a web page: popupList decides, and for other formats it
// returns the plain words. The mark is made of private-use characters,
// which mean nothing in normal text. A scanned name that held them on
// purpose could at most make a button of its own text (every part of it is
// escaped); printable removes any left over, so they never reach the page.

import (
	"fmt"
	"html"
	"strings"
)

// The characters of a popup mark: start, between the label and the items
// and between items, end; and popupHere and popupSame, which stand for the
// popup's number until the page is finished (numberPopups): popupHere is
// the first of a popup's three places for it, which takes the next number,
// and popupSame the other two, which repeat it.
const (
	popupStart = "\uE003"
	popupSplit = "\uE004"
	popupEnd   = "\uE005"
	popupHere  = "\uE006"
	popupSame  = "\uE007"
	// popupHead starts an item that is not an item but the title of the
	// group of items after it, for a popup with two lists in it.
	popupHead = "\uE008"
)

// popupMin is how many items a list needs to be put in a popover.
const popupMin = 5

// popupList gives the cell text for a list. In a web page it is a button
// called label that opens the items, if there are more than popupMin or
// always is true (a list the cell would not show at all otherwise, such as
// the other copies of a file). In the other formats, or for a short list,
// it is plain: plain, which the caller writes as it would without
// popups.
func popupList(text *document, label string, items []string, always bool, plain string) string {
	if !text.html || len(items) == 0 || (len(items) <= popupMin && !always) {
		return plain
	}
	return popupStart + label + popupSplit + strings.Join(items, popupSplit) + popupEnd
}

// drawPopups draws the popup marks in value as buttons and popovers, and
// gives everything between them to plain, which draws it (verdicts and
// all). A mark with no end is dropped, its text kept.
func drawPopups(value string, plain func(string) string) string {
	var out strings.Builder
	for {
		before, rest, found := strings.Cut(value, popupStart)
		out.WriteString(plain(before))
		if !found {
			return out.String()
		}
		inside, after, closed := strings.Cut(rest, popupEnd)
		if !closed {
			out.WriteString(plain(rest))
			return out.String()
		}
		label, items, _ := strings.Cut(inside, popupSplit)
		out.WriteString(popupHTML(oneLine(label), strings.Split(items, popupSplit)))
		value = after
	}
}

// popupHTML is the button and the popover for one list. The popover
// is a <div> inside the cell, which a browser takes out of the page's
// layout and shows on top of it. Its id is popupHere or popupSame until numberPopups.
func popupHTML(label string, items []string) string {
	var out strings.Builder
	title := html.EscapeString(label)
	fmt.Fprintf(&out, `<button type="button" class="more" popovertarget="list-%[1]s" aria-label="Show: %[2]s" title="Show: %[2]s">&#8801; %[2]s</button>`, popupHere, title)
	fmt.Fprintf(&out, `<div popover id="list-%s" class="popup"><h3>%s</h3>`, popupSame, title)
	open := false // whether a <ul> is open
	for _, item := range items {
		if heading, isHead := strings.CutPrefix(item, popupHead); isHead {
			if open {
				out.WriteString("</ul>")
			}
			fmt.Fprintf(&out, "<h4>%s</h4><ul>", markExact(oneLine(heading), html.EscapeString))
			open = true
			continue
		}
		if !open {
			out.WriteString("<ul>")
			open = true
		}
		fmt.Fprintf(&out, "<li>%s</li>", markExact(oneLine(item), breakable))
	}
	if open {
		out.WriteString("</ul>")
	}
	fmt.Fprintf(&out, `<button type="button" class="close" popovertarget="list-%s" popovertargetaction="hide">Close</button></div>`, popupSame)
	return out.String()
}

// numberPopups gives each popup its own number, in the order they come, in
// place of popupHere and popupSame.
func numberPopups(page string) string {
	if !strings.ContainsAny(page, popupHere+popupSame) {
		return page
	}
	var out strings.Builder
	n := 0
	for _, r := range page {
		switch string(r) {
		case popupHere:
			n++
			fmt.Fprintf(&out, "%d", n)
		case popupSame:
			fmt.Fprintf(&out, "%d", n)
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
