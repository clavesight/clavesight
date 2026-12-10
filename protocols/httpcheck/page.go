package httpcheck

// This file finds redirects written into a web page rather than sent as
// an HTTP redirect. Two kinds are common on portals and VPN login pages:
//
//   - A meta refresh tag, which every browser obeys:
//     <meta http-equiv="refresh" content="0; url=/portal/">
//   - A line of JavaScript that sets the page's address, for example
//     window.location = "/portal/"  or  location.replace('/+CSCOE+/logon.html')
//
// The JavaScript is not run, which would need a whole browser. Instead
// the script blocks are searched for those common one-line forms, where
// the address is written out in quotes. An address built up from pieces
// (location = base + "/x") is not recognised, and is ignored rather than
// guessed. Only <script> blocks are searched, not onclick="..." and
// similar attributes, which run when a user clicks rather than straight
// away.

import (
	"regexp"
	"strings"
)

// The kinds of redirect, for Report.LocationSource.
const (
	SourceHTTP        = "http"
	SourceMetaRefresh = "meta-refresh"
	SourceJavaScript  = "javascript"
)

// maxPageBytes is how much of a page is read. Redirecting pages are tiny;
// a portal's real login page may be large, but its redirects, if any,
// come early.
const maxPageBytes = 256 * 1024

var (
	// metaTag finds every <meta ...> tag.
	metaTag = regexp.MustCompile(`(?is)<meta\b[^>]*>`)

	// refreshAttribute recognises http-equiv="refresh" (quotes optional).
	refreshAttribute = regexp.MustCompile(`(?i)http-equiv\s*=\s*["']?refresh\b`)

	// contentAttribute reads the content="..." attribute, in double
	// quotes, single quotes or none.
	contentAttribute = regexp.MustCompile(`(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

	// refreshURL reads the address from a refresh tag's content, such as
	// "0; url=/portal/" or "5;URL='https://example.com/'".
	refreshURL = regexp.MustCompile(`(?is)^\s*[\d.]*\s*[;,]?\s*url\s*=\s*["']?([^"'\s]+)`)

	// scriptBlock finds the text of every <script> block.
	scriptBlock = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)

	// The JavaScript forms recognised. The address is in double or single
	// quotes, and an assignment must end there (with ; or the end of the
	// line), so "location = 'a' + b" is not mistaken for a redirect.
	// "location ==" (a comparison) does not match, because the quote must
	// follow the single "=".
	scriptAssignment = regexp.MustCompile(`(?m)\b(?:(?:window|document|top|self|parent)\.)?location(?:\.href)?\s*=\s*(?:"([^"]*)"|'([^']*)')\s*(?:;|$|</|\})`)
	scriptCall       = regexp.MustCompile(`\b(?:(?:window|document|top|self|parent)\.)?location(?:\.href)?\.(?:replace|assign)\(\s*(?:"([^"]*)"|'([^']*)')\s*\)`)
)

// findPageRedirect looks for a redirect in a page. It returns the address
// (possibly only a path) and its kind, or "" and "" if there is none. A
// meta refresh is preferred to JavaScript, because it is certain.
func findPageRedirect(page string) (string, string) {
	for _, tag := range metaTag.FindAllString(page, -1) {
		if !refreshAttribute.MatchString(tag) {
			continue
		}
		content := firstGroup(contentAttribute.FindStringSubmatch(tag))
		if match := refreshURL.FindStringSubmatch(content); match != nil && usable(match[1]) {
			return match[1], SourceMetaRefresh
		}
		// A refresh tag without an address only reloads the same page.
	}

	for _, block := range scriptBlock.FindAllStringSubmatch(page, -1) {
		script := block[1]
		for _, pattern := range []*regexp.Regexp{scriptAssignment, scriptCall} {
			for _, match := range pattern.FindAllStringSubmatch(script, -1) {
				if target := firstGroup(match); usable(target) {
					return target, SourceJavaScript
				}
			}
		}
	}
	return "", ""
}

// firstGroup returns the first non-empty bracketed part of a regular
// expression match (the patterns above have one for each kind of quote).
func firstGroup(match []string) string {
	if match == nil {
		return ""
	}
	for _, group := range match[1:] {
		if group != "" {
			return group
		}
	}
	return ""
}

// usable says whether an address found in a page is a real address, not
// a placeholder such as "#" or "javascript:void(0)".
func usable(target string) bool {
	target = strings.TrimSpace(target)
	lower := strings.ToLower(target)
	return target != "" && !strings.HasPrefix(target, "#") &&
		!strings.HasPrefix(lower, "javascript:") && !strings.HasPrefix(lower, "about:")
}

// SourceText describes how a redirect was found, for the text report and
// the CBOM, for example "an HTTP redirect".
func SourceText(source string) string {
	switch source {
	case SourceHTTP:
		return "an HTTP redirect"
	case SourceMetaRefresh:
		return "a meta refresh tag in the page"
	case SourceJavaScript:
		return "JavaScript in the page (read, not run, so a well-founded guess)"
	}
	return source
}
