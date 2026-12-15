// Package httpreport is what the HTTPS request made after a TLS scan found
// (Report): whether the server redirects visitors, where to, and whether it
// advertises HTTP/3. The httpcheck package fills it in, and the scanner
// package adds what was done about the redirect; the reports and the CBOM
// read it, without depending on either.
package httpreport
