// Package privatefile makes new files that only their owner can read.
//
// Clavesight writes files that say what is weak on a machine: the results
// file, and the web pages and Markdown reports it saves. Another user who can
// read one learns what to attack. So these files are made private from the
// start, with no moment when others can open them:
//
//   - on Unix, with permissions 0600;
//   - on Windows, which ignores those bits and would give a new file its
//     folder's permissions (often readable by every user), with a permission
//     list of its own (create_windows.go).
//
// Under sudo or doas, a new file belongs to the person who ran it
// (invoker_other.go), who could not otherwise open their own report.
//
// To let others read such a file, change its permissions afterwards.
package privatefile
