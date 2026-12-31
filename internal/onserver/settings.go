package onserver

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// The settings of web servers are read to offer what is there, and for nothing else:
// a person picks one, and what is picked is looked at like any other file.

// use is a certificate the settings of a program name. Without a key, it is in the
// certificate's file. chain is another file they name for those that lead to its root.
type use struct{ certificate, key, chain string }

// block collects the files one block of settings names.
type block struct {
	certificates, keys []string
	chain              string
}

// uses pairs them in the order they were named. A key that is missing is in the
// certificate's own file, where together says that this can be.
func (b block) uses(together bool) []use {
	var out []use
	for i, c := range b.certificates {
		switch {
		case i < len(b.keys):
			if b.keys[i] != "" {
				out = append(out, use{c, b.keys[i], b.chain})
			}
		case together:
			out = append(out, use{c, "", b.chain})
		}
	}
	return out
}

// from makes file absolute, as the program does. One that is worked out while the
// program runs, or that is no file, is "".
func from(dir, file string) string {
	if file == "" || strings.ContainsAny(file, "$:") {
		return ""
	}
	if !path.IsAbs(file) {
		file = path.Join(dir, file)
	}
	return path.Clean(file)
}

var nginxFile = regexp.MustCompile(`(?m)^# configuration file (/.*):\r?$`)

// nginxUses reads what nginx -T writes: each file of its settings, one after another.
func nginxUses(dump string) []use {
	at := nginxFile.FindAllStringSubmatchIndex(dump, -1)
	if len(at) == 0 {
		return nil
	}
	dir := path.Dir(dump[at[0][2]:at[0][3]])
	var out []use
	for i, m := range at {
		end := len(dump)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		blocks := []block{{}}
		var words []string
		for word, mark := range nginxWords(dump[m[1]:end]) {
			if mark == 0 {
				words = append(words, word)
				continue
			}
			here := &blocks[len(blocks)-1]
			switch {
			case mark == '{':
				blocks = append(blocks, block{})
			case mark == '}':
				if len(blocks) > 1 {
					out = append(out, here.uses(false)...)
					blocks = blocks[:len(blocks)-1]
				}
			case len(words) == 2 && words[0] == "ssl_certificate":
				here.certificates = append(here.certificates, from(dir, words[1]))
			case len(words) == 2 && words[0] == "ssl_certificate_key":
				here.keys = append(here.keys, from(dir, words[1]))
			}
			words = nil
		}
		for _, b := range blocks {
			out = append(out, b.uses(false)...)
		}
	}
	return tidy(out)
}

// nginxWords are the words of a file, and between them the marks ; { and } that end a
// line of settings.
func nginxWords(text string) func(yield func(string, byte) bool) {
	return func(yield func(string, byte) bool) {
		for i := 0; i < len(text); {
			switch c := text[i]; {
			case strings.IndexByte(" \t\r\n", c) >= 0:
				i++
			case c == '#':
				for i < len(text) && text[i] != '\n' {
					i++
				}
			case c == ';' || c == '{' || c == '}':
				i++
				if !yield("", c) {
					return
				}
			default:
				var word strings.Builder
				quote := byte(0)
				if c == '"' || c == '\'' {
					quote = c
					i++
				}
				for ; i < len(text); i++ {
					c := text[i]
					if quote != 0 && c == quote {
						i++
						break
					}
					if quote == 0 && strings.IndexByte(" \t\r\n;{}", c) >= 0 && !(c == '{' && text[i-1] == '$') {
						break
					}
					if c == '\\' && i+1 < len(text) {
						i++
						c = text[i]
					}
					word.WriteByte(c)
				}
				if !yield(word.String(), 0) {
					return
				}
			}
		}
	}
}

var apacheFile = regexp.MustCompile(`(?m)^\s*\((?:\*|\d+)\)\s+(/.*?)\r?$`)

// apacheFiles are the files of settings that apache2ctl -D DUMP_INCLUDES names.
func apacheFiles(dump string) []string {
	var out []string
	for _, m := range apacheFile.FindAllStringSubmatch(dump, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// apacheUses reads one file of Apache's settings. dir is where they are.
func apacheUses(dir, text string) []use {
	var out []use
	var here block
	inside, all := false, "" // what stands outside of a website is for all of them
	for line := range strings.Lines(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\\\n", " ")) {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		switch strings.ToLower(words[0]) {
		case "<virtualhost", "</virtualhost>":
			out = append(out, here.uses(true)...)
			here, inside = block{}, words[0][1] != '/'
		case "sslcertificatechainfile":
			if here.chain = from(dir, one(words)); here.chain == "" {
				here.chain = "?" // there is one all the same
			}
			if !inside {
				all = here.chain
			}
		case "sslcertificatefile":
			here.certificates = append(here.certificates, from(dir, one(words)))
		case "sslcertificatekeyfile":
			here.keys = append(here.keys, from(dir, one(words)))
		}
	}
	out = append(out, here.uses(true)...)
	for i := range out {
		if out[i].chain == "" {
			out[i].chain = all
		}
	}
	return tidy(out)
}

// one is the only value of a line, or "".
func one(words []string) string {
	if len(words) != 2 {
		return ""
	}
	return strings.Trim(words[1], `"'`)
}

// haproxyUses reads the settings of HAProxy. What it returns may be folders, whose
// every file is a certificate with its key.
func haproxyUses(text string) []use {
	dir := "/etc/haproxy"
	var out []use
	for line := range strings.Lines(text) {
		words := strings.Fields(line)
		if at := slices.IndexFunc(words, func(w string) bool { return strings.HasPrefix(w, "#") }); at >= 0 {
			words = words[:at]
		}
		if len(words) == 2 && words[0] == "crt-base" {
			dir = strings.Trim(words[1], `"'`)
		}
		if len(words) == 0 || words[0] != "bind" {
			continue
		}
		for i, word := range words[:len(words)-1] {
			if word == "crt" {
				out = append(out, use{certificate: from(dir, strings.Trim(words[i+1], `"'`))})
			}
		}
	}
	return tidy(out)
}

// tidy leaves each pair once, and none with a file that is not known.
func tidy(all []use) []use {
	var out []use
	for _, u := range all {
		if u.key == u.certificate {
			u.key = ""
		}
		if u.certificate != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}
