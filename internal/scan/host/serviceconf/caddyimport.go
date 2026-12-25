package serviceconf

// "import" in a Caddyfile. Caddy puts the text of a piece, or of a file, where the line
// stands, and then goes by the result. The same is done here:
//
//	(site) {
//	    tls {
//	        curves {args[0]}
//	        {block}
//	    }
//	}
//	example.com {
//	    import site x25519 {
//	        protocols tls1.3
//	    }
//	}
//
// Tried 2026-12-25 with "caddy adapt" of 2.6, 2.7, 2.9 and 2.11.9. What an import hands over:
//
//   - words: "{args[0]}" is the first, inside a longer word too, "{args[:]}" is all of them
//     and "{args[1:]}", "{args[:1]}" and "{args[1:2]}" are some. "{args.0}" is the older way to
//     write the first. A piece that imports another has to hand on its own words. Caddy does
//     not start if one is missing.
//   - a block (from 2.9): "{block}" is all of it, and "{blocks.tls}" the part called "tls".
//
// A name is that of a piece if there is one, and otherwise of files, next to the file that
// imports them. Names are compared without their capitals, as the reader has lost them.

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// maxCaddyLines is the most lines imported into one Caddyfile. It is enough for
	// thousands of sites that share a piece, and stops pieces made to import each other
	// many times over.
	maxCaddyLines = 100000
	// maxCaddyHanded is the most text put in for "{args[0]}" and the like.
	maxCaddyHanded = 8 << 20
	// maxCaddyImports is how deep imports in imports are followed.
	maxCaddyImports = 16
)

// CaddyPlace is a line of a file.
type CaddyPlace struct {
	Path   string
	Number int
}

// CaddyLine is a line of a Caddyfile after its imports. Its Path and Number are where to
// change it: the line that handed over a word in it, or else its own.
type CaddyLine struct {
	PlacedLine
	// Own is the line of the block around it that it comes from: an "import", or the
	// line itself.
	Own CaddyPlace
}

// CaddyFile is a Caddyfile with its imports put in.
type CaddyFile struct {
	// Lines are in the order Caddy reads them. A piece that nothing imports comes last, in
	// a block of its own ("(name)").
	Lines []CaddyLine
	// Unsure says that not all imports could be followed: one has a name that is known
	// only when Caddy runs, or something imports itself.
	Unsure bool
}

// caddyNode is a line as written, with the lines of the block it opens.
type caddyNode struct {
	line  PlacedLine
	opens bool
	inner []*caddyNode
	end   *PlacedLine // the "}", if there is one
}

// caddyHanded is what an import hands to the text it puts in.
type caddyHanded struct {
	words  []string
	places []CaddyPlace // where each of the words is written
	block  []*caddyNode
	outer  *caddyHanded // what counts inside block, where that was written
}

// caddyImporter puts the imports in.
type caddyImporter struct {
	config *Config
	result CaddyFile
	pieces map[string][]*caddyNode // by name, "(name)"
	order  []*caddyNode            // the pieces, as found
	used   map[*caddyNode]bool
	files  map[string][]*caddyNode
	named  map[string][]string // the files that a name stands for, looked up once
	// active are the pieces and files being put in now.
	active  []string
	lines   int // how many more lines may be imported
	room    int // how much more text may be handed over
	blockID int
}

// ReadCaddy reads a Caddyfile and puts its imports in.
func ReadCaddy(config *Config) CaddyFile {
	c := &caddyImporter{config: config, pieces: map[string][]*caddyNode{}, used: map[*caddyNode]bool{},
		files: map[string][]*caddyNode{}, named: map[string][]string{}, lines: maxCaddyLines, room: maxCaddyHanded}
	c.active = []string{config.Main}
	c.put(c.file(config.Main), nil, nil, nil)
	unused := slices.DeleteFunc(slices.Clone(c.order), func(piece *caddyNode) bool { return c.used[piece] })
	for _, piece := range unused {
		c.active = []string{piece.line.Word}
		c.putBlock(piece, piece.line, nil, nil, nil)
	}
	return c.result
}

// file gives the lines of a file, which is read once.
func (c *caddyImporter) file(name string) []*caddyNode {
	nodes, known := c.files[name]
	if !known && len(c.files) < maxFiles {
		nodes = caddyNodes(newConfig(c.config.root, c.config.layout, name, path.Dir(name)).InOrder())
		c.files[name] = nodes
	}
	return nodes
}

// caddyNodes sorts lines by the block they are in.
func caddyNodes(lines []PlacedLine) []*caddyNode {
	top := &caddyNode{}
	open := []*caddyNode{top}
	for _, line := range lines {
		in := open[len(open)-1]
		opens, _, _, closes := blockMark(BlocksBraces, line.Word, line.Values)
		if closes {
			if len(open) > 1 {
				in.end = &line
				open = open[:len(open)-1]
			}
			continue
		}
		node := &caddyNode{line: line, opens: opens}
		in.inner = append(in.inner, node)
		if opens {
			open = append(open, node)
		}
	}
	return top.inner
}

// put adds these lines to a block (nil for the top of the file). handed is what the import
// that they come from hands over, and own its line in that block; both are nil for lines that
// are not imported.
func (c *caddyImporter) put(nodes []*caddyNode, in *Block, handed *caddyHanded, own *CaddyPlace) {
	if in == nil { // a piece can be used wherever it stands
		for _, node := range nodes {
			if node.opens && strings.HasPrefix(node.line.Word, "(") {
				c.pieces[node.line.Word] = append(c.pieces[node.line.Word], node)
				c.order = append(c.order, node)
			}
		}
	}
	for _, node := range nodes {
		if in == nil && node.opens && strings.HasPrefix(node.line.Word, "(") {
			continue
		}
		if len(c.active) > 1 {
			if c.lines--; c.lines < 0 {
				return
			}
		}
		if handed != nil && !node.opens && len(node.line.Values) == 0 {
			if name, is := strings.CutPrefix(node.line.Word, "{block"); is && c.putHanded(name, node, in, handed, own) {
				continue
			}
		}
		line, places, ok := c.fill(node.line, handed)
		switch {
		case !ok: // nothing is left of it
		case line.Word == "import" && len(line.Values) > 0:
			c.putImport(node, line, places, in, handed, own)
		case node.opens:
			c.putBlock(node, line, in, handed, own)
		default:
			c.add(line, in, own)
		}
	}
}

// add adds one line.
func (c *caddyImporter) add(line PlacedLine, in *Block, own *CaddyPlace) {
	line.Block = in
	at := CaddyPlace{line.Path, line.Number}
	if own != nil {
		at = *own
	}
	c.result.Lines = append(c.result.Lines, CaddyLine{PlacedLine: line, Own: at})
}

// putBlock adds a block with what is in it. line is its first line, with the words handed
// over put in. The "}" is kept, so that a site with nothing in it has a line.
func (c *caddyImporter) putBlock(node *caddyNode, line PlacedLine, in *Block, handed *caddyHanded, own *CaddyPlace) {
	c.add(line, in, own)
	_, name, args, _ := blockMark(BlocksBraces, line.Word, line.Values)
	if in != nil && depthOf(in) >= maxBlockDepth {
		return
	}
	c.blockID++
	block := &Block{ID: c.blockID, Name: name, Args: args, Parent: in}
	// The lines of a block are never the import's own, but its block's.
	c.put(node.inner, block, handed, nil)
	if node.end != nil {
		c.add(*node.end, block, nil)
	}
}

// putImport adds what an "import" line names.
func (c *caddyImporter) putImport(node *caddyNode, line PlacedLine, places []CaddyPlace, in *Block, handed *caddyHanded, own *CaddyPlace) {
	if node.opens {
		line.Values, places = line.Values[:len(line.Values)-1], places[:len(places)-1] // the "{"
	}
	if own == nil {
		own = &CaddyPlace{node.line.Path, node.line.Number}
	}
	if len(line.Values) == 0 {
		return
	}
	name := line.Values[0]
	if strings.Contains(name, "{") {
		c.result.Unsure = true
		c.add(line, in, own) // for what depends on knowing every line of a block
		return
	}
	hands := &caddyHanded{words: line.Values[1:], places: places[1:], block: node.inner, outer: handed}
	name = "(" + strings.ToLower(name) + ")"
	if pieces := c.pieces[name]; len(pieces) > 0 {
		for _, piece := range pieces {
			c.used[piece] = true
			c.within(name, func() { c.put(piece.inner, in, hands, own) })
		}
		return
	}
	folder := path.Dir(node.line.Path)
	files, known := c.named[folder+"\n"+line.Values[0]]
	if !known {
		beside := *c.config
		beside.Base = folder
		files = beside.Expand(line.Values[0])
		c.named[folder+"\n"+line.Values[0]] = files
	}
	for _, file := range files {
		c.within(file, func() { c.put(c.file(file), in, hands, own) })
	}
}

// putHanded adds the block that an import handed over, for "{block}", or a part of it, for
// "{blocks.name}". name is what follows "{block". It gives false for anything else.
func (c *caddyImporter) putHanded(name string, node *caddyNode, in *Block, handed *caddyHanded, own *CaddyPlace) bool {
	nodes := handed.block
	if name != "}" {
		part, named := strings.CutPrefix(name, "s.")
		part, closed := strings.CutSuffix(part, "}")
		if !named || !closed {
			return false
		}
		nodes = nil
		for _, one := range handed.block {
			switch {
			case one.line.Word != part:
			case one.opens:
				nodes = append(nodes, one.inner...)
			case len(one.line.Values) > 0: // the rest of the line
				rest := one.line
				rest.Word, rest.Values = strings.ToLower(rest.Values[0]), rest.Values[1:]
				nodes = append(nodes, &caddyNode{line: rest})
			}
		}
	}
	if own == nil {
		own = &CaddyPlace{node.line.Path, node.line.Number}
	}
	c.within("", func() { c.put(nodes, in, handed.outer, own) })
	return true
}

// within runs add while a piece or file is being put in ("" for a block that was handed
// over), unless it is being put in already, or is too deep.
func (c *caddyImporter) within(name string, add func()) {
	if name != "" && slices.Contains(c.active, name) {
		c.result.Unsure = true // Caddy does not start
		return
	}
	if len(c.active) > maxCaddyImports {
		return
	}
	c.active = append(c.active, name)
	add()
	c.active = c.active[:len(c.active)-1]
}

var (
	// caddyWord is where one word handed over goes: "{args[0]}" or "{args.0}".
	caddyWord = regexp.MustCompile(`\{args(?:\[(\d{1,4})\]|\.(\d{1,4}))\}`)
	// caddyWords is where several go: "{args[1:]}".
	caddyWords = regexp.MustCompile(`^\{args\[(\d{0,4}):(\d{0,4})\]\}$`)
)

// fill puts the words handed over in a line. The line then has the place of the first of
// them. places are those of each of its values. ok is false if nothing is left of the
// line. A word that is missing is left as it is written.
func (c *caddyImporter) fill(line PlacedLine, handed *caddyHanded) (filled PlacedLine, places []CaddyPlace, ok bool) {
	own := CaddyPlace{line.Path, line.Number}
	if handed == nil || !strings.Contains(line.Word+strings.Join(line.Values, " "), "{args") {
		return line, slices.Repeat([]CaddyPlace{own}, len(line.Values)), true
	}
	words, first := []string{}, own
	note := func(i int) { // which of the words handed over is put in
		c.room -= len(handed.words[i]) + 1
		if first == own {
			first = handed.places[i]
		}
	}
	for _, word := range append([]string{line.Word}, line.Values...) {
		if m := caddyWords.FindStringSubmatch(word); m != nil {
			from, to := 0, len(handed.words)
			if m[1] != "" {
				from, _ = strconv.Atoi(m[1])
			}
			if m[2] != "" {
				to, _ = strconv.Atoi(m[2])
			}
			for i := from; i < min(to, len(handed.words)) && c.room > 0; i++ {
				note(i)
				words, places = append(words, handed.words[i]), append(places, handed.places[i])
			}
			continue
		}
		at := own
		word = caddyWord.ReplaceAllStringFunc(word, func(text string) string {
			m := caddyWord.FindStringSubmatch(text)
			i, err := strconv.Atoi(m[1] + m[2])
			if err != nil || i >= len(handed.words) || c.room <= 0 {
				return text
			}
			note(i)
			at = handed.places[i]
			return handed.words[i]
		})
		words, places = append(words, word), append(places, at)
	}
	if len(words) == 0 {
		return line, nil, false
	}
	line.Word, line.Values = strings.ToLower(words[0]), words[1:]
	line.Path, line.Number = first.Path, first.Number
	return line, places[1:], true
}
