package ingest

import (
	"fmt"
	"html"
	"strings"

	"github.com/peter061112/gag/pkg/security/redactor"
)

// HTMLToMarkdown converts HTML into clean Markdown using only the Go standard
// library. It strips <script>, <style>, <noscript>, <nav>, <footer>, <iframe>,
// <svg>, <template>, comments, and hidden elements while preserving headings,
// paragraphs, lists, code blocks, links, emphasis, and tables.
func HTMLToMarkdown(rawHTML string) (markdown string, title string) {
	c := &htmlConverter{
		listStack: make([]listFrame, 0, 4),
	}
	c.parse(rawHTML)
	return normalizeMarkdown(c.out.String()), strings.TrimSpace(c.title.String())
}

type listFrame struct {
	ordered bool
	index   int
}

type htmlConverter struct {
	out   strings.Builder
	title strings.Builder

	inTitle bool
	inHead  bool
	inPre   bool
	inCode  bool

	// skipTag tracks raw-text elements (script, style, noscript, etc.) or hidden subtrees.
	skipDepth int
	skipTag   string

	// Link tracking.
	inLink    bool
	linkHref  string
	linkLabel strings.Builder

	// List tracking.
	listStack []listFrame

	// Table tracking.
	inTable     bool
	inCell      bool
	cellBuf     strings.Builder
	currentRow  []string
	tableRows   [][]string
	rowHasTH    bool
	headerRowIx int
}

var rawSkipTags = map[string]bool{
	"script":   true,
	"style":    true,
	"noscript": true,
	"template": true,
	"iframe":   true,
	"svg":      true,
}

var noiseContainerTags = map[string]bool{
	"nav":    true,
	"footer": true,
}

var voidHTMLTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

func (c *htmlConverter) parse(s string) {
	n := len(s)
	i := 0
	for i < n {
		lt := strings.IndexByte(s[i:], '<')
		if lt < 0 {
			c.handleText(s[i:])
			break
		}
		if lt > 0 {
			c.handleText(s[i : i+lt])
		}
		pos := i + lt

		// HTML comment: <!-- ... -->
		if strings.HasPrefix(s[pos:], "<!--") {
			end := strings.Index(s[pos+4:], "-->")
			if end < 0 {
				break
			}
			i = pos + 4 + end + 3
			continue
		}

		// CDATA or DOCTYPE / declaration: <!...> or <?...>
		if pos+1 < n && (s[pos+1] == '!' || s[pos+1] == '?') {
			end := strings.IndexByte(s[pos+1:], '>')
			if end < 0 {
				break
			}
			i = pos + 1 + end + 1
			continue
		}

		// Literal '<' not followed by an ASCII tag start char ('/', '!', '?', or letter).
		if pos+1 >= n || !isHTMLTagStart(s[pos+1]) {
			c.handleText(s[pos : pos+1])
			i = pos + 1
			continue
		}

		// Scan end of tag respecting single/double quoted attribute values.
		tagEnd := findTagEnd(s, pos+1)
		if tagEnd < 0 {
			// Literal '<' without closing '>'.
			c.handleText(s[pos : pos+1])
			i = pos + 1
			continue
		}

		tagBody := strings.TrimSpace(s[pos+1 : tagEnd])
		i = tagEnd + 1
		if tagBody == "" {
			continue
		}

		isClose := false
		if tagBody[0] == '/' {
			isClose = true
			tagBody = strings.TrimSpace(tagBody[1:])
		}
		selfClosing := false
		if !isClose && strings.HasSuffix(tagBody, "/") {
			selfClosing = true
			tagBody = strings.TrimSpace(tagBody[:len(tagBody)-1])
		}

		tagName, attrStr := splitTagNameAttrs(tagBody)
		if tagName == "" {
			continue
		}

		// If skipping a raw-text tag (script/style/noscript/iframe/svg/template),
		// ignore everything until its matching close tag.
		if c.skipDepth > 0 && rawSkipTags[c.skipTag] {
			if isClose && tagName == c.skipTag {
				c.skipDepth--
				if c.skipDepth == 0 {
					c.skipTag = ""
				}
			}
			continue
		}

		// If skipping a noise/hidden container subtree, track nesting of the same tag.
		if c.skipDepth > 0 {
			if tagName == c.skipTag {
				if isClose {
					c.skipDepth--
					if c.skipDepth == 0 {
						c.skipTag = ""
					}
				} else if !selfClosing && !voidHTMLTags[tagName] {
					c.skipDepth++
				}
			}
			continue
		}

		if isClose {
			c.handleCloseTag(tagName)
		} else {
			attrs := parseHTMLAttrs(attrStr)
			c.handleOpenTag(tagName, attrs, selfClosing || voidHTMLTags[tagName])
		}
	}
	// Flush any unclosed table gracefully.
	if c.inTable {
		c.flushTable()
	}
}

func findTagEnd(s string, start int) int {
	var quote byte
	for j := start; j < len(s); j++ {
		ch := s[j]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '>' {
			return j
		}
	}
	return -1
}

func splitTagNameAttrs(body string) (string, string) {
	idx := strings.IndexAny(body, " \t\r\n/")
	if idx < 0 {
		return strings.ToLower(body), ""
	}
	return strings.ToLower(body[:idx]), strings.TrimSpace(body[idx+1:])
}

func parseHTMLAttrs(attrStr string) map[string]string {
	if attrStr == "" {
		return nil
	}
	attrs := make(map[string]string)
	i := 0
	n := len(attrStr)
	for i < n {
		for i < n && isASCIIWhitespace(attrStr[i]) {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && !isASCIIWhitespace(attrStr[i]) && attrStr[i] != '=' {
			i++
		}
		key := strings.ToLower(attrStr[kStart:i])
		if key == "" {
			i++
			continue
		}
		for i < n && isASCIIWhitespace(attrStr[i]) {
			i++
		}
		val := ""
		if i < n && attrStr[i] == '=' {
			i++
			for i < n && isASCIIWhitespace(attrStr[i]) {
				i++
			}
			if i < n && (attrStr[i] == '"' || attrStr[i] == '\'') {
				q := attrStr[i]
				i++
				vStart := i
				for i < n && attrStr[i] != q {
					i++
				}
				val = attrStr[vStart:i]
				if i < n {
					i++
				}
			} else {
				vStart := i
				for i < n && !isASCIIWhitespace(attrStr[i]) {
					i++
				}
				val = attrStr[vStart:i]
			}
		}
		attrs[key] = html.UnescapeString(val)
	}
	return attrs
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func isHTMLTagStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '/' || b == '!' || b == '?'
}

func isHiddenElement(attrs map[string]string) bool {
	if len(attrs) == 0 {
		return false
	}
	if _, ok := attrs["hidden"]; ok {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(attrs["aria-hidden"]), "true") {
		return true
	}
	if style, ok := attrs["style"]; ok {
		compact := strings.ToLower(strings.ReplaceAll(style, " ", ""))
		if strings.Contains(compact, "display:none") || strings.Contains(compact, "visibility:hidden") {
			return true
		}
	}
	return false
}

func (c *htmlConverter) handleOpenTag(tag string, attrs map[string]string, voidOrSelfClosing bool) {
	if rawSkipTags[tag] {
		if !voidOrSelfClosing {
			c.skipDepth = 1
			c.skipTag = tag
		}
		return
	}
	if noiseContainerTags[tag] || isHiddenElement(attrs) {
		if !voidOrSelfClosing {
			c.skipDepth = 1
			c.skipTag = tag
		}
		return
	}

	switch tag {
	case "head":
		c.inHead = true
	case "title":
		c.inTitle = true
	case "h1", "h2", "h3", "h4", "h5", "h6":
		c.ensureBlankLine()
		level := int(tag[1] - '0')
		c.writeText(strings.Repeat("#", level) + " ")
	case "p", "div", "section", "article", "main", "header":
		if !strings.HasSuffix(c.out.String(), "> ") {
			c.ensureBlankLine()
		}
	case "br":
		if c.inCell {
			c.cellBuf.WriteByte(' ')
		} else {
			c.writeText("\n")
		}
	case "hr":
		c.ensureBlankLine()
		c.writeText("---\n\n")
	case "blockquote":
		c.ensureBlankLine()
		c.writeText("> ")
	case "ul":
		c.ensureNewline()
		c.listStack = append(c.listStack, listFrame{ordered: false})
	case "ol":
		c.ensureNewline()
		c.listStack = append(c.listStack, listFrame{ordered: true})
	case "li":
		c.ensureNewline()
		depth := len(c.listStack) - 1
		if depth < 0 {
			depth = 0
		}
		indent := strings.Repeat("  ", depth)
		if len(c.listStack) > 0 && c.listStack[len(c.listStack)-1].ordered {
			c.listStack[len(c.listStack)-1].index++
			c.writeText(fmt.Sprintf("%s%d. ", indent, c.listStack[len(c.listStack)-1].index))
		} else {
			c.writeText(indent + "- ")
		}
	case "pre":
		c.ensureBlankLine()
		c.inPre = true
		c.writeText("```\n")
	case "code":
		if !c.inPre {
			c.inCode = true
			c.writeText("`")
		}
	case "strong", "b":
		c.writeText("**")
	case "em", "i":
		c.writeText("*")
	case "a":
		href := strings.TrimSpace(attrs["href"])
		c.inLink = true
		c.linkHref = href
		c.linkLabel.Reset()
	case "table":
		c.ensureBlankLine()
		c.inTable = true
		c.tableRows = nil
		c.currentRow = nil
		c.headerRowIx = -1
	case "tr":
		if c.inTable {
			c.currentRow = nil
			c.rowHasTH = false
		}
	case "th", "td":
		if c.inTable {
			c.inCell = true
			c.cellBuf.Reset()
			if tag == "th" {
				c.rowHasTH = true
			}
		}
	}
}

func (c *htmlConverter) handleCloseTag(tag string) {
	switch tag {
	case "head":
		c.inHead = false
	case "title":
		c.inTitle = false
	case "h1", "h2", "h3", "h4", "h5", "h6", "p", "div", "section", "article", "main", "header", "blockquote":
		c.ensureBlankLine()
	case "ul", "ol":
		if len(c.listStack) > 0 {
			c.listStack = c.listStack[:len(c.listStack)-1]
		}
		c.ensureBlankLine()
	case "li":
		c.ensureNewline()
	case "pre":
		if c.inPre {
			if !strings.HasSuffix(c.out.String(), "\n") {
				c.out.WriteByte('\n')
			}
			c.out.WriteString("```\n\n")
			c.inPre = false
		}
	case "code":
		if c.inCode {
			c.writeText("`")
			c.inCode = false
		}
	case "strong", "b":
		c.writeText("**")
	case "em", "i":
		c.writeText("*")
	case "a":
		if c.inLink {
			label := strings.TrimSpace(c.linkLabel.String())
			href := c.linkHref
			c.inLink = false
			c.linkHref = ""
			c.linkLabel.Reset()
			if label == "" {
				label = href
			}
			if isSafeMarkdownHref(href) && label != "" {
				c.writeText("[" + label + "](" + href + ")")
			} else if label != "" {
				c.writeText(label)
			}
		}
	case "th", "td":
		if c.inTable && c.inCell {
			cell := strings.TrimSpace(collapseSpaces(c.cellBuf.String()))
			cell = strings.ReplaceAll(cell, "|", `\|`)
			c.currentRow = append(c.currentRow, cell)
			c.inCell = false
			c.cellBuf.Reset()
		}
	case "tr":
		if c.inTable && len(c.currentRow) > 0 {
			if c.rowHasTH && c.headerRowIx < 0 {
				c.headerRowIx = len(c.tableRows)
			}
			c.tableRows = append(c.tableRows, c.currentRow)
			c.currentRow = nil
			c.rowHasTH = false
		}
	case "table":
		if c.inTable {
			c.flushTable()
		}
	}
}

func (c *htmlConverter) handleText(raw string) {
	if c.skipDepth > 0 {
		return
	}
	unescaped := html.UnescapeString(raw)
	if c.inTitle {
		c.title.WriteString(unescaped)
		return
	}
	if c.inHead {
		return
	}
	if c.inPre {
		c.out.WriteString(unescaped)
		return
	}
	cleaned := collapseSpaces(unescaped)
	if cleaned == "" {
		return
	}
	c.writeText(cleaned)
}

func (c *htmlConverter) writeText(s string) {
	if c.inLink {
		c.linkLabel.WriteString(s)
		return
	}
	if c.inCell {
		if c.cellBuf.Len() > 0 && !strings.HasSuffix(c.cellBuf.String(), " ") && !strings.HasPrefix(s, " ") {
			c.cellBuf.WriteByte(' ')
		}
		c.cellBuf.WriteString(s)
		return
	}
	if s == " " {
		cur := c.out.String()
		if cur == "" || strings.HasSuffix(cur, " ") || strings.HasSuffix(cur, "\n") {
			return
		}
	}
	c.out.WriteString(s)
}

func (c *htmlConverter) ensureNewline() {
	if c.inCell || c.inLink {
		return
	}
	cur := c.out.String()
	if cur != "" && !strings.HasSuffix(cur, "\n") {
		c.out.WriteByte('\n')
	}
}

func (c *htmlConverter) ensureBlankLine() {
	if c.inCell || c.inLink {
		return
	}
	cur := c.out.String()
	if cur == "" {
		return
	}
	if strings.HasSuffix(cur, "\n\n") {
		return
	}
	if strings.HasSuffix(cur, "\n") {
		c.out.WriteByte('\n')
		return
	}
	c.out.WriteString("\n\n")
}

func (c *htmlConverter) flushTable() {
	c.inTable = false
	c.inCell = false
	if len(c.tableRows) == 0 {
		return
	}
	cols := 0
	for _, r := range c.tableRows {
		if len(r) > cols {
			cols = len(r)
		}
	}
	if cols == 0 {
		return
	}
	hdrIx := c.headerRowIx
	if hdrIx < 0 {
		hdrIx = 0
	}
	c.ensureBlankLine()
	for rIdx, row := range c.tableRows {
		c.out.WriteString("| ")
		for col := 0; col < cols; col++ {
			if col > 0 {
				c.out.WriteString(" | ")
			}
			if col < len(row) {
				c.out.WriteString(row[col])
			}
		}
		c.out.WriteString(" |\n")
		if rIdx == hdrIx {
			c.out.WriteString("| ")
			for col := 0; col < cols; col++ {
				if col > 0 {
					c.out.WriteString(" | ")
				}
				c.out.WriteString("---")
			}
			c.out.WriteString(" |\n")
		}
	}
	c.out.WriteByte('\n')
	c.tableRows = nil
	c.currentRow = nil
}

func isSafeMarkdownHref(href string) bool {
	if href == "" {
		return false
	}
	if strings.HasPrefix(href, "/") || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "./") || strings.HasPrefix(href, "../") {
		return true
	}
	return redactor.ValidateSafeWebURL(href) == nil
}

func collapseSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for i := 0; i < len(s); i++ {
		if isASCIIWhitespace(s[i]) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteByte(s[i])
		lastSpace = false
	}
	return b.String()
}

func normalizeMarkdown(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	blankRun := 0
	inCodeFence := false
	for _, ln := range lines {
		trimmed := strings.TrimRight(ln, " \t")
		if strings.HasPrefix(strings.TrimSpace(trimmed), "```") {
			inCodeFence = !inCodeFence
			blankRun = 0
			out = append(out, trimmed)
			continue
		}
		if inCodeFence {
			out = append(out, trimmed)
			continue
		}
		if strings.TrimSpace(trimmed) == "" {
			blankRun++
			if blankRun <= 1 && len(out) > 0 {
				out = append(out, "")
			}
			continue
		}
		blankRun = 0
		out = append(out, strings.TrimLeft(trimmed, " \t"))
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
