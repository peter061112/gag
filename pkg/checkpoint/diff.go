package checkpoint

import (
	"bytes"
	"fmt"
	"strings"
)

const maxDiffTextBytes = 256 * 1024

func isBinaryBytes(b []byte) bool {
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// buildUnifiedFileDiff produces a standard unified diff for one file path.
func buildUnifiedFileDiff(relPath string, oldBytes, newBytes []byte, oldExists, newExists bool) string {
	if oldExists && newExists && bytes.Equal(oldBytes, newBytes) {
		return ""
	}
	oldHeader := "a/" + relPath
	newHeader := "b/" + relPath
	if !oldExists {
		oldHeader = "/dev/null"
	}
	if !newExists {
		newHeader = "/dev/null"
	}
	if isBinaryBytes(oldBytes) || isBinaryBytes(newBytes) {
		return fmt.Sprintf("--- %s\n+++ %s\nBinary files differ\n", oldHeader, newHeader)
	}
	if len(oldBytes) > maxDiffTextBytes || len(newBytes) > maxDiffTextBytes {
		return fmt.Sprintf("--- %s\n+++ %s\n@@ large file diff truncated (old=%d bytes, new=%d bytes) @@\n", oldHeader, newHeader, len(oldBytes), len(newBytes))
	}

	oldLines := splitDiffLines(string(oldBytes))
	newLines := splitDiffLines(string(newBytes))
	ops := diffLineOps(oldLines, newLines)
	if len(ops) == 0 {
		return ""
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", oldHeader, newHeader)

	const ctx = 3
	type hunkRange struct{ start, end int }
	var hunks []hunkRange
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		s := i - ctx
		if s < 0 {
			s = 0
		}
		e := i + ctx + 1
		if e > len(ops) {
			e = len(ops)
		}
		if len(hunks) > 0 && s <= hunks[len(hunks)-1].end {
			hunks[len(hunks)-1].end = e
		} else {
			hunks = append(hunks, hunkRange{start: s, end: e})
		}
	}

	for _, h := range hunks {
		oldStart, newStart := 1, 1
		for i := 0; i < h.start; i++ {
			if ops[i].kind != '+' {
				oldStart++
			}
			if ops[i].kind != '-' {
				newStart++
			}
		}
		oldCount, newCount := 0, 0
		for i := h.start; i < h.end; i++ {
			if ops[i].kind != '+' {
				oldCount++
			}
			if ops[i].kind != '-' {
				newCount++
			}
		}
		if oldCount == 0 {
			oldStart--
		}
		if newCount == 0 {
			newStart--
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for i := h.start; i < h.end; i++ {
			out.WriteByte(ops[i].kind)
			out.WriteString(ops[i].text)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

type lineOp struct {
	kind byte // ' ', '-', '+'
	text string
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// diffLineOps computes line-level edit operations using LCS for normal files and
// falls back to simple prefix/suffix diffing when line count is large.
func diffLineOps(a, b []string) []lineOp {
	n, m := len(a), len(b)
	// Trim common prefix and suffix first for O(changes) fast path.
	pre := 0
	for pre < n && pre < m && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < n-pre && suf < m-pre && a[n-1-suf] == b[m-1-suf] {
		suf++
	}
	if pre == n && pre == m {
		return nil
	}

	var ops []lineOp
	for i := 0; i < pre; i++ {
		ops = append(ops, lineOp{kind: ' ', text: a[i]})
	}
	midA := a[pre : n-suf]
	midB := b[pre : m-suf]

	if len(midA)*len(midB) <= 250000 {
		ops = append(ops, lcsDiff(midA, midB)...)
	} else {
		for _, s := range midA {
			ops = append(ops, lineOp{kind: '-', text: s})
		}
		for _, s := range midB {
			ops = append(ops, lineOp{kind: '+', text: s})
		}
	}

	for i := n - suf; i < n; i++ {
		ops = append(ops, lineOp{kind: ' ', text: a[i]})
	}
	return ops
}

func lcsDiff(a, b []string) []lineOp {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []lineOp
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, lineOp{kind: ' ', text: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, lineOp{kind: '-', text: a[i]})
			i++
		} else {
			ops = append(ops, lineOp{kind: '+', text: b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, lineOp{kind: '-', text: a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, lineOp{kind: '+', text: b[j]})
	}
	return ops
}
