package main

import (
	"bufio"
	"strings"
	"testing"
)

func readAll(t *testing.T, input string, maxBytes int, readerSize int) (lines []string, oversized int) {
	t.Helper()

	reader := bufio.NewReaderSize(strings.NewReader(input), readerSize)
	for {
		line, over, eof, err := readLine(reader, maxBytes)
		if err != nil {
			t.Fatalf("readLine: %v", err)
		}
		if over {
			oversized++
			continue
		}
		if eof {
			return lines, oversized
		}
		lines = append(lines, string(line))
	}
}

func equalLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d lines %q, want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestReadsSeveralLines(t *testing.T) {
	lines, oversized := readAll(t, "one\ntwo\n", 64, 16)
	equalLines(t, lines, "one", "two")
	if oversized != 0 {
		t.Fatalf("oversized = %d, want 0", oversized)
	}
}

func TestReadsLineLargerThanReaderBuffer(t *testing.T) {
	input := strings.Repeat("a", 100) + "\n"
	lines, _ := readAll(t, input, 200, 16)
	equalLines(t, lines, strings.Repeat("a", 100))
}

func TestAcceptsLineExactlyAtLimit(t *testing.T) {
	lines, oversized := readAll(t, "abcd\n", 4, 16)
	equalLines(t, lines, "abcd")
	if oversized != 0 {
		t.Fatalf("oversized = %d, want 0", oversized)
	}
}

func TestDropsOversizedLineAndResynchronises(t *testing.T) {
	lines, oversized := readAll(t, "aa\n0123456789\nbb\n", 4, 16)
	equalLines(t, lines, "aa", "bb")
	if oversized != 1 {
		t.Fatalf("oversized = %d, want 1", oversized)
	}
}

func TestDropsOversizedLineSpanningChunks(t *testing.T) {
	lines, oversized := readAll(t, "aa\n"+strings.Repeat("x", 100)+"\nbb\n", 8, 16)
	equalLines(t, lines, "aa", "bb")
	if oversized != 1 {
		t.Fatalf("oversized = %d, want 1", oversized)
	}
}

func TestDropsOversizedFinalLineWithoutNewline(t *testing.T) {
	lines, oversized := readAll(t, "0123456789", 4, 16)
	equalLines(t, lines)
	if oversized != 1 {
		t.Fatalf("oversized = %d, want 1", oversized)
	}
}

func TestReturnsTrailingLineWithoutNewlineAtEOF(t *testing.T) {
	lines, _ := readAll(t, "abc", 64, 16)
	equalLines(t, lines, "abc")
}

func TestKeepsCarriageReturnForTheCaller(t *testing.T) {
	lines, _ := readAll(t, "abc\r\n", 64, 16)
	equalLines(t, lines, "abc\r")
}

func TestEmptyInputIsEOF(t *testing.T) {
	lines, oversized := readAll(t, "", 64, 16)
	equalLines(t, lines)
	if oversized != 0 {
		t.Fatalf("oversized = %d, want 0", oversized)
	}
}
