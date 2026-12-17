package main

import (
	"bytes"
	"encoding/json"
)

// prettyJSON mirrors JSON.stringify(x, null, 2): two-space indentation and no
// HTML escaping (Go escapes <, >, & by default, JavaScript does not).
func prettyJSON(v any) ([]byte, error) {
	return encodeJSON(v, true)
}

func compactJSON(v any) ([]byte, error) {
	return encodeJSON(v, false)
}

func encodeJSON(v any, indent bool) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if indent {
		encoder.SetIndent("", "  ")
	}
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// unmarshalJSON is json.Unmarshal with HTML escaping disabled on the way in as
// well; decoding is unaffected by it, but keeping the helper symmetrical makes
// the intent explicit for readers.
func unmarshalJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	return decoder.Decode(target)
}

func truncate(text string, max int) string {
	if len(text) <= max {
		return text
	}

	end := max
	for end > 0 && text[end]&0xC0 == 0x80 {
		end--
	}
	return text[:end]
}
