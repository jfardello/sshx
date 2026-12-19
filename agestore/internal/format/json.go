package format

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DecodeJSON verifies the exact field names and required values before using
// encoding/json. The schema is a struct with explicit JSON field names, maps
// of string keys, arrays/slices, and scalar values.
func DecodeJSON(data []byte, dst any) error {
	if !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return ErrInvalidFormat
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if !validValue(decoder, reflect.TypeOf(dst).Elem()) {
		return ErrInvalidFormat
	}
	if _, err := decoder.Token(); err != io.EOF || json.Unmarshal(data, dst) != nil {
		return ErrInvalidFormat
	}
	return nil
}

func validValue(d *json.Decoder, typ reflect.Type) bool {
	token, err := d.Token()
	if err != nil || token == nil {
		return false
	}
	switch typ.Kind() {
	case reflect.Struct, reflect.Map:
		if token != json.Delim('{') {
			return false
		}
		fields := make(map[string]reflect.Type)
		if typ.Kind() == reflect.Struct {
			for field := range typ.Fields() {
				name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
				fields[name] = field.Type
			}
		}
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			fieldType := fields[name]
			if typ.Kind() == reflect.Map {
				fieldType = typ.Elem()
			}
			if fieldType == nil || !validValue(d, fieldType) {
				return false
			}
		}
		return (typ.Kind() == reflect.Map || len(seen) == len(fields)) && closeDelimiter(d, '}')
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			value, ok := token.(string)
			if !ok || len(value)%4 != 0 || strings.ContainsAny(value, "\r\n") {
				return false
			}
			if len(value) == 0 {
				return true
			}
			// Unmarshal checks the full Base64 text. Strictly check the
			// final quantum too, including the unused bits in padded data.
			var tail [3]byte
			_, err := base64.StdEncoding.Strict().Decode(tail[:], []byte(value[len(value)-4:]))
			clear(tail[:])
			return err == nil
		}
		if token != json.Delim('[') {
			return false
		}
		for d.More() {
			if !validValue(d, typ.Elem()) {
				return false
			}
		}
		return closeDelimiter(d, ']')
	case reflect.String:
		_, ok := token.(string)
		return ok
	case reflect.Int:
		_, ok := token.(json.Number)
		return ok
	default:
		return false
	}
}

func closeDelimiter(d *json.Decoder, want json.Delim) bool {
	token, err := d.Token()
	return err == nil && token == want
}

// encoding/json replaces unpaired escaped surrogates with U+FFFD. Reject
// those escapes so distinct invalid strings cannot collapse to the same key.
func validUnicodeEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) || data[i] != 'u' {
			continue
		}
		value, ok := hexQuad(data[i+1:])
		if !ok || value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		i += 4
		if value >= 0xd800 && value <= 0xdbff {
			if len(data)-i < 7 || data[i+1] != '\\' || data[i+2] != 'u' {
				return false
			}
			low, ok := hexQuad(data[i+3:])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

func hexQuad(data []byte) (uint64, bool) {
	if len(data) < 4 {
		return 0, false
	}
	n, err := strconv.ParseUint(string(data[:4]), 16, 16)
	return n, err == nil
}
