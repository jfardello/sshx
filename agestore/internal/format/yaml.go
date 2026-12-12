package format

import (
	"bytes"
	"io"

	"go.yaml.in/yaml/v3"
)

// DecodeYAML accepts one document. The schema-specific reader checks each
// node's tag and rejects aliases, merge keys and anchors.
func DecodeYAML(data []byte) (*yaml.Node, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if decoder.Decode(&doc) != nil || len(doc.Content) != 1 {
		return nil, ErrInvalidFormat
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, ErrInvalidFormat
	}
	return doc.Content[0], nil
}

func IsYAML(node *yaml.Node, kind yaml.Kind, tag string) bool {
	return node.Kind == kind && node.ShortTag() == tag && node.Anchor == "" && node.Style&yaml.TaggedStyle == 0
}

func YAMLFields(node *yaml.Node, names ...string) (map[string]*yaml.Node, error) {
	if !IsYAML(node, yaml.MappingNode, "!!map") || len(node.Content) != 2*len(names) {
		return nil, ErrInvalidFormat
	}
	fields := make(map[string]*yaml.Node, len(names))
	for _, name := range names {
		fields[name] = nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		old, allowed := fields[key.Value]
		if !IsYAML(key, yaml.ScalarNode, "!!str") || !allowed || old != nil {
			return nil, ErrInvalidFormat
		}
		fields[key.Value] = node.Content[i+1]
	}
	return fields, nil
}

func YAMLStrings(node *yaml.Node, max int) ([]string, error) {
	if !IsYAML(node, yaml.SequenceNode, "!!seq") {
		return nil, ErrInvalidFormat
	}
	if len(node.Content) > max {
		return nil, ErrTooLarge
	}
	values := make([]string, len(node.Content))
	for i, child := range node.Content {
		if !IsYAML(child, yaml.ScalarNode, "!!str") {
			return nil, ErrInvalidFormat
		}
		values[i] = child.Value
	}
	return values, nil
}
