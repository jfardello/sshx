package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jfardello/sshx/internal/fileupdate"
	"go.yaml.in/yaml/v3"
)

// UserPath locates the user configuration without reading it.
func UserPath() (string, error) {
	xdg := os.Getenv("XDG_CONFIG_HOME")
	var home string
	if !filepath.IsAbs(xdg) {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", errors.New("cannot locate sshx configuration: home directory is unavailable")
		}
	}
	return resolveConfigPath(home, xdg)
}

// Setting is a canonical setting and its origin ("file" or "default").
type Setting struct {
	Key    string
	Value  string
	Source string
}

var settingKeys = []string{
	"credential-backend", "secret-collection", "gopass-prefix", "verbose", "options",
	"age.store", "age.identity-files",
	"agent.verbose", "agent.cache-ttl", "agent.prompt-helper", "agent.allow-forwarding",
	"agent.allow-key-mutations", "agent.socket", "agent.state-file",
	"ssh.ui", "ssh.prompt-helper",
}

// NormalizeKey accepts only known settings, with underscores as hyphen aliases.
func NormalizeKey(key string) (string, error) {
	key = strings.ReplaceAll(key, "_", "-")
	for _, known := range settingKeys {
		if key == known {
			return key, nil
		}
	}
	return "", fmt.Errorf("unknown configuration setting: %w", fileupdate.ErrInvalid)
}

// Settings reads with Load's compatibility rules. Effective queries fill only
// built-in defaults, not environment or command-line overrides.
func Settings(name string, effective bool) ([]Setting, error) {
	values, err := Load(name)
	if err != nil {
		return nil, err
	}
	return settingsFor(values, effective), nil
}

func settingsFor(values Overrides, effective bool) []Setting {
	var result []Setting
	add := func(key, value string, present bool) {
		if !present && !effective {
			return
		}
		source := "default"
		if present {
			source = "file"
		}
		result = append(result, Setting{key, value, source})
	}
	str := func(key string, value *string, fallback string) {
		if value != nil {
			add(key, *value, true)
		} else {
			add(key, fallback, false)
		}
	}
	boolean := func(key string, value *bool) {
		add(key, strconv.FormatBool(value != nil && *value), value != nil)
	}
	str("credential-backend", values.CredentialBackend, "auto")
	str("secret-collection", values.SecretCollection, "")
	str("gopass-prefix", values.GopassPrefix, "")
	boolean("verbose", values.Verbose)
	str("options", values.Options, "")
	age := AgeOverrides{}
	if values.Age != nil {
		age = *values.Age
	}
	str("age.store", age.Store, "")
	paths, _ := json.Marshal(append([]string{}, age.IdentityFiles...))
	add("age.identity-files", string(paths), age.IdentityFiles != nil)
	agent := AgentOverrides{}
	if values.Agent != nil {
		agent = *values.Agent
	}
	boolean("agent.verbose", agent.Verbose)
	ttl := time.Duration(0)
	if agent.CacheTTL != nil {
		ttl = *agent.CacheTTL
	}
	add("agent.cache-ttl", ttl.String(), agent.CacheTTL != nil)
	str("agent.prompt-helper", agent.PromptHelper, "")
	boolean("agent.allow-forwarding", agent.AllowForwarding)
	boolean("agent.allow-key-mutations", agent.AllowKeyMutations)
	str("agent.socket", agent.Socket, "")
	str("agent.state-file", agent.StateFile, "")
	ssh := SSHOverrides{}
	if values.SSH != nil {
		ssh = *values.SSH
	}
	str("ssh.ui", ssh.UI, "none")
	str("ssh.prompt-helper", ssh.PromptHelper, "")
	return result
}

func settingNode(key string, values ...string) (*yaml.Node, error) {
	if len(values) == 0 || key != "age.identity-files" && len(values) != 1 {
		return nil, fmt.Errorf("wrong number of values for %s: %w", key, fileupdate.ErrInvalid)
	}
	value := values[0]
	tag := "!!str"
	switch key {
	case "verbose", "agent.verbose", "agent.allow-forwarding", "agent.allow-key-mutations":
		if value != "true" && value != "false" {
			return nil, fmt.Errorf("%s must be true or false: %w", key, fileupdate.ErrInvalid)
		}
		tag = "!!bool"
	case "agent.cache-ttl":
		ttl, err := time.ParseDuration(value)
		if err != nil {
			return nil, fmt.Errorf("invalid duration for %s: %w", key, fileupdate.ErrInvalid)
		}
		value = ttl.String()
	}
	node := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
	if key == "age.identity-files" {
		node = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, v := range values {
			node.Content = append(node.Content, stringNode(v))
		}
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping, leaf := editMapping(root, key, true)
	mapping.Content = append(mapping.Content, stringNode(leaf), node)
	data, err := yaml.Marshal(root)
	if err != nil {
		return nil, fileupdate.ErrInvalid
	}
	if _, err := Decode(data); err != nil {
		return nil, fmt.Errorf("%w: %s", fileupdate.ErrInvalid, err)
	}
	return node, nil
}

func stringNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

// Set validates the CLI value before starting a filesystem transaction.
func Set(ctx context.Context, name, key string, values ...string) (fileupdate.Publication, error) {
	key, err := NormalizeKey(key)
	if err != nil {
		return fileupdate.Unchanged, err
	}
	node, err := settingNode(key, values...)
	if err != nil {
		return fileupdate.Unchanged, err
	}
	return editSetting(ctx, name, key, node)
}

// Unset removes a stored override, leaving built-in defaults implicit.
func Unset(ctx context.Context, name, key string) (fileupdate.Publication, error) {
	key, err := NormalizeKey(key)
	if err != nil {
		return fileupdate.Unchanged, err
	}
	return editSetting(ctx, name, key, nil)
}

func editMapping(root *yaml.Node, key string, create bool) (*yaml.Node, string) {
	section, leaf, nested := strings.Cut(key, ".")
	if !nested {
		return root, key
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == section {
			return root.Content[i+1], leaf
		}
	}
	if !create {
		return nil, leaf
	}
	mapping := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	root.Content = append(root.Content, stringNode(section), mapping)
	return mapping, leaf
}

func nodeComments(nodes ...*yaml.Node) []string {
	var comments []string
	for _, node := range nodes {
		for _, comment := range []string{node.HeadComment, node.LineComment, node.FootComment} {
			if comment != "" {
				comments = append(comments, comment)
			}
		}
		if node.Kind == yaml.SequenceNode {
			comments = append(comments, nodeComments(node.Content...)...)
		}
	}
	return comments
}

func editSetting(ctx context.Context, name, key string, replacement *yaml.Node) (fileupdate.Publication, error) {
	return editSettings(ctx, name, nil, []settingChange{{key, replacement}})
}

type settingChange struct {
	key  string
	node *yaml.Node
}

// ConfigureBackend publishes the wizard's choices in one transaction. Refuse
// to overwrite configuration edited while the user was answering prompts.
func ConfigureBackend(ctx context.Context, name string, before Overrides, backend, scope string, age AgeOverrides) (fileupdate.Publication, error) {
	var changes []settingChange
	add := func(key string, values ...string) error {
		var node *yaml.Node
		if len(values) > 0 {
			var err error
			node, err = settingNode(key, values...)
			if err != nil {
				return err
			}
		}
		changes = append(changes, settingChange{key, node})
		return nil
	}
	if err := add("credential-backend", backend); err != nil {
		return fileupdate.Unchanged, err
	}
	for _, key := range []string{"secret-collection", "gopass-prefix"} {
		var value []string
		if scope != "" && ((backend == "gopass" && key == "gopass-prefix") || (backend == "secret-service" && key == "secret-collection")) {
			value = []string{scope}
		}
		if err := add(key, value...); err != nil {
			return fileupdate.Unchanged, err
		}
	}
	if backend == "age" {
		if age.Store == nil || len(age.IdentityFiles) == 0 {
			return fileupdate.Unchanged, fileupdate.ErrInvalid
		}
		if err := add("age.store", *age.Store); err != nil {
			return fileupdate.Unchanged, err
		}
		if err := add("age.identity-files", age.IdentityFiles...); err != nil {
			return fileupdate.Unchanged, err
		}
	}
	return editSettings(ctx, name, &before, changes)
}

func editSettings(ctx context.Context, name string, before *Overrides, changes []settingChange) (fileupdate.Publication, error) {
	return fileupdate.Update(ctx, name, fileupdate.Policy{MaxBytes: MaxBytes, Private: false}, func(data []byte, _ bool) ([]byte, bool, error) {
		values, err := Decode(data)
		if err != nil {
			return nil, false, err
		}
		stored := settingsFor(values, false)
		if before != nil && !slices.Equal(stored, settingsFor(*before, false)) {
			return nil, false, fileupdate.ErrConflict
		}
		var doc yaml.Node
		err = yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
		if errors.Is(err, io.EOF) {
			// The emitter expects each comment marker at column zero. Only
			// remove indentation before it, retaining text and blank paragraphs.
			lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
			for i := range lines {
				lines[i] = strings.TrimLeft(lines[i], " \t")
			}
			root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", HeadComment: strings.Trim(strings.Join(lines, "\n"), "\n")}
			doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
		} else if err != nil {
			return nil, false, errors.New("invalid YAML syntax")
		}
		changed := false
		for _, c := range changes {
			if c.node != nil && slices.ContainsFunc(stored, func(v Setting) bool { return v.Key == c.key && v.Value == c.node.Value }) {
				continue
			}
			if changeNode(&doc, c.key, c.node) {
				changed = true
			}
		}
		if !changed {
			return nil, false, nil
		}
		next, err := yaml.Marshal(&doc)
		if err != nil {
			return nil, false, errors.New("cannot encode configuration")
		}
		if _, err := Decode(next); err != nil {
			return nil, false, err
		}
		return next, true, nil
	})
}

func changeNode(doc *yaml.Node, key string, replacement *yaml.Node) bool {
	mapping, leaf := editMapping(doc.Content[0], key, replacement != nil)
	index := -1
	if mapping != nil {
		for i := 0; i < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == leaf {
				index = i
				break
			}
		}
	}
	if replacement == nil {
		if index < 0 {
			return false
		}
		comments := nodeComments(mapping.Content[index : index+2]...)
		mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
		if len(mapping.Content) == 0 {
			// yaml's block emitter places an empty map at column zero when
			// it has foot comments; an explicit flow map remains valid YAML.
			mapping.Style = yaml.FlowStyle
			if mapping.LineComment != "" {
				comments = append(comments, mapping.LineComment)
				mapping.LineComment = ""
			}
			if strings.Contains(key, ".") {
				root := doc.Content[0]
				for i := 0; i < len(root.Content); i += 2 {
					if root.Content[i+1] == mapping && root.Content[i].LineComment != "" {
						comments = append(comments, root.Content[i].LineComment)
						root.Content[i].LineComment = ""
					}
				}
			}
		}
		if index < len(mapping.Content) {
			next := mapping.Content[index]
			next.HeadComment = strings.Join(append(comments, next.HeadComment), "\n")
		} else {
			mapping.FootComment = strings.Join(append(comments, mapping.FootComment), "\n")
		}
	} else if index >= 0 {
		// Keep comments and formatting on the existing node.
		old := mapping.Content[index+1]
		if old.Kind == yaml.SequenceNode {
			if slices.EqualFunc(old.Content, replacement.Content, func(a, b *yaml.Node) bool { return a.Value == b.Value }) {
				return false
			}
			// Keep comments and quoting with retained paths, even when reordered.
			var removed []string
			for _, item := range old.Content {
				i := slices.IndexFunc(replacement.Content, func(n *yaml.Node) bool { return n.Value == item.Value })
				if i >= 0 {
					replacement.Content[i] = item
				} else {
					removed = append(removed, nodeComments(item)...)
				}
			}
			if len(removed) > 0 {
				old.HeadComment = strings.Join(append(removed, old.HeadComment), "\n")
			}
			old.Content = replacement.Content
		} else {
			old.Tag, old.Value = replacement.Tag, replacement.Value
		}
	} else {
		mapping.Content = append(mapping.Content, stringNode(leaf), replacement)
	}
	return true
}
