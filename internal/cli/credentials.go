package cli

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
)

func newCredentialsCommand(deps dependencies) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "credentials",
		Short:         "Discover stored credential metadata",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	cmd.AddCommand(newCredentialsListCommand(deps))
	return cmd
}

func newCredentialsListCommand(deps dependencies) *cobra.Command {
	backendValue := "auto"
	var collection string
	var prefix string

	cmd := &cobra.Command{
		Use:   "list [query]",
		Short: "List credential metadata without reading secrets",
		Long: `List credentials using the same backend and matching rules as SSH and SCP.

Only backend, collection, label, and resolved target metadata are printed.
Secret values and complete attribute maps are never requested or displayed.`,
		Args:          cobra.MaximumNArgs(1),
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	cmd.Flags().Var(&singleStringValue{value: &backendValue}, "credential-backend", "credential backend: auto, secret-service, gopass, or age")
	cmd.Flags().Var(&singleStringValue{value: &collection}, "secret-collection", "limit Secret Service lookup (empty clears the configured collection)")
	cmd.Flags().Var(&singleStringValue{value: &prefix}, "gopass-prefix", "limit gopass lookup (empty clears the configured prefix)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		var overrides optionOverrides
		if cmd.Flags().Changed("credential-backend") {
			overrides.CredentialBackend = &backendValue
		}
		if cmd.Flags().Changed("secret-collection") {
			overrides.SecretCollection = &collection
		}
		if cmd.Flags().Changed("gopass-prefix") {
			overrides.GopassPrefix = &prefix
		}
		options, err := configuredCommandOptions(commandOptions{}, overrides, deps)
		if err != nil {
			return err
		}
		// Listing only consumes credential defaults, not SSH/SCP execution options.
		options.verbose = false
		options.programOptions = nil

		query := ""
		if len(args) == 1 {
			query = args[0]
		}
		deps.ctx = cmd.Context()
		return executeCredentialList(query, options, deps)
	}
	return cmd
}

func discoveryError(opts commandOptions, err error) error {
	if opts.credentialBackend == credentialBackendAuto && (errors.Is(err, exec.ErrNotFound) || isCredentialBackendUnavailable(err)) {
		return fmt.Errorf("no credential provider available, run sshx init to configure one: %w", err)
	}
	return fmt.Errorf("could not retrieve credentials: %w", err)
}

func executeCredentialList(query string, options commandOptions, deps dependencies) (returnErr error) {
	selection, err := selectCredentialStore(options, deps)
	if err != nil {
		return fmt.Errorf("could not select credential backend: %w", err)
	}
	defer func() {
		if err := selection.store.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close credential store: %w", err))
		}
	}()

	collection := options.gopassPrefix
	if selection.backend == credentialBackendSecretService {
		collection = options.secretCollection
	}
	credentials, err := selection.store.Search(dependencyContext(deps), credentialQuery{AllowInteraction: true,
		Collection: collection,
		Text:       query,
	})
	if err != nil {
		return discoveryError(options, err)
	}
	credentials = credentialsForListing(query, credentials)
	if err := writeCredentialList(deps.stdout, credentials); err != nil {
		return fmt.Errorf("write credential list: %w", err)
	}
	return nil
}

// The age collection holds a stable store ID used only for exact reads.
func displayCollection(ref credentialRef) string {
	if ref.Backend == credentialBackendAge {
		return ""
	}
	return ref.Collection
}

func writeCredentialList(output io.Writer, credentials []credentialRef) error {
	if output == nil {
		output = io.Discard
	}
	type row struct {
		backend    string
		collection string
		label      string
		target     string
	}
	rows := make([]row, 0, len(credentials))
	for _, credential := range credentials {
		rows = append(rows, row{
			backend:    safeCredentialField(string(credential.Backend)),
			collection: safeCredentialField(displayCollection(credential)),
			label:      safeCredentialField(credential.Label),
			target:     safeCredentialField(credential.Target),
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		left := []string{rows[i].backend, rows[i].collection, rows[i].label, rows[i].target}
		right := []string{rows[j].backend, rows[j].collection, rows[j].label, rows[j].target}
		for index := range left {
			if left[index] != right[index] {
				return left[index] < right[index]
			}
		}
		return false
	})

	var formatted strings.Builder
	_, _ = fmt.Fprintln(&formatted, "BACKEND\tCOLLECTION\tLABEL\tTARGET")
	for _, row := range rows {
		_, _ = fmt.Fprintf(&formatted, "%s\t%s\t%s\t%s\n", row.backend, row.collection, row.label, row.target)
	}
	_, err := io.WriteString(output, formatted.String())
	return err
}

func safeCredentialField(value string) string {
	value = strings.Map(func(character rune) rune {
		if character == '\t' || character == '\n' || character == '\r' ||
			unicode.IsControl(character) || !unicode.IsGraphic(character) {
			return ' '
		}
		return character
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return "-"
	}
	return value
}

// singleStringValue preserves presence even for an explicit empty override.
type singleStringValue struct {
	value *string
	set   bool
}

func (v *singleStringValue) String() string { return *v.value }
func (v *singleStringValue) Type() string   { return "string" }
func (v *singleStringValue) Set(value string) error {
	if v.set {
		return errors.New("may only be specified once")
	}
	*v.value = value
	v.set = true
	return nil
}
