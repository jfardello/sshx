package agestore

const (
	Version              = 1
	MaxPolicyBytes       = 256 << 10
	MaxManifestBytes     = 256 << 10
	MaxPayloadBytes      = 64 << 10
	MaxEnvelopeBytes     = 128 << 10
	MaxArmoredPayload    = 256 << 10
	MaxCatalogBytes      = 1 << 20
	MaxArmoredCatalog    = 2 << 20
	MaxRules             = 64
	MaxRuleRecipients    = 64
	MaxAdmins            = 16
	MaxGroupRecipients   = MaxRuleRecipients + MaxAdmins
	MaxEntries           = 4096
	MaxMetadataBytes     = 8 << 10
	MaxPathBytes         = 1024
	MaxIdentitySources   = 16
	MaxIdentityText      = 64 << 10
	MaxEncryptedIdentity = 256 << 10
	MaxPassphraseBytes   = 4096
	ScryptWorkFactor     = 18
)
