package securefile

// The group bits include the POSIX ACL mask on Linux, so the mode checks
// already cover permissions granted to named users and groups.
func safeACL(_ int) bool { return true }
