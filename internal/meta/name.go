package meta

import "strings"

// ValidBucket reports whether name is a DNS-style S3 bucket name.
func ValidBucket(name string) bool {
	if len(name) < 3 || len(name) > 63 {
		return false
	}
	if name[0] == '.' || name[0] == '-' || name[len(name)-1] == '.' || name[len(name)-1] == '-' {
		return false
	}
	prevDot := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			prevDot = false
		case c == '-':
			prevDot = false
		case c == '.':
			if prevDot {
				return false
			}
			prevDot = true
		default:
			return false
		}
	}
	return true
}

// ValidKey reports whether key is a non-empty S3 object key.
func ValidKey(key string) bool {
	if len(key) == 0 || len(key) > 1024 {
		return false
	}
	return !strings.ContainsRune(key, 0)
}
