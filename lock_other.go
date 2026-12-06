//go:build !linux

package main

// withDirLock executes fn directly on platforms without Linux flock semantics.
func withDirLock(_ string, fn func() error) error {
	return fn()
}
