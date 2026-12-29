//go:build !windows

package config

import "os"

func readSnapshot(path string) ([]byte, error)   { return readGeneration(path) }
func openSnapshot(path string) (*os.File, error) { return os.Open(path) }
func publish(staged, destination string) error   { return os.Rename(staged, destination) }
