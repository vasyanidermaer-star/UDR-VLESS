//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func checkRef(s string) error {
	if s == "" || strings.HasPrefix(s, "file:") && len(s) > 5 || strings.HasPrefix(s, "env:") && ValidID(s[4:]) {
		return nil
	}
	return errors.New("secret_ref must be a file: or env: reference")
}
func StoreSecret(path, id string, b []byte) (string, error) {
	if !ValidID(id) {
		return "", errors.New("bad id")
	}
	name := filepath.Join("secrets", id+"-"+ID()+".secret")
	return "file:" + name, Write(Resolve(path, name), b, 0600)
}
func ReadSecret(path, s string) ([]byte, error) {
	if err := checkRef(s); err != nil {
		return nil, err
	}
	if s == "" {
		return nil, errors.New("missing secret reference")
	}
	if strings.HasPrefix(s, "env:") {
		v := os.Getenv(s[4:])
		if v == "" {
			return nil, errors.New("missing secret environment variable")
		}
		return []byte(v), nil
	}
	name := Resolve(path, s[5:])
	st, e := os.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
		return nil, errors.New("secret must be a regular file, mode 0600 or stricter")
	}
	return os.ReadFile(name)
}
func RemoveSecret(path, id, s string) {
	if ValidID(id) && strings.HasPrefix(s, "file:secrets/"+id+"-") && strings.HasSuffix(s, ".secret") && filepath.Dir(s[5:]) == "secrets" {
		_ = os.Remove(Resolve(path, s[5:]))
	}
}
