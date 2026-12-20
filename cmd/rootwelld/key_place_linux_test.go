//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The key file stays outside the data directory by what the files are, not
// only by how the paths are written: a link, a hard link or one directory
// reached two ways must not bring the key into a copy of the data (review of
// 16 December 2026, A-F4).
func TestTheKeyStaysOutOfTheDataHoweverItIsReached(t *testing.T) {
	type place struct{ data, key string }
	cases := []struct {
		name string
		make func(t *testing.T, root string) place
		want error
	}{
		{"apart", func(t *testing.T, root string) place {
			return place{dirIn(t, root, "data"), keyIn(t, dirIn(t, root, "key"))}
		}, nil},
		{"a key not made yet, apart", func(t *testing.T, root string) place {
			return place{dirIn(t, root, "data"), filepath.Join(dirIn(t, root, "key"), "instance.key")}
		}, nil},
		{"inside by its path", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			return place{data, keyIn(t, dirIn(t, data, "key"))}
		}, errKeyInData},
		{"the key directory is a link into the data", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			inside := dirIn(t, data, "key")
			link(t, inside, filepath.Join(root, "key"))
			return place{data, keyIn(t, filepath.Join(root, "key"))}
		}, errKeyInData},
		{"a key not made yet, its directory a link into the data", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			link(t, dirIn(t, data, "key"), filepath.Join(root, "key"))
			return place{data, filepath.Join(root, "key", "instance.key")}
		}, errKeyInData},
		{"the data directory is a link to the key's", func(t *testing.T, root string) place {
			key := dirIn(t, root, "key")
			link(t, key, filepath.Join(root, "data"))
			return place{filepath.Join(root, "data"), keyIn(t, key)}
		}, errKeyInData},
		{"the data directory is a link to a parent of the key's", func(t *testing.T, root string) place {
			outer := dirIn(t, root, "outer")
			link(t, outer, filepath.Join(root, "data"))
			return place{filepath.Join(root, "data"), keyIn(t, dirIn(t, outer, "key"))}
		}, errKeyInData},
		{"a hard link of the key file in the data", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			key := keyIn(t, dirIn(t, root, "key"))
			if err := os.Link(key, filepath.Join(data, "spare")); err != nil {
				t.Fatal(err)
			}
			return place{data, key}
		}, errKeyInData},
		{"a link to the key file in the data", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			key := keyIn(t, dirIn(t, root, "key"))
			link(t, key, filepath.Join(data, "spare"))
			return place{data, key}
		}, errKeyInData},
		{"a link elsewhere in the data", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			link(t, dirIn(t, root, "elsewhere"), filepath.Join(data, "elsewhere"))
			return place{data, keyIn(t, dirIn(t, root, "key"))}
		}, nil},
		{"Rootwell's own files only, at the limit", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			fill(t, data, maxDataEntries-1)
			return place{data, keyIn(t, dirIn(t, root, "key"))}
		}, nil},
		{"more than Rootwell's own files", func(t *testing.T, root string) place {
			data := dirIn(t, root, "data")
			fill(t, data, maxDataEntries)
			return place{data, keyIn(t, dirIn(t, root, "key"))}
		}, errDataCrowded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.make(t, t.TempDir())
			if err := keyOutsideData(p.data, p.key); !errors.Is(err, c.want) {
				t.Fatalf("keyOutsideData(%s, %s) = %v, want %v", p.data, p.key, err, c.want)
			}
		})
	}
}

// The refusal holds before anything is made: init, given a key directory
// that is a link into the data, shows no recovery code and writes nothing,
// even after SAVED.
func TestInitRefusesAKeyDirectoryThatLeadsIntoTheData(t *testing.T) {
	root := t.TempDir()
	data := dirIn(t, root, "data")
	link(t, dirIn(t, data, "key"), filepath.Join(root, "key"))
	var output bytes.Buffer
	err := initialize(data, filepath.Join(root, "key", "instance.key"), strings.NewReader("SAVED\n"), &output)
	if !errors.Is(err, errKeyInData) {
		t.Fatalf("init went on: %v", err)
	}
	if strings.Contains(output.String(), "RW1-") {
		t.Fatal("init showed a recovery code for a key it must not make")
	}
	for _, dir := range []string{data, filepath.Join(data, "key")} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != map[string]int{data: 1}[dir] {
			t.Fatalf("init wrote in %s: %v %v", dir, entries, err)
		}
	}
}

func dirIn(t *testing.T, parent, name string) string {
	t.Helper()
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func keyIn(t *testing.T, dir string) string {
	t.Helper()
	key := filepath.Join(dir, "instance.key")
	if err := os.WriteFile(key, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

// fill puts n plain files in dir: with dir itself, n+1 entries.
func fill(t *testing.T, dir string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A ".." after a link leads elsewhere than the same path cleaned: the check
// would judge one file and the command open another, here the key inside the
// data directory. Any ".." in either path is refused, before anything else.
func TestAPathThatGoesUpIsRefused(t *testing.T) {
	root := t.TempDir()
	data := dirIn(t, root, "data")
	inside := keyIn(t, data)
	outside := dirIn(t, root, "outside")
	link(t, dirIn(t, data, "inner"), filepath.Join(outside, "link"))
	leadsIn := outside + "/link/../" + filepath.Base(inside)
	if a, b := stat(t, leadsIn), stat(t, inside); !os.SameFile(a, b) {
		t.Fatal("the path does not lead to the key in the data, so this test sees nothing")
	}
	key := keyIn(t, dirIn(t, root, "key"))
	for _, c := range []struct{ data, key string }{
		{data, leadsIn},
		{data, root + "/key/../key/" + filepath.Base(key)},
		{outside + "/link/..", key},
		{"..", key},
		{data, "../" + filepath.Base(key)},
	} {
		if err := keyOutsideData(c.data, c.key); !errors.Is(err, errUpwardPath) {
			t.Errorf("keyOutsideData(%s, %s) = %v", c.data, c.key, err)
		}
	}
	// Two dots in a name are only a name.
	if err := keyOutsideData(data, filepath.Join(dirIn(t, root, "..key.."), "in..stance.key")); err != nil {
		t.Errorf("a name with two dots: %v", err)
	}
}

func stat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
