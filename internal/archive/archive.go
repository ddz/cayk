// Package archive reads and writes the zip archives that certificate
// requests and wrapped certificates are: a few small files, each known
// by what its name ends with.
package archive

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
)

// No file of a request or a wrapped certificate comes near this.
const maxFileSize = 1 << 20

// Write saves files, by name, as an archive at location, stored
// without compression and in the order of their names.
func Write(location string, files map[string][]byte) error {
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		file, err := writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			return err
		}
		if _, err := file.Write(files[name]); err != nil {
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return os.WriteFile(location, archive.Bytes(), 0o644)
}

// Read reads the files of the archive at location, by name. A file in
// a folder of the archive is known by its own name.
func Read(location string) (map[string][]byte, error) {
	archive, err := zip.OpenReader(location)
	if err != nil {
		return nil, fmt.Errorf("%s can't be read as a zip archive: %v", location, err)
	}
	defer archive.Close()
	files := map[string][]byte{}
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		name := path.Base(entry.Name)
		file, err := entry.Open()
		if err != nil {
			return nil, fmt.Errorf("%s can't be read as a zip archive: %v", location, err)
		}
		contents, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("%s can't be read: %v", name, err)
		}
		if len(contents) > maxFileSize {
			return nil, fmt.Errorf("%s is too large to be part of a request", name)
		}
		if _, twice := files[name]; twice {
			return nil, fmt.Errorf("the archive holds %s twice", name)
		}
		files[name] = contents
	}
	return files, nil
}

// Only gives the one file whose name ends with suffix, and its name.
// what describes it to whoever sent an archive with none or several.
func Only(files map[string][]byte, what, suffix string) (string, []byte, error) {
	var found []string
	for name := range files {
		if strings.HasSuffix(name, suffix) {
			found = append(found, name)
		}
	}
	if len(found) != 1 {
		return "", nil, fmt.Errorf("expected one %s, found %d", what, len(found))
	}
	return found[0], files[found[0]], nil
}
