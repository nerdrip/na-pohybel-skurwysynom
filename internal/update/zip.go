package update

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
)

const maxZip = 16 << 20

var (
	errPackage = errors.New("invalid NPS package")
	safeName   = regexp.MustCompile("^[A-Za-z0-9._/-]{1,200}$")
)

// Never extract the archive. Check both names (central and local headers)
// before allowing a different ZIP implementation to consume these bytes.
func checkZIP(blob []byte, target Target) error {
	if len(blob) > maxZip || len(blob) < 22 {
		return errPackage
	}
	// Single disk classic ZIP only. Bound the directory before archive/zip
	// allocates File entries. No prelude, ZIP64 records or trailing data.
	end := blob[len(blob)-22:]
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	count := int(u16(end[10:]))
	offset, length := int64(u32(end[16:])), int64(u32(end[12:]))
	if string(end[:4]) != "PK\x05\x06" || u32(end[4:]) != 0 || int(u16(end[8:])) != count ||
		count < 1 || count > 512 || u16(end[20:]) != 0 || offset+length != int64(len(blob)-22) || length > int64(count)*(46+200) {
		return errPackage
	}
	z, err := zip.NewReader(bytes.NewReader(blob), int64(len(blob)))
	if err != nil || len(z.File) != count || len(z.Comment) > 0 {
		return errPackage
	}
	var cursor int64
	seen := map[string]bool{}
	required := map[string]bool{"htdocs/index.php": true, "plib/scripts/nps-health.php": true, "DESCRIPTION.md": true, "CHANGES.md": true}
	dirs := map[string]bool{}
	remaining := int64(32 << 20)
	var meta []byte
	for _, f := range z.File {
		n := strings.TrimSuffix(f.Name, "/")
		k := strings.ToLower(n)
		if seen[k] || !safeName.MatchString(n) || !fs.ValidPath(n) || n == "." || strings.Contains(n, "./") || strings.HasSuffix(n, ".") || f.Flags & ^uint16(0x080e) != 0 || len(f.Extra) != 0 || len(f.Comment) != 0 || f.Method != zip.Deflate && f.Method != zip.Store {
			return errPackage
		}
		seen[k] = true
		isDir := f.Mode().IsDir()
		if isDir != strings.HasSuffix(f.Name, "/") || isDir && f.UncompressedSize64 != 0 || !isDir && (!f.Mode().IsRegular() || dirs[k]) {
			return errPackage
		}
		if isDir {
			dirs[k] = true
		}
		for strings.Contains(k, "/") {
			k = k[:strings.LastIndexByte(k, '/')]
			if seen[k] && !dirs[k] {
				return errPackage
			}
			dirs[k] = true
		}
		off, e := f.DataOffset()
		start := off - int64(len(f.Name)) - 30
		if e != nil || start != cursor || off > offset {
			return errPackage
		}
		h := blob[start:off]
		if string(h[:4]) != "PK\x03\x04" || string(h[30:]) != f.Name || int(u16(h[26:])) != len(f.Name) || u16(h[28:]) != 0 || u16(h[6:]) != f.Flags || u16(h[8:]) != f.Method {
			return errPackage
		}
		if f.UncompressedSize64 > 4<<20 || f.UncompressedSize64 > uint64(remaining) || f.CompressedSize64 > maxZip || f.UncompressedSize64 > 200*f.CompressedSize64+1024 {
			return errPackage
		}
		cursor = off + int64(f.CompressedSize64)
		info := h[14:26]
		if f.Flags&8 != 0 {
			// A data descriptor follows the file. NPS requires its signature.
			if cursor+16 > offset || string(blob[cursor:cursor+4]) != "PK\x07\x08" || u32(info) != 0 || u32(info[4:]) != 0 || u32(info[8:]) != 0 {
				return errPackage
			}
			info = blob[cursor+4 : cursor+16]
			cursor += 16
		}
		if cursor > offset || u32(info) != f.CRC32 || u32(info[4:]) != f.CompressedSize || u32(info[8:]) != f.UncompressedSize {
			return errPackage
		}
		r, e := f.Open()
		if e != nil {
			return errPackage
		}
		b, e := io.ReadAll(io.LimitReader(r, int64(f.UncompressedSize64)+1))
		ce := r.Close()
		if e != nil || ce != nil || uint64(len(b)) != f.UncompressedSize64 {
			return errPackage
		}
		remaining -= int64(len(b))
		if !isDir && len(b) > 0 {
			delete(required, f.Name)
		}
		if f.Name == "meta.xml" {
			meta = b
		}
	}
	if cursor != offset || len(required) != 0 {
		return errPackage
	}
	return checkXML(meta, target)
}

// Strict XML tokenizer. Reject duplicate identity fields, DTD, namespaces,
// nested markup in scalar values and all external references.
func checkXML(data []byte, target Target) error {
	if len(data) == 0 || len(data) > 65536 {
		return errPackage
	}
	required := map[string]string{"id": "nps", "os": "unix", "version": target.Version, "release": strconv.Itoa(target.Release), "plesk_min_version": target.MinPlesk}
	d := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	root := false
	field := ""
	var value strings.Builder
	seen := map[string]bool{}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errPackage
		}
		switch v := tok.(type) {
		case xml.Directive:
			return errPackage
		case xml.ProcInst:
			if v.Target != "xml" || root {
				return errPackage
			}
		case xml.StartElement:
			if v.Name.Space != "" || depth > 1 {
				return errPackage
			}
			if depth == 0 {
				if root || v.Name.Local != "module" {
					return errPackage
				}
				root = true
			} else {
				field = v.Name.Local
				if _, ok := required[field]; ok && (seen[field] || len(v.Attr) > 0) {
					return errPackage
				}
				seen[field] = true
				value.Reset()
			}
			depth++
		case xml.CharData:
			if depth == 2 {
				value.Write(v)
			} else if len(bytes.TrimSpace(v)) != 0 {
				return errPackage
			}
		case xml.EndElement:
			if depth == 2 {
				if expected, ok := required[field]; ok && value.String() != expected {
					return errPackage
				}
			}
			depth--
		}
	}
	for k := range required {
		if !seen[k] {
			return errPackage
		}
	}
	if !root || depth != 0 {
		return errPackage
	}
	return nil
}
