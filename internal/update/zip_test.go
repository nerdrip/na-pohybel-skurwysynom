package update

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
)

type entry struct {
	name, data string
	mode       fs.FileMode
}

func xmlBody(v Target) string {
	return fmt.Sprintf("<module><id>nps</id><os>unix</os><version>%s</version><release>%d</release><plesk_min_version>%s</plesk_min_version></module>", v.Version, v.Release, v.MinPlesk)
}
func makeZip(t testing.TB, v Target, extra []entry) []byte {
	buf := new(bytes.Buffer)
	z := zip.NewWriter(buf)
	entries := []entry{
		{"meta.xml", xmlBody(v), 0644},
		{"htdocs/index.php", "synthetic", 0644},
		{"plib/scripts/nps-health.php", "synthetic", 0644},
		{"DESCRIPTION.md", "synthetic", 0644},
		{"CHANGES.md", "synthetic", 0644},
	}
	for _, e := range append(entries, extra...) {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(e.mode)
		f, err := z.CreateHeader(h)
		must(t, err)
		_, err = f.Write([]byte(e.data))
		must(t, err)
	}
	must(t, z.Close())
	return buf.Bytes()
}

func TestPackage(t *testing.T) {
	v := plugin()
	valid := makeZip(t, v, nil)
	must(t, checkZIP(valid, v))
	for _, e := range []entry{
		{"../file", "", 0644}, {"meta.xml", "", 0644}, {"META.XML", "", 0644}, {"htdocs", "", 0644},
		{"link", "other", os.ModeSymlink | 0644}, {"special", "", os.ModeNamedPipe | 0644},
		{"/path", "", 0644}, {"path\\name", "", 0644}, {"C:/win", "", 0644},
		{"bomb", strings.Repeat("x", 2<<20), 0644},
	} {
		if checkZIP(makeZip(t, v, []entry{e}), v) == nil {
			t.Errorf("accepted %q", e.name)
		}
	}
	local := bytes.Replace(valid, []byte("meta.xml"), []byte("../m.xml"), 1)
	if checkZIP(local, v) == nil {
		t.Error("wrong local name")
	}
	wrongSize := bytes.Clone(valid)
	wrongSize[18] ^= 1
	if checkZIP(wrongSize, v) == nil || checkZIP(append(valid, 0), v) == nil || checkZIP(append([]byte("head"), valid...), v) == nil {
		t.Error("wrong layout")
	}
	body := xmlBody(v)
	for _, x := range []string{
		"<!DOCTYPE module>" + body, body + body,
		strings.Replace(body, "nps", "other", 1), strings.Replace(body, "nps", "nps</id><id>nps", 1),
		strings.Replace(body, "nps", "nps<extra/>", 1),
	} {
		if checkXML([]byte(x), v) == nil {
			t.Error("unsafe XML")
		}
	}
}
func TestBuiltZIP(t *testing.T) {
	data, e := os.ReadFile("../../dist/nps-plesk.zip")
	if os.IsNotExist(e) {
		t.Skip("run make package-plesk first")
	}
	must(t, e)
	must(t, checkZIP(data, plugin()))
}
func FuzzPackage(f *testing.F) {
	f.Add(makeZip(f, plugin(), nil))
	f.Add([]byte("invalid ZIP"))
	f.Add([]byte(xmlBody(plugin())))
	f.Fuzz(func(t *testing.T, b []byte) { _ = checkZIP(b, plugin()); _ = checkXML(b, plugin()) })
}
